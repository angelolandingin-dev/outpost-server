package store

import (
	"database/sql"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	historyUTCLayout          = "2006-01-02 15:04:05"
	MaxUserSettingsPerUser    = 512
	MaxUserSettingKeyBytes    = 128
	MaxUserSettingValueBytes  = 64 << 10
	MaxUserSettingsTotalBytes = 512 << 10
)

var ErrUserSettingsLimitExceeded = errors.New("user settings quota exceeded")

func historyNowUTC() string {
	return time.Now().UTC().Format(historyUTCLayout)
}

// ReactionEntry is one persisted reaction on a message. reactions_json holds a
// JSON array of these entries (canonical empty form is "[]"; the legacy schema
// default "{}" is also accepted as empty). A user may hold multiple distinct
// emoji reactions on the same message: ToggleMessageReaction removes a matching
// (uid, emoji) pair, appends a new distinct emoji, or removes all reactions by
// uid when emoji is empty.
type ReactionEntry struct {
	User  string `json:"user"`
	UID   int64  `json:"uid"`
	Emoji string `json:"emoji"`
}

const messageSelectCols = `id, msg_id, convo_type, convo_key, sender_id, recipient_id, body, reply_to, is_file, file_meta, is_edited, is_deleted, reactions_json, ack_required, acked_by_json, votes, created_at, modified_at`

func scanStoredMessage(row interface{ Scan(dest ...any) error }) (*StoredMessage, error) {
	var m StoredMessage
	var recipient sql.NullInt64
	var isFile, isEdited, isDeleted, ackRequired int
	err := row.Scan(
		&m.ID, &m.MsgID, &m.ConvoType, &m.ConvoKey, &m.SenderID, &recipient,
		&m.Body, &m.ReplyTo, &isFile, &m.FileMeta, &isEdited, &isDeleted,
		&m.ReactionsJSON, &ackRequired, &m.AckedByJSON, &m.Votes, &m.CreatedAt, &m.ModifiedAt,
	)
	if err != nil {
		return nil, err
	}
	m.RecipientID = recipient.Int64
	m.IsFile = isFile != 0
	m.IsEdited = isEdited != 0
	m.IsDeleted = isDeleted != 0
	m.AckRequired = ackRequired != 0
	if m.ModifiedAt == "" {
		m.ModifiedAt = m.CreatedAt
	}
	return &m, nil
}

func boolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// InsertMessageIfAbsent inserts m unless a message with the same
// (convo_type, convo_key, msg_id) already exists. When receipt is non-nil it
// is upserted in the same transaction. Returns true when the message row was
// inserted.
func (s *Store) InsertMessageIfAbsent(m *StoredMessage, receipt *ReadReceipt) (bool, error) {
	if m == nil {
		return false, errors.New("nil message")
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer func() { _ = tx.Rollback() }()

	var existingID int64
	err = tx.QueryRow(`SELECT id FROM messages WHERE convo_type = ? AND convo_key = ? AND msg_id = ? ORDER BY id ASC LIMIT 1`,
		m.ConvoType, m.ConvoKey, m.MsgID).Scan(&existingID)
	if err == nil {
		return false, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return false, err
	}

	created := m.CreatedAt
	if created == "" {
		created = historyNowUTC()
	}
	modified := m.ModifiedAt
	if modified == "" {
		modified = created
	}
	reactions := m.ReactionsJSON
	if reactions == "" {
		reactions = "[]"
	}
	acked := m.AckedByJSON
	if acked == "" {
		acked = "{}"
	}
	var recipient any
	if m.ConvoType == "dm" && m.RecipientID > 0 {
		recipient = m.RecipientID
	}
	res, err := tx.Exec(`INSERT INTO messages
		(msg_id, convo_type, convo_key, sender_id, recipient_id, body, reply_to, is_file, file_meta, is_edited, is_deleted, reactions_json, ack_required, acked_by_json, votes, created_at, modified_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.MsgID, m.ConvoType, m.ConvoKey, m.SenderID, recipient, m.Body, m.ReplyTo,
		boolInt(m.IsFile), m.FileMeta, boolInt(m.IsEdited), boolInt(m.IsDeleted),
		reactions, boolInt(m.AckRequired), acked, m.Votes, created, modified)
	if err != nil {
		return false, err
	}
	id, err := res.LastInsertId()
	if err != nil {
		return false, err
	}
	if receipt != nil {
		upd := receipt.UpdatedAt
		if upd == "" {
			upd = created
		}
		if _, err := tx.Exec(`INSERT INTO read_receipts (user_id, msg_id, rmtype, room_key, actor_uid, actor_name, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(user_id, msg_id, rmtype) DO UPDATE SET updated_at = excluded.updated_at,
			room_key = excluded.room_key, actor_uid = excluded.actor_uid, actor_name = excluded.actor_name`,
			receipt.UserID, receipt.MsgID, receipt.RMType, receipt.RoomKey, receipt.ActorUID, receipt.ActorName, upd); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	m.ID = id
	m.CreatedAt = created
	m.ModifiedAt = modified
	m.ReactionsJSON = reactions
	m.AckedByJSON = acked
	return true, nil
}

// FindMessage returns the stored message with msgID in one conversation, or
// (nil, nil) when no row exists.
func (s *Store) FindMessage(convoType, convoKey, msgID string) (*StoredMessage, error) {
	row := s.db.QueryRow(`SELECT `+messageSelectCols+` FROM messages
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ? ORDER BY id ASC LIMIT 1`,
		convoType, convoKey, msgID)
	m, err := scanStoredMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return m, err
}

// FindMessageForUser returns the first stored message matching msgID that is
// visible to userID (either a DM conversation they participate in, or a room
// message they authored or in a room where they hold active membership).
func (s *Store) FindMessageForUser(userID int64, msgID string) (*StoredMessage, error) {
	if userID <= 0 || strings.TrimSpace(msgID) == "" {
		return nil, nil
	}
	uidStr := strconv.FormatInt(userID, 10)
	row := s.db.QueryRow(`SELECT `+messageSelectCols+` FROM messages
		WHERE msg_id = ?
		  AND (
		    (convo_type = 'dm' AND (sender_id = ? OR recipient_id = ? OR convo_key LIKE ? OR convo_key LIKE ?))
		    OR
		    (convo_type = 'room' AND (sender_id = ? OR EXISTS (
		      SELECT 1 FROM room_members m
		      JOIN rooms r ON r.room_key = m.room_key
		      WHERE m.room_key = messages.convo_key AND m.user_id = ? AND m.is_active = 1 AND r.is_active = 1
		    )))
		  )
		ORDER BY id ASC LIMIT 1`,
		msgID, userID, userID, uidStr+":%", "%:"+uidStr, userID, userID)
	m, err := scanStoredMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return m, err
}

// FindMessagesForUserBatch fetches all stored messages matching any msgID in
// msgIDs that are visible to userID (either DMs they participate in, or room
// messages they authored or in active rooms where they hold active membership).
// Queries are chunked to stay under SQLite's variable limit and avoid N+1 loops.
func (s *Store) FindMessagesForUserBatch(userID int64, msgIDs []string) (map[string][]*StoredMessage, error) {
	out := make(map[string][]*StoredMessage)
	ids := uniqueTrimmedStrings(msgIDs)
	if userID <= 0 || len(ids) == 0 {
		return out, nil
	}
	uidStr := strconv.FormatInt(userID, 10)
	const chunkSize = 400
	for start := 0; start < len(ids); start += chunkSize {
		end := start + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+6)
		for i, id := range chunk {
			placeholders[i] = "?"
			args = append(args, id)
		}
		args = append(args, userID, userID, uidStr+":%", "%:"+uidStr, userID, userID)
		query := `SELECT ` + messageSelectCols + ` FROM messages
			WHERE msg_id IN (` + strings.Join(placeholders, ",") + `)
			  AND (
			    (convo_type = 'dm' AND (sender_id = ? OR recipient_id = ? OR convo_key LIKE ? OR convo_key LIKE ?))
			    OR
			    (convo_type = 'room' AND (sender_id = ? OR EXISTS (
			      SELECT 1 FROM room_members m
			      JOIN rooms r ON r.room_key = m.room_key
			      WHERE m.room_key = messages.convo_key AND m.user_id = ? AND m.is_active = 1 AND r.is_active = 1
			    )))
			  )
			ORDER BY id ASC`
		rows, err := s.db.Query(query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			m, err := scanStoredMessage(rows)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			out[m.MsgID] = append(out[m.MsgID], m)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

// FindMessageAnyConvo returns the first stored message matching msgID across
// conversations, or (nil, nil) when none exists.
func (s *Store) FindMessageAnyConvo(msgID string) (*StoredMessage, error) {
	row := s.db.QueryRow(`SELECT `+messageSelectCols+` FROM messages WHERE msg_id = ? ORDER BY id ASC LIMIT 1`, msgID)
	m, err := scanStoredMessage(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return m, err
}

// EditMessage replaces the body of an existing message and marks it edited.
func (s *Store) EditMessage(convoType, convoKey, msgID, newBody string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE messages SET body = ?, is_edited = 1, modified_at = ?
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`, newBody, historyNowUTC(), convoType, convoKey, msgID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// DeleteMessage tombstones a message: empty body, flags set, file metadata cleared.
func (s *Store) DeleteMessage(convoType, convoKey, msgID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE messages SET body = '', is_deleted = 1, is_edited = 1, is_file = 0, file_meta = '', modified_at = ?
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`, historyNowUTC(), convoType, convoKey, msgID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

func parseReactionEntries(raw string) []ReactionEntry {
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "{}" || raw == "null" {
		return []ReactionEntry{}
	}
	var out []ReactionEntry
	if err := json.Unmarshal([]byte(raw), &out); err != nil {
		return []ReactionEntry{}
	}
	if out == nil {
		out = []ReactionEntry{}
	}
	return out
}

// ToggleMessageReaction applies a per-user reaction toggle to the stored
// reactions_json array:
//   - If emoji is empty, all reactions by uid on this message are removed.
//   - If (uid, emoji) already exists on this message, only that specific pair
//     is removed while keeping uid's other distinct emojis.
//   - Otherwise (uid, emoji) is appended while keeping existing reactions.
func (s *Store) ToggleMessageReaction(convoType, convoKey, msgID string, uid int64, display, emoji string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var id int64
	var current string
	err := s.db.QueryRow(`SELECT id, reactions_json FROM messages
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ? ORDER BY id ASC LIMIT 1`,
		convoType, convoKey, msgID).Scan(&id, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	entries := parseReactionEntries(current)
	emoji = strings.TrimSpace(emoji)
	next := make([]ReactionEntry, 0, len(entries)+1)
	if emoji == "" {
		for _, e := range entries {
			if e.UID == uid {
				continue
			}
			next = append(next, e)
		}
	} else {
		removed := false
		for _, e := range entries {
			if e.UID == uid && e.Emoji == emoji {
				removed = true
				continue
			}
			next = append(next, e)
		}
		if !removed {
			next = append(next, ReactionEntry{User: display, UID: uid, Emoji: emoji})
		}
	}
	return s.writeReactionsByID(id, next)
}

// writeReactionsByID marshals and stores reactions for a message row. The
// caller must hold s.mu.
func (s *Store) writeReactionsByID(id int64, entries []ReactionEntry) (bool, error) {
	if entries == nil {
		entries = []ReactionEntry{}
	}
	raw, err := json.Marshal(entries)
	if err != nil {
		return false, err
	}
	if _, err := s.db.Exec(`UPDATE messages SET reactions_json = ?, modified_at = ? WHERE id = ?`, string(raw), historyNowUTC(), id); err != nil {
		return false, err
	}
	return true, nil
}

// SetMessageAckRequired marks an existing message as requiring acknowledgement.
func (s *Store) SetMessageAckRequired(convoType, convoKey, msgID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE messages SET ack_required = 1, modified_at = ?
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`, historyNowUTC(), convoType, convoKey, msgID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// AddMessageAck records uid -> display in the message's acked_by_json object.
func (s *Store) AddMessageAck(convoType, convoKey, msgID string, uid int64, display string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var id int64
	var current string
	err := s.db.QueryRow(`SELECT id, acked_by_json FROM messages
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ? ORDER BY id ASC LIMIT 1`,
		convoType, convoKey, msgID).Scan(&id, &current)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	acks := map[string]string{}
	if trimmed := strings.TrimSpace(current); trimmed != "" && trimmed != "{}" && trimmed != "null" {
		_ = json.Unmarshal([]byte(trimmed), &acks)
	}
	if acks == nil {
		acks = map[string]string{}
	}
	acks[strconv.FormatInt(uid, 10)] = display
	raw, err := json.Marshal(acks)
	if err != nil {
		return false, err
	}
	if _, err := s.db.Exec(`UPDATE messages SET acked_by_json = ?, modified_at = ? WHERE id = ?`, string(raw), historyNowUTC(), id); err != nil {
		return false, err
	}
	return true, nil
}

// ListMessagesForUserSince returns non-deleted messages visible to userID
// (their 1:1 conversations plus active rooms they are active members of)
// created or modified at or after cutoff, ordered by row id ascending and
// capped at limit.
func (s *Store) ListMessagesForUserSince(userID int64, cutoff string, limit int) ([]StoredMessage, error) {
	rows, _, err := s.ListMessagesForUserPage(userID, cutoff, 0, false, limit)
	return rows, err
}

// ListMessagesForUserPage returns a cursor-paginated slice of messages visible
// to userID with id > afterID and (created_at >= cutoff OR modified_at >= cutoff),
// ordered by row id ascending. When includeDeleted is true, tombstoned
// messages modified since cutoff are included so multi-device clients can sync
// deletions. The boolean return reports whether additional rows exist beyond
// this page.
func (s *Store) ListMessagesForUserPage(userID int64, cutoff string, afterID int64, includeDeleted bool, limit int) ([]StoredMessage, bool, error) {
	if limit <= 0 {
		limit = 1000
	}
	if limit > 5000 {
		limit = 5000
	}
	fetchLimit := limit + 1
	deletedClause := ""
	if !includeDeleted {
		deletedClause = " AND is_deleted = 0"
	}

	var out []StoredMessage
	seenIDs := make(map[int64]struct{})
	appendRows := func(rows *sql.Rows) error {
		defer rows.Close()
		for rows.Next() {
			m, err := scanStoredMessage(rows)
			if err != nil {
				return err
			}
			if _, dup := seenIDs[m.ID]; dup {
				continue
			}
			seenIDs[m.ID] = struct{}{}
			out = append(out, *m)
		}
		return rows.Err()
	}

	// Indexed DM lookup by sender_id and recipient_id (avoids full-scan LIKE '%:uid').
	dmBySender, err := s.db.Query(`SELECT `+messageSelectCols+` FROM messages
		WHERE convo_type = 'dm' AND sender_id = ? AND id > ?`+deletedClause+`
		  AND (created_at >= ? OR modified_at >= ?)
		ORDER BY id ASC LIMIT ?`, userID, afterID, cutoff, cutoff, fetchLimit)
	if err != nil {
		return nil, false, err
	}
	if err := appendRows(dmBySender); err != nil {
		return nil, false, err
	}

	dmByRecipient, err := s.db.Query(`SELECT `+messageSelectCols+` FROM messages
		WHERE convo_type = 'dm' AND recipient_id = ? AND id > ?`+deletedClause+`
		  AND (created_at >= ? OR modified_at >= ?)
		ORDER BY id ASC LIMIT ?`, userID, afterID, cutoff, cutoff, fetchLimit)
	if err != nil {
		return nil, false, err
	}
	if err := appendRows(dmByRecipient); err != nil {
		return nil, false, err
	}

	roomKeys, err := s.ListUserRoomKeys(userID)
	if err != nil {
		return nil, false, err
	}
	for _, roomKey := range roomKeys {
		rrows, err := s.db.Query(`SELECT `+messageSelectCols+` FROM messages
			WHERE convo_type = 'room' AND convo_key = ? AND id > ?`+deletedClause+`
			  AND (created_at >= ? OR modified_at >= ?)
			ORDER BY id ASC LIMIT ?`, roomKey, afterID, cutoff, cutoff, fetchLimit)
		if err != nil {
			return nil, false, err
		}
		if err := appendRows(rrows); err != nil {
			return nil, false, err
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	hasMore := len(out) > limit
	if hasMore {
		out = out[:limit]
	}
	return out, hasMore, nil
}

// ListUserRoomKeys returns active room keys where userID has an active
// membership. Read-only on the schema v3 rooms/room_members tables.
func (s *Store) ListUserRoomKeys(userID int64) ([]string, error) {
	rows, err := s.db.Query(`SELECT r.room_key FROM rooms r
		JOIN room_members m ON m.room_key = r.room_key
		WHERE m.user_id = ? AND m.is_active = 1 AND r.is_active = 1
		ORDER BY r.room_key ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var key string
		if err := rows.Scan(&key); err != nil {
			return nil, err
		}
		out = append(out, key)
	}
	return out, rows.Err()
}

// IsRoomMember reports whether userID is an active member of an active room.
func (s *Store) IsRoomMember(roomKey string, userID int64) (bool, error) {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM room_members m
		JOIN rooms r ON r.room_key = m.room_key
		WHERE m.room_key = ? AND m.user_id = ? AND m.is_active = 1 AND r.is_active = 1 LIMIT 1`,
		strings.ToLower(strings.TrimSpace(roomKey)), userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// GetRoomNameForSync returns a room's display name (empty when unknown).
func (s *Store) GetRoomNameForSync(roomKey string) (string, error) {
	var name string
	err := s.db.QueryRow(`SELECT name FROM rooms WHERE room_key = ? LIMIT 1`,
		strings.ToLower(strings.TrimSpace(roomKey))).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return name, err
}

// GetRoomMemberRole returns the active membership role ("O", "A", "M") for
// userID in roomKey, or "" when not an active member.
func (s *Store) GetRoomMemberRole(roomKey string, userID int64) (string, error) {
	var role string
	err := s.db.QueryRow(`SELECT m.role FROM room_members m
		JOIN rooms r ON r.room_key = m.room_key
		WHERE m.room_key = ? AND m.user_id = ? AND m.is_active = 1 AND r.is_active = 1 LIMIT 1`,
		strings.ToLower(strings.TrimSpace(roomKey)), userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return role, err
}

// UpsertStarredMessage stores or updates one user's starred entry.
func (s *Store) UpsertStarredMessage(m StarredMessage) error {
	if m.CreatedAt == "" {
		m.CreatedAt = historyNowUTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO starred_messages
		(user_id, msg_id, convo_key, body, mtype, is_file, is_room, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, msg_id) DO UPDATE SET
			convo_key = excluded.convo_key, body = excluded.body, mtype = excluded.mtype,
			is_file = excluded.is_file, is_room = excluded.is_room, created_at = excluded.created_at`,
		m.UserID, m.MsgID, m.ConvoKey, m.Body, m.MType, boolInt(m.IsFile), boolInt(m.IsRoom), m.CreatedAt)
	return err
}

// DeleteStarredMessage removes one user's starred entry.
func (s *Store) DeleteStarredMessage(userID int64, msgID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`DELETE FROM starred_messages WHERE user_id = ? AND msg_id = ?`, userID, msgID)
	return err
}

// ListStarredMessages lists a user's starred entries, optionally only rows with
// created_at >= since, ordered deterministically.
func (s *Store) ListStarredMessages(userID int64, since string) ([]StarredMessage, error) {
	query := `SELECT user_id, msg_id, convo_key, body, mtype, is_file, is_room, created_at FROM starred_messages WHERE user_id = ?`
	args := []any{userID}
	if strings.TrimSpace(since) != "" {
		query += ` AND created_at >= ?`
		args = append(args, since)
	}
	query += ` ORDER BY created_at ASC, rowid ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []StarredMessage
	for rows.Next() {
		var m StarredMessage
		var isFile, isRoom int
		if err := rows.Scan(&m.UserID, &m.MsgID, &m.ConvoKey, &m.Body, &m.MType, &isFile, &isRoom, &m.CreatedAt); err != nil {
			return nil, err
		}
		m.IsFile = isFile != 0
		m.IsRoom = isRoom != 0
		out = append(out, m)
	}
	return out, rows.Err()
}

// UpsertDmPin stores or updates a personal DM pin row.
func (s *Store) UpsertDmPin(p DmPin) error {
	if p.UpdatedAt == "" {
		p.UpdatedAt = historyNowUTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO dm_pins (user_id, peer_id, pin_message, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(user_id, peer_id) DO UPDATE SET pin_message = excluded.pin_message, updated_at = excluded.updated_at`,
		p.UserID, p.PeerID, p.PinMessage, p.UpdatedAt)
	return err
}

// ListDmPins lists a user's DM pins, optionally only rows with updated_at > since.
func (s *Store) ListDmPins(userID int64, since string) ([]DmPin, error) {
	query := `SELECT user_id, peer_id, pin_message, updated_at FROM dm_pins WHERE user_id = ?`
	args := []any{userID}
	if strings.TrimSpace(since) != "" {
		query += ` AND updated_at > ?`
		args = append(args, since)
	}
	query += ` ORDER BY peer_id ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DmPin
	for rows.Next() {
		var p DmPin
		if err := rows.Scan(&p.UserID, &p.PeerID, &p.PinMessage, &p.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// UpsertReadReceipt stores or refreshes a read/ack/delivered/star receipt row.
func (s *Store) UpsertReadReceipt(r ReadReceipt) error {
	if r.UpdatedAt == "" {
		r.UpdatedAt = historyNowUTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO read_receipts (user_id, msg_id, rmtype, room_key, actor_uid, actor_name, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(user_id, msg_id, rmtype) DO UPDATE SET updated_at = excluded.updated_at,
		room_key = excluded.room_key, actor_uid = excluded.actor_uid, actor_name = excluded.actor_name`,
		r.UserID, r.MsgID, r.RMType, r.RoomKey, r.ActorUID, r.ActorName, r.UpdatedAt)
	return err
}

// SetMessageVotes stores the latest vote tally string (vm attr) on a message.
func (s *Store) SetMessageVotes(convoType, convoKey, msgID, votes string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE messages SET votes = ?, modified_at = ? WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`,
		votes, historyNowUTC(), convoType, convoKey, msgID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListReadReceiptsSince lists a user's receipts, optionally only rows with
// updated_at > since, ordered deterministically.
func (s *Store) ListReadReceiptsSince(userID int64, since string) ([]ReadReceipt, error) {
	query := `SELECT user_id, msg_id, rmtype, room_key, actor_uid, actor_name, updated_at FROM read_receipts WHERE user_id = ?`
	args := []any{userID}
	if strings.TrimSpace(since) != "" {
		query += ` AND updated_at > ?`
		args = append(args, since)
	}
	query += ` ORDER BY updated_at ASC, msg_id ASC, rmtype ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []ReadReceipt
	for rows.Next() {
		var r ReadReceipt
		if err := rows.Scan(&r.UserID, &r.MsgID, &r.RMType, &r.RoomKey, &r.ActorUID, &r.ActorName, &r.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// UpsertUserSettings stores/updates the provided key -> normalized value map
// for a user in one transaction, enforcing per-user row count and byte caps.
func (s *Store) UpsertUserSettings(userID int64, kv map[string]string, updatedAt string) error {
	if len(kv) == 0 {
		return nil
	}
	if updatedAt == "" {
		updatedAt = historyNowUTC()
	}
	keys := make([]string, 0, len(kv))
	for k, v := range kv {
		if len(k) > MaxUserSettingKeyBytes || len(v) > MaxUserSettingValueBytes {
			return ErrUserSettingsLimitExceeded
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)

	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	existing := make(map[string]int)
	var totalBytes int
	rows, err := tx.Query(`SELECT setting_key, LENGTH(CAST(setting_value AS BLOB)) FROM user_settings WHERE user_id = ?`, userID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var sz int
		if err := rows.Scan(&k, &sz); err != nil {
			_ = rows.Close()
			return err
		}
		existing[k] = sz
		totalBytes += len(k) + sz
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	newCount := len(existing)
	newTotal := totalBytes
	for _, k := range keys {
		newSz := len(kv[k])
		if oldSz, ok := existing[k]; ok {
			newTotal += newSz - oldSz
		} else {
			newCount++
			newTotal += len(k) + newSz
		}
	}
	if newCount > MaxUserSettingsPerUser || newTotal > MaxUserSettingsTotalBytes {
		return ErrUserSettingsLimitExceeded
	}

	stmt, err := tx.Prepare(`INSERT INTO user_settings (user_id, setting_key, setting_value, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT(user_id, setting_key) DO UPDATE SET setting_value = excluded.setting_value, updated_at = excluded.updated_at`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, k := range keys {
		if _, err := stmt.Exec(userID, k, kv[k], updatedAt); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListUserSettings lists a user's stored settings ordered by key.
func (s *Store) ListUserSettings(userID int64) ([]UserSetting, error) {
	rows, err := s.db.Query(`SELECT user_id, setting_key, setting_value, updated_at FROM user_settings WHERE user_id = ? ORDER BY setting_key ASC`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []UserSetting
	for rows.Next() {
		var u UserSetting
		if err := rows.Scan(&u.UserID, &u.Key, &u.Value, &u.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}
