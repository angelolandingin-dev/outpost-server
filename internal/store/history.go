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

const historyUTCLayout = "2006-01-02 15:04:05"

func historyNowUTC() string {
	return time.Now().UTC().Format(historyUTCLayout)
}

// ReactionEntry is one persisted reaction on a message. reactions_json holds a
// JSON array of these entries (canonical empty form is "[]"; the legacy schema
// default "{}" is also accepted as empty). A user has at most one reaction per
// message: ToggleMessageReaction replaces an existing emoji or removes the
// entry when the same emoji (or an empty emoji) is sent.
type ReactionEntry struct {
	User  string `json:"user"`
	UID   int64  `json:"uid"`
	Emoji string `json:"emoji"`
}

const messageSelectCols = `id, msg_id, convo_type, convo_key, sender_id, recipient_id, body, reply_to, is_file, file_meta, is_edited, is_deleted, reactions_json, ack_required, acked_by_json, votes, created_at`

func scanStoredMessage(row interface{ Scan(dest ...any) error }) (*StoredMessage, error) {
	var m StoredMessage
	var recipient sql.NullInt64
	var isFile, isEdited, isDeleted, ackRequired int
	err := row.Scan(
		&m.ID, &m.MsgID, &m.ConvoType, &m.ConvoKey, &m.SenderID, &recipient,
		&m.Body, &m.ReplyTo, &isFile, &m.FileMeta, &isEdited, &isDeleted,
		&m.ReactionsJSON, &ackRequired, &m.AckedByJSON, &m.Votes, &m.CreatedAt,
	)
	if err != nil {
		return nil, err
	}
	m.RecipientID = recipient.Int64
	m.IsFile = isFile != 0
	m.IsEdited = isEdited != 0
	m.IsDeleted = isDeleted != 0
	m.AckRequired = ackRequired != 0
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
		(msg_id, convo_type, convo_key, sender_id, recipient_id, body, reply_to, is_file, file_meta, is_edited, is_deleted, reactions_json, ack_required, acked_by_json, votes, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		m.MsgID, m.ConvoType, m.ConvoKey, m.SenderID, recipient, m.Body, m.ReplyTo,
		boolInt(m.IsFile), m.FileMeta, boolInt(m.IsEdited), boolInt(m.IsDeleted),
		reactions, boolInt(m.AckRequired), acked, m.Votes, created)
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

// FindMessageAnyConvo returns the first stored message matching msgID across
// conversations, or (nil, nil) when none exists. Used to classify persisted
// read receipts whose schema does not carry the conversation key.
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
	res, err := s.db.Exec(`UPDATE messages SET body = ?, is_edited = 1
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`, newBody, convoType, convoKey, msgID)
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
	res, err := s.db.Exec(`UPDATE messages SET body = '', is_deleted = 1, is_edited = 1, is_file = 0, file_meta = ''
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`, convoType, convoKey, msgID)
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
// reactions_json array: an empty emoji or repeating the user's current emoji
// removes the user's entry; a different emoji replaces it.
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
	found := false
	for _, e := range entries {
		if e.UID == uid {
			found = true
			if emoji == "" || e.Emoji == emoji {
				continue // remove (toggle off or explicit clear)
			}
			e.Emoji = emoji
			if display != "" {
				e.User = display
			}
			next = append(next, e)
			continue
		}
		next = append(next, e)
	}
	if !found && emoji != "" {
		next = append(next, ReactionEntry{User: display, UID: uid, Emoji: emoji})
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
	if _, err := s.db.Exec(`UPDATE messages SET reactions_json = ? WHERE id = ?`, string(raw), id); err != nil {
		return false, err
	}
	return true, nil
}

// SetMessageAckRequired marks an existing message as requiring acknowledgement.
func (s *Store) SetMessageAckRequired(convoType, convoKey, msgID string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE messages SET ack_required = 1
		WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`, convoType, convoKey, msgID)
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
	if _, err := s.db.Exec(`UPDATE messages SET acked_by_json = ? WHERE id = ?`, string(raw), id); err != nil {
		return false, err
	}
	return true, nil
}

// ListMessagesForUserSince returns non-deleted messages visible to userID
// (their 1:1 conversations plus active rooms they are active members of)
// created at or after cutoff, ordered by row id ascending and capped at limit.
func (s *Store) ListMessagesForUserSince(userID int64, cutoff string, limit int) ([]StoredMessage, error) {
	if limit <= 0 {
		limit = 1000
	}
	if limit > 5000 {
		limit = 5000
	}
	uidStr := strconv.FormatInt(userID, 10)

	rows, err := s.db.Query(`SELECT `+messageSelectCols+` FROM messages
		WHERE convo_type = 'dm' AND is_deleted = 0 AND created_at >= ?
		  AND (convo_key LIKE ? OR convo_key LIKE ?)
		ORDER BY id ASC LIMIT ?`, cutoff, uidStr+":%", "%:"+uidStr, limit)
	if err != nil {
		return nil, err
	}
	var out []StoredMessage
	for rows.Next() {
		m, err := scanStoredMessage(rows)
		if err != nil {
			_ = rows.Close()
			return nil, err
		}
		out = append(out, *m)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	roomKeys, err := s.ListUserRoomKeys(userID)
	if err != nil {
		return nil, err
	}
	for _, roomKey := range roomKeys {
		rrows, err := s.db.Query(`SELECT `+messageSelectCols+` FROM messages
			WHERE convo_type = 'room' AND convo_key = ? AND is_deleted = 0 AND created_at >= ?
			ORDER BY id ASC LIMIT ?`, roomKey, cutoff, limit)
		if err != nil {
			return nil, err
		}
		for rrows.Next() {
			m, err := scanStoredMessage(rrows)
			if err != nil {
				_ = rrows.Close()
				return nil, err
			}
			out = append(out, *m)
		}
		if err := rrows.Err(); err != nil {
			_ = rrows.Close()
			return nil, err
		}
		_ = rrows.Close()
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	if len(out) > limit {
		out = out[:limit]
	}
	return out, nil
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
	res, err := s.db.Exec(`UPDATE messages SET votes = ? WHERE convo_type = ? AND convo_key = ? AND msg_id = ?`,
		votes, convoType, convoKey, msgID)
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
// for a user in one transaction.
func (s *Store) UpsertUserSettings(userID int64, kv map[string]string, updatedAt string) error {
	if len(kv) == 0 {
		return nil
	}
	if updatedAt == "" {
		updatedAt = historyNowUTC()
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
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
