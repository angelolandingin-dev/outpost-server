package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	DefaultSearchLimit = 50
	MaxSearchLimit     = 200
)

// SearchFilter specifies full-history message search criteria.
type SearchFilter struct {
	Query   string
	From    string
	Convo   string
	HasFile bool
	HasLink bool
	Before  string // YYYY-MM-DD (inclusive end of day UTC)
	After   string // YYYY-MM-DD (inclusive start of day UTC)
	Limit   int    // default 50, max 200
}

// MessageRecord is a StoredMessage enriched with sender, room, and file metadata
// for search results.
type MessageRecord struct {
	StoredMessage
	FileName       string
	SenderUsername string
	SenderDisplay  string
	RoomName       string
	PeerID         int64
}

// ExtractFileName pulls the best display filename out of a StoredMessage's
// JSON file_meta blob.
func ExtractFileName(fileMeta string) string {
	trimmed := strings.TrimSpace(fileMeta)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return ""
	}
	var meta map[string]string
	if err := json.Unmarshal([]byte(trimmed), &meta); err != nil {
		return ""
	}
	for _, k := range []string{"filename", "fname", "fdname", "fdescription"} {
		if v := strings.TrimSpace(meta[k]); v != "" {
			return v
		}
	}
	return ""
}

func escapeLikePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(strings.ToLower(s)) + "%"
}

func hasSearchableRune(s string) bool {
	for _, r := range s {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return true
		}
	}
	return false
}

// buildFTS5Query turns arbitrary user text into a safe FTS5 MATCH expression
// using quoted prefix tokens (implicit AND). Returns ("", false) if the query
// contains no indexable alphanumeric tokens.
func buildFTS5Query(raw string) (string, bool) {
	fields := strings.Fields(strings.TrimSpace(raw))
	if len(fields) == 0 {
		return "", false
	}
	terms := make([]string, 0, len(fields))
	for _, f := range fields {
		if !hasSearchableRune(f) {
			continue
		}
		escaped := strings.ReplaceAll(f, `"`, `""`)
		terms = append(terms, `"`+escaped+`"*`)
	}
	if len(terms) == 0 {
		return "", false
	}
	return strings.Join(terms, " "), true
}

func parseSearchDate(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) != 10 {
		return "", false
	}
	t, err := time.Parse("2006-01-02", raw)
	if err != nil {
		return "", false
	}
	return t.Format("2006-01-02"), true
}

// SearchMessagesForUser searches non-deleted messages visible to userID
// (DMs where userID is sender or recipient, and active rooms where userID is
// an active member) using the messages_fts FTS5 index and optional filters.
func (s *Store) SearchMessagesForUser(ctx context.Context, userID int64, filter SearchFilter) ([]MessageRecord, error) {
	if userID <= 0 {
		return nil, nil
	}
	limit := filter.Limit
	if limit <= 0 {
		limit = DefaultSearchLimit
	}
	if limit > MaxSearchLimit {
		limit = MaxSearchLimit
	}

	rawQuery := strings.TrimSpace(filter.Query)
	ftsExpr, useFTS := buildFTS5Query(rawQuery)
	fromFilter := strings.TrimSpace(filter.From)
	convoFilter := strings.TrimSpace(filter.Convo)

	var sb strings.Builder
	var args []any

	sb.WriteString(`SELECT m.id, m.msg_id, m.convo_type, m.convo_key, m.sender_id, m.recipient_id,
		m.body, m.reply_to, m.is_file, m.file_meta, m.is_edited, m.is_deleted,
		m.reactions_json, m.ack_required, m.acked_by_json, m.votes, m.created_at, m.modified_at,
		COALESCE(u.username, ''), COALESCE(u.display_name, ''), COALESCE(rm_info.name, '')
		FROM messages m `)

	if useFTS {
		sb.WriteString(`JOIN messages_fts ON messages_fts.rowid = m.id `)
	}
	sb.WriteString(`LEFT JOIN users u ON u.id = m.sender_id `)
	sb.WriteString(`LEFT JOIN rooms rm_info ON m.convo_type = 'room' AND rm_info.room_key = m.convo_key `)
	if convoFilter != "" {
		sb.WriteString(`LEFT JOIN users peer ON m.convo_type = 'dm' AND peer.id = CASE WHEN m.sender_id = ? THEN m.recipient_id ELSE m.sender_id END `)
		args = append(args, userID)
	}

	sb.WriteString(`WHERE m.is_deleted = 0
		AND (
			(m.convo_type = 'dm' AND (m.sender_id = ? OR m.recipient_id = ?))
			OR
			(m.convo_type = 'room' AND EXISTS (
				SELECT 1 FROM room_members rmem
				JOIN rooms r ON r.room_key = rmem.room_key
				WHERE rmem.room_key = m.convo_key
				  AND rmem.user_id = ?
				  AND rmem.is_active = 1
				  AND r.is_active = 1
			))
		)`)
	args = append(args, userID, userID, userID)

	if useFTS {
		sb.WriteString(` AND messages_fts MATCH ?`)
		args = append(args, ftsExpr)
	} else if rawQuery != "" {
		likeQ := escapeLikePattern(rawQuery)
		sb.WriteString(` AND (LOWER(m.body) LIKE ? ESCAPE '\' OR LOWER(m.file_meta) LIKE ? ESCAPE '\')`)
		args = append(args, likeQ, likeQ)
	}

	if fromFilter != "" {
		likeFrom := escapeLikePattern(fromFilter)
		sb.WriteString(` AND (LOWER(COALESCE(u.display_name, '')) LIKE ? ESCAPE '\' OR LOWER(COALESCE(u.username, '')) LIKE ? ESCAPE '\')`)
		args = append(args, likeFrom, likeFrom)
	}

	if convoFilter != "" {
		likeConvo := escapeLikePattern(convoFilter)
		sb.WriteString(` AND (
			(m.convo_type = 'room' AND (LOWER(m.convo_key) LIKE ? ESCAPE '\' OR LOWER(COALESCE(rm_info.name, '')) LIKE ? ESCAPE '\'))
			OR
			(m.convo_type = 'dm' AND (LOWER(COALESCE(peer.display_name, '')) LIKE ? ESCAPE '\' OR LOWER(COALESCE(peer.username, '')) LIKE ? ESCAPE '\'))
		)`)
		args = append(args, likeConvo, likeConvo, likeConvo, likeConvo)
	}

	if filter.HasFile {
		sb.WriteString(` AND m.is_file = 1`)
	}

	if filter.HasLink {
		sb.WriteString(` AND (LOWER(m.body) LIKE '%http://%' OR LOWER(m.body) LIKE '%https://%')`)
	}

	if before, ok := parseSearchDate(filter.Before); ok {
		sb.WriteString(` AND m.created_at <= ?`)
		args = append(args, before+" 23:59:59")
	}

	if after, ok := parseSearchDate(filter.After); ok {
		sb.WriteString(` AND m.created_at >= ?`)
		args = append(args, after+" 00:00:00")
	}

	sb.WriteString(` ORDER BY m.created_at DESC, m.id DESC LIMIT ?`)
	args = append(args, limit)

	rows, err := s.db.QueryContext(ctx, sb.String(), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []MessageRecord
	for rows.Next() {
		var rec MessageRecord
		var recipient sql.NullInt64
		var isFile, isEdited, isDeleted, ackRequired int
		if err := rows.Scan(
			&rec.ID, &rec.MsgID, &rec.ConvoType, &rec.ConvoKey, &rec.SenderID, &recipient,
			&rec.Body, &rec.ReplyTo, &isFile, &rec.FileMeta, &isEdited, &isDeleted,
			&rec.ReactionsJSON, &ackRequired, &rec.AckedByJSON, &rec.Votes, &rec.CreatedAt, &rec.ModifiedAt,
			&rec.SenderUsername, &rec.SenderDisplay, &rec.RoomName,
		); err != nil {
			return nil, err
		}
		rec.RecipientID = recipient.Int64
		rec.IsFile = isFile != 0
		rec.IsEdited = isEdited != 0
		rec.IsDeleted = isDeleted != 0
		rec.AckRequired = ackRequired != 0
		if rec.ModifiedAt == "" {
			rec.ModifiedAt = rec.CreatedAt
		}
		rec.FileName = ExtractFileName(rec.FileMeta)
		if rec.ConvoType == "dm" {
			if rec.SenderID == userID {
				rec.PeerID = rec.RecipientID
			} else {
				rec.PeerID = rec.SenderID
			}
			if rec.PeerID == 0 {
				if parts := strings.Split(rec.ConvoKey, ":"); len(parts) == 2 {
					a, _ := strconv.ParseInt(parts[0], 10, 64)
					b, _ := strconv.ParseInt(parts[1], 10, 64)
					if a == userID {
						rec.PeerID = b
					} else if b == userID {
						rec.PeerID = a
					}
				}
			}
		}
		out = append(out, rec)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	return out, nil
}
