package store

import (
	"strings"
)

// UpsertRoomReader records that readerUID saw ownerUID's room message. It
// preserves the first-seen timestamp/order and reports whether a new reader
// row (or a changed display name) was written.
func (s *Store) UpsertRoomReader(ownerUID int64, roomKey, msgID string, readerUID int64, readerName, seenAt string) (bool, error) {
	roomKey = strings.ToLower(strings.TrimSpace(roomKey))
	msgID = strings.TrimSpace(msgID)
	readerName = strings.TrimSpace(readerName)
	if ownerUID <= 0 || readerUID <= 0 || roomKey == "" || msgID == "" {
		return false, nil
	}
	if seenAt == "" {
		seenAt = historyNowUTC()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT INTO room_readers (owner_uid, room_key, msg_id, reader_uid, reader_name, seen_at)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(room_key, msg_id, reader_uid) DO UPDATE SET reader_name = excluded.reader_name
		WHERE excluded.reader_name <> '' AND excluded.reader_name <> room_readers.reader_name`,
		ownerUID, roomKey, msgID, readerUID, readerName, seenAt)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, err
	}
	return n > 0, nil
}

// ListRoomReadersSince returns room readers for messages owned by ownerUID,
// optionally only rows first seen after since, in first-seen order.
func (s *Store) ListRoomReadersSince(ownerUID int64, since string) ([]RoomReader, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	query := `SELECT owner_uid, room_key, msg_id, reader_uid, reader_name, seen_at FROM room_readers WHERE owner_uid = ?`
	args := []any{ownerUID}
	if strings.TrimSpace(since) != "" {
		query += ` AND seen_at > ?`
		args = append(args, since)
	}
	query += ` ORDER BY seen_at ASC, msg_id ASC, reader_uid ASC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoomReader
	for rows.Next() {
		var rr RoomReader
		if err := rows.Scan(&rr.OwnerUID, &rr.RoomKey, &rr.MsgID, &rr.ReaderUID, &rr.ReaderName, &rr.SeenAt); err != nil {
			return nil, err
		}
		out = append(out, rr)
	}
	return out, rows.Err()
}

func uniqueTrimmedStrings(values []string) []string {
	out := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, v := range values {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		if _, ok := seen[v]; ok {
			continue
		}
		seen[v] = struct{}{}
		out = append(out, v)
	}
	return out
}

// RoomReadersForMessages returns ordered reader display names keyed by message
// ID for messages owned by ownerUID. Queries are chunked to stay under SQLite's
// variable limit; the method is intended for bounded history sync pages.
func (s *Store) RoomReadersForMessages(ownerUID int64, msgIDs []string) (map[string][]string, error) {
	ids := uniqueTrimmedStrings(msgIDs)
	out := make(map[string][]string)
	if ownerUID <= 0 || len(ids) == 0 {
		return out, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	const chunkSize = 400
	for start := 0; start < len(ids); start += chunkSize {
		end := start + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+1)
		args = append(args, ownerUID)
		for i, id := range chunk {
			placeholders[i] = "?"
			args = append(args, id)
		}
		query := `SELECT msg_id, reader_name FROM room_readers
			WHERE owner_uid = ? AND msg_id IN (` + strings.Join(placeholders, ",") + `)
			ORDER BY msg_id ASC, seen_at ASC, reader_uid ASC`
		rows, err := s.db.Query(query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var msgID, name string
			if err := rows.Scan(&msgID, &name); err != nil {
				_ = rows.Close()
				return nil, err
			}
			name = strings.TrimSpace(name)
			if name == "" {
				continue
			}
			out[msgID] = append(out[msgID], name)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

// RoomMessageOwners returns sender user IDs for the given room message IDs.
// Deleted or unknown IDs are absent from the result.
func (s *Store) RoomMessageOwners(roomKey string, msgIDs []string) (map[string]int64, error) {
	roomKey = strings.ToLower(strings.TrimSpace(roomKey))
	ids := uniqueTrimmedStrings(msgIDs)
	out := make(map[string]int64, len(ids))
	if roomKey == "" || len(ids) == 0 {
		return out, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	const chunkSize = 400
	for start := 0; start < len(ids); start += chunkSize {
		end := start + chunkSize
		if end > len(ids) {
			end = len(ids)
		}
		chunk := ids[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, 0, len(chunk)+2)
		args = append(args, roomKey)
		for i, id := range chunk {
			placeholders[i] = "?"
			args = append(args, id)
		}
		query := `SELECT msg_id, sender_id FROM messages
			WHERE convo_type = 'room' AND convo_key = ? AND is_deleted = 0 AND msg_id IN (` + strings.Join(placeholders, ",") + `)`
		rows, err := s.db.Query(query, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var msgID string
			var senderID int64
			if err := rows.Scan(&msgID, &senderID); err != nil {
				_ = rows.Close()
				return nil, err
			}
			if senderID > 0 {
				out[msgID] = senderID
			}
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}
