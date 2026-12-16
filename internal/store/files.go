package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

// ErrRoomNotFound is returned when a room key does not exist in rooms.
var ErrRoomNotFound = errors.New("room not found")

// PutRoomRecord inserts or replaces a room row. It exists so file/photo and
// room tests (or seed tools) can create rooms without depending on the MUC
// handler package.
func (s *Store) PutRoomRecord(r Room) error {
	updated := strings.TrimSpace(r.UpdatedAt)
	if updated == "" {
		updated = time.Now().UTC().Format("2006-01-02 15:04:05")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO rooms (room_key, name, photo_key, pin_message, admin_only, allow_leave, created_by, updated_at, is_active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(room_key) DO UPDATE SET name = excluded.name, photo_key = excluded.photo_key, pin_message = excluded.pin_message,
			admin_only = excluded.admin_only, allow_leave = excluded.allow_leave, created_by = excluded.created_by,
			updated_at = excluded.updated_at, is_active = excluded.is_active`,
		r.Key, r.Name, r.PhotoKey, r.PinMessage, fileBoolInt(r.AdminOnly), fileBoolInt(r.AllowLeave), r.CreatedBy, updated, fileBoolInt(r.IsActive))
	return err
}

// PutRoomMemberRecord inserts or replaces a room_members row.
func (s *Store) PutRoomMemberRecord(m RoomMember) error {
	role := strings.ToUpper(strings.TrimSpace(m.Role))
	if role == "" {
		role = "M"
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO room_members (room_key, user_id, role, notify, last_seen_at, is_active)
		VALUES (?, ?, ?, ?, ?, ?)
		ON CONFLICT(room_key, user_id) DO UPDATE SET role = excluded.role, notify = excluded.notify,
			last_seen_at = excluded.last_seen_at, is_active = excluded.is_active`,
		m.RoomKey, m.UserID, role, fileBoolInt(m.Notify), m.LastSeenAt, fileBoolInt(m.IsActive))
	return err
}

func fileBoolInt(v bool) int {
	if v {
		return 1
	}
	return 0
}

// GetRoom looks up a room by canonical bare room JID (case-insensitive).
func (s *Store) GetRoom(roomKey string) (*Room, error) {
	row := s.db.QueryRow(`SELECT room_key, name, photo_key, pin_message, admin_only, allow_leave, created_by, updated_at, is_active
		FROM rooms WHERE room_key = ? COLLATE NOCASE`, roomKey)
	var r Room
	var adminOnly, allowLeave, active int
	err := row.Scan(&r.Key, &r.Name, &r.PhotoKey, &r.PinMessage, &adminOnly, &allowLeave, &r.CreatedBy, &r.UpdatedAt, &active)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRoomNotFound
	}
	if err != nil {
		return nil, err
	}
	r.AdminOnly = adminOnly != 0
	r.AllowLeave = allowLeave != 0
	r.IsActive = active != 0
	return &r, nil
}

// IsActiveRoomMember reports whether userID is an active member of an active
// room identified by roomKey.
func (s *Store) IsActiveRoomMember(roomKey string, userID int64) (bool, error) {
	var one int
	err := s.db.QueryRow(`SELECT 1 FROM room_members rm
		JOIN rooms r ON r.room_key = rm.room_key
		WHERE rm.room_key = ? COLLATE NOCASE AND rm.user_id = ? AND rm.is_active = 1 AND r.is_active = 1`,
		roomKey, userID).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// RoomMemberRole returns the active membership role ("O", "A" or "M") for a
// user in an active room, or ErrRoomNotFound when no active membership exists.
func (s *Store) RoomMemberRole(roomKey string, userID int64) (string, error) {
	var role string
	err := s.db.QueryRow(`SELECT rm.role FROM room_members rm
		JOIN rooms r ON r.room_key = rm.room_key
		WHERE rm.room_key = ? COLLATE NOCASE AND rm.user_id = ? AND rm.is_active = 1 AND r.is_active = 1`,
		roomKey, userID).Scan(&role)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrRoomNotFound
	}
	if err != nil {
		return "", err
	}
	return role, nil
}

// ListActiveRoomMemberIDs returns active user ids of an active room.
func (s *Store) ListActiveRoomMemberIDs(roomKey string) ([]int64, error) {
	rows, err := s.db.Query(`SELECT rm.user_id FROM room_members rm
		JOIN rooms r ON r.room_key = rm.room_key
		WHERE rm.room_key = ? COLLATE NOCASE AND rm.is_active = 1 AND r.is_active = 1
		ORDER BY rm.user_id`, roomKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// UpdateRoomPhotoKey updates a room's photo_key and updated_at timestamp.
func (s *Store) UpdateRoomPhotoKey(roomKey, photoKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE rooms SET photo_key = ?, updated_at = ? WHERE room_key = ? COLLATE NOCASE`,
		photoKey, time.Now().UTC().Format("2006-01-02 15:04:05"), roomKey)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrRoomNotFound
	}
	return nil
}

// UpdateUserPhotoKey updates a user's profile photo key.
func (s *Store) UpdateUserPhotoKey(userID int64, photoKey string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE users SET photo_key = ? WHERE id = ?`, photoKey, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrUserNotFound
	}
	return nil
}
