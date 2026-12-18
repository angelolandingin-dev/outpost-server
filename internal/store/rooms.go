package store

import (
	"database/sql"
	"errors"
	"strings"
	"time"
)

var (
	ErrRoomNotFound       = errors.New("room not found")
	ErrRoomMemberNotFound = errors.New("room member not found")
)

const roomCols = `room_key, name, photo_key, pin_message, admin_only, allow_leave, created_by, updated_at, is_active`

func roomB2I(v bool) int {
	if v {
		return 1
	}
	return 0
}

func roomNormalizeRole(role string) string {
	switch strings.ToUpper(strings.TrimSpace(role)) {
	case "O", "A", "M":
		return strings.ToUpper(strings.TrimSpace(role))
	default:
		return "M"
	}
}

func scanRoom(row interface{ Scan(dest ...any) error }) (*Room, error) {
	var r Room
	var adminOnly, allowLeave, active int
	if err := row.Scan(&r.Key, &r.Name, &r.PhotoKey, &r.PinMessage, &adminOnly, &allowLeave, &r.CreatedBy, &r.UpdatedAt, &active); err != nil {
		return nil, err
	}
	r.AdminOnly = adminOnly != 0
	r.AllowLeave = allowLeave != 0
	r.IsActive = active != 0
	return &r, nil
}

// CreateRoom inserts a room (or recreates a previously deactivated one) and
// makes ownerID an active owner. Recreating an inactive room clears stale
// membership rows so prior members do not silently regain access.
func (s *Store) CreateRoom(room Room, ownerID int64) error {
	room.Key = strings.TrimSpace(room.Key)
	if room.Key == "" {
		return errors.New("room key is required")
	}
	if ownerID <= 0 {
		return ErrUserNotFound
	}
	if room.CreatedBy <= 0 {
		room.CreatedBy = ownerID
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingActive int
	err = tx.QueryRow(`SELECT is_active FROM rooms WHERE room_key = ?`, room.Key).Scan(&existingActive)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && existingActive == 0 {
		if _, err := tx.Exec(`UPDATE room_members SET is_active = 0 WHERE room_key = ?`, room.Key); err != nil {
			return err
		}
	}

	if _, err := tx.Exec(`INSERT INTO rooms (room_key, name, photo_key, pin_message, admin_only, allow_leave, created_by, updated_at, is_active)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1)
		ON CONFLICT(room_key) DO UPDATE SET
			name = excluded.name,
			photo_key = excluded.photo_key,
			pin_message = excluded.pin_message,
			admin_only = excluded.admin_only,
			allow_leave = excluded.allow_leave,
			created_by = excluded.created_by,
			updated_at = excluded.updated_at,
			is_active = 1`,
		room.Key, room.Name, room.PhotoKey, room.PinMessage, roomB2I(room.AdminOnly), roomB2I(room.AllowLeave), room.CreatedBy, room.UpdatedAt); err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO room_members (room_key, user_id, role, notify, last_seen_at, is_active)
		VALUES (?, ?, 'O', 1, '', 1)
		ON CONFLICT(room_key, user_id) DO UPDATE SET role = 'O', notify = 1, last_seen_at = '', is_active = 1`,
		room.Key, ownerID); err != nil {
		return err
	}
	return tx.Commit()
}

// GetRoom returns a room by canonical room key, including inactive rooms.
func (s *Store) GetRoom(key string) (*Room, error) {
	row := s.db.QueryRow(`SELECT `+roomCols+` FROM rooms WHERE room_key = ? COLLATE NOCASE`, key)
	r, err := scanRoom(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRoomNotFound
	}
	return r, err
}

// ListRoomsForUser returns active rooms where the user has an active membership.
func (s *Store) ListRoomsForUser(userID int64) ([]Room, error) {
	rows, err := s.db.Query(`SELECT r.room_key, r.name, r.photo_key, r.pin_message, r.admin_only, r.allow_leave, r.created_by, r.updated_at, r.is_active
		FROM rooms r
		INNER JOIN room_members m ON m.room_key = r.room_key
		WHERE m.user_id = ? AND m.is_active = 1 AND r.is_active = 1
		ORDER BY r.room_key`, userID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Room
	for rows.Next() {
		r, err := scanRoom(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func scanRoomMember(row interface{ Scan(dest ...any) error }) (*RoomMember, error) {
	var m RoomMember
	var notify, active int
	if err := row.Scan(&m.RoomKey, &m.UserID, &m.Role, &notify, &m.LastSeenAt, &active, &m.DisplayName); err != nil {
		return nil, err
	}
	m.Notify = notify != 0
	m.IsActive = active != 0
	return &m, nil
}

const roomMemberCols = `m.room_key, m.user_id, m.role, m.notify, m.last_seen_at, m.is_active, COALESCE(u.display_name, '')`

// GetRoomMember returns a membership row (active or inactive) with the user's
// display name populated.
func (s *Store) GetRoomMember(roomKey string, userID int64) (*RoomMember, error) {
	row := s.db.QueryRow(`SELECT `+roomMemberCols+`
		FROM room_members m
		LEFT JOIN users u ON u.id = m.user_id
		WHERE m.room_key = ? AND m.user_id = ?`, roomKey, userID)
	m, err := scanRoomMember(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrRoomMemberNotFound
	}
	return m, err
}

// ListRoomMembers returns the active membership rows for a room, ordered by user id.
func (s *Store) ListRoomMembers(roomKey string) ([]RoomMember, error) {
	rows, err := s.db.Query(`SELECT `+roomMemberCols+`
		FROM room_members m
		LEFT JOIN users u ON u.id = m.user_id
		WHERE m.room_key = ? AND m.is_active = 1
		ORDER BY m.user_id`, roomKey)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []RoomMember
	for rows.Next() {
		m, err := scanRoomMember(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *m)
	}
	return out, rows.Err()
}

// SaveRoomConfig atomically updates room settings and replaces the active
// membership list. Existing rows keep notify/last_seen_at; members omitted from
// the list are deactivated.
func (s *Store) SaveRoomConfig(room Room, members []RoomMember) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var active int
	err = tx.QueryRow(`SELECT is_active FROM rooms WHERE room_key = ?`, room.Key).Scan(&active)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRoomNotFound
	}
	if err != nil {
		return err
	}
	if active == 0 {
		return ErrRoomNotFound
	}

	if _, err := tx.Exec(`UPDATE rooms SET name = ?, photo_key = ?, pin_message = ?, admin_only = ?, allow_leave = ?, updated_at = ?
		WHERE room_key = ?`,
		room.Name, room.PhotoKey, room.PinMessage, roomB2I(room.AdminOnly), roomB2I(room.AllowLeave), room.UpdatedAt, room.Key); err != nil {
		return err
	}
	if _, err := tx.Exec(`UPDATE room_members SET is_active = 0 WHERE room_key = ? AND is_active = 1`, room.Key); err != nil {
		return err
	}
	seen := make(map[int64]bool, len(members))
	for _, m := range members {
		if m.UserID <= 0 || seen[m.UserID] {
			continue
		}
		seen[m.UserID] = true
		role := roomNormalizeRole(m.Role)
		if _, err := tx.Exec(`INSERT INTO room_members (room_key, user_id, role, notify, last_seen_at, is_active)
			VALUES (?, ?, ?, 1, '', 1)
			ON CONFLICT(room_key, user_id) DO UPDATE SET role = excluded.role, is_active = 1`,
			room.Key, m.UserID, role); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// EnsureRoomMember adds a user to a room as role if absent, or reactivates an
// inactive membership with role. Existing active memberships keep their role.
func (s *Store) EnsureRoomMember(roomKey string, userID int64, role string) error {
	role = roomNormalizeRole(role)
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingRole string
	var active int
	err = tx.QueryRow(`SELECT role, is_active FROM room_members WHERE room_key = ? AND user_id = ?`, roomKey, userID).Scan(&existingRole, &active)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		if _, err := tx.Exec(`INSERT INTO room_members (room_key, user_id, role, notify, last_seen_at, is_active)
			VALUES (?, ?, ?, 1, '', 1)`, roomKey, userID, role); err != nil {
			return err
		}
	case err != nil:
		return err
	case active == 0:
		if _, err := tx.Exec(`UPDATE room_members SET role = ?, is_active = 1 WHERE room_key = ? AND user_id = ?`, role, roomKey, userID); err != nil {
			return err
		}
	default:
		// Already active: preserve the existing role.
	}
	return tx.Commit()
}

// SetRoomMemberActive activates or deactivates one membership row.
func (s *Store) SetRoomMemberActive(roomKey string, userID int64, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE room_members SET is_active = ? WHERE room_key = ? AND user_id = ?`, roomB2I(active), roomKey, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrRoomMemberNotFound
	}
	return nil
}

// RemoveRoomMember deactivates a membership row.
func (s *Store) RemoveRoomMember(roomKey string, userID int64) error {
	return s.SetRoomMemberActive(roomKey, userID, false)
}

// SetRoomActive activates or deactivates a room row. Deactivating a room also
// deactivates its member rows atomically.
func (s *Store) SetRoomActive(roomKey string, active bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.Exec(`UPDATE rooms SET is_active = ? WHERE room_key = ?`, roomB2I(active), roomKey)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrRoomNotFound
	}
	if !active {
		if _, err := tx.Exec(`UPDATE room_members SET is_active = 0 WHERE room_key = ? AND is_active = 1`, roomKey); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteRoom marks a room inactive (soft delete).
func (s *Store) DeleteRoom(roomKey string) error {
	return s.SetRoomActive(roomKey, false)
}

// UnarchiveRoom reactivates a previously archived room and restores active
// memberships for its active users. If no active owner exists after restoring,
// created_by (or fallbackOwnerID) is ensured as an active owner so the room is
// never left ownerless.
func (s *Store) UnarchiveRoom(roomKey string, fallbackOwnerID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var createdBy int64
	err = tx.QueryRow(`SELECT created_by FROM rooms WHERE room_key = ? COLLATE NOCASE`, roomKey).Scan(&createdBy)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrRoomNotFound
	}
	if err != nil {
		return err
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	if _, err := tx.Exec(`UPDATE rooms SET is_active = 1, updated_at = ? WHERE room_key = ? COLLATE NOCASE`, now, roomKey); err != nil {
		return err
	}
	// Reactivate prior members who are still active users.
	if _, err := tx.Exec(`UPDATE room_members SET is_active = 1
		WHERE room_key = ? COLLATE NOCASE
		  AND user_id IN (SELECT id FROM users WHERE is_active = 1)`, roomKey); err != nil {
		return err
	}
	var ownerCount int
	if err := tx.QueryRow(`SELECT COUNT(*) FROM room_members WHERE room_key = ? COLLATE NOCASE AND is_active = 1 AND UPPER(role) = 'O'`, roomKey).Scan(&ownerCount); err != nil {
		return err
	}
	if ownerCount == 0 {
		ownerID := int64(0)
		for _, cand := range []int64{createdBy, fallbackOwnerID} {
			if cand <= 0 {
				continue
			}
			var active int
			if qerr := tx.QueryRow(`SELECT is_active FROM users WHERE id = ?`, cand).Scan(&active); qerr == nil && active != 0 {
				ownerID = cand
				break
			}
		}
		if ownerID > 0 {
			if _, err := tx.Exec(`INSERT INTO room_members (room_key, user_id, role, notify, last_seen_at, is_active)
				VALUES (?, ?, 'O', 1, '', 1)
				ON CONFLICT(room_key, user_id) DO UPDATE SET role = 'O', is_active = 1`, roomKey, ownerID); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

// SetRoomMemberNotify updates one member's notification preference.
func (s *Store) SetRoomMemberNotify(roomKey string, userID int64, notify bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE room_members SET notify = ? WHERE room_key = ? AND user_id = ?`, roomB2I(notify), roomKey, userID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrRoomMemberNotFound
	}
	return nil
}

// SetRoomMemberLastSeen records the last read timestamp (UTC) for an active member.
func (s *Store) SetRoomMemberLastSeen(roomKey string, userID int64, at string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE room_members SET last_seen_at = ? WHERE room_key = ? AND user_id = ? AND is_active = 1`, at, roomKey, userID)
	return err
}

// ListRoomSeenSince returns active member user ids whose last_seen_at is at or
// after since (UTC "2006-01-02 15:04:05").
func (s *Store) ListRoomSeenSince(roomKey, since string) ([]int64, error) {
	if since == "" {
		return nil, nil
	}
	rows, err := s.db.Query(`SELECT user_id FROM room_members
		WHERE room_key = ? AND is_active = 1 AND last_seen_at <> '' AND last_seen_at >= ?
		ORDER BY user_id`, roomKey, since)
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

func roomUpdatedAt(updatedAt []string) string {
	if len(updatedAt) > 0 && strings.TrimSpace(updatedAt[0]) != "" {
		return updatedAt[0]
	}
	return time.Now().UTC().Format("2006-01-02 15:04:05")
}

// UpdateRoomPin stores a room pin payload and updates updated_at (defaults to now).
func (s *Store) UpdateRoomPin(roomKey, pinMessage string, updatedAt ...string) error {
	return s.updateRoomField(roomKey, `pin_message`, pinMessage, roomUpdatedAt(updatedAt))
}

// UpdateRoomPhotoKey stores a room photo key and updates updated_at (defaults to now).
func (s *Store) UpdateRoomPhotoKey(roomKey, photoKey string, updatedAt ...string) error {
	return s.updateRoomField(roomKey, `photo_key`, photoKey, roomUpdatedAt(updatedAt))
}

func (s *Store) updateRoomField(roomKey, column, value, updatedAt string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var query string
	switch column {
	case "photo_key":
		query = `UPDATE rooms SET photo_key = ?, updated_at = ? WHERE room_key = ? AND is_active = 1`
	case "pin_message":
		query = `UPDATE rooms SET pin_message = ?, updated_at = ? WHERE room_key = ? AND is_active = 1`
	default:
		return errors.New("unsupported room field")
	}
	res, err := s.db.Exec(query, value, updatedAt, roomKey)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrRoomNotFound
	}
	return nil
}
