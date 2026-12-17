package store

import (
	"database/sql"
	"errors"
	"sort"
	"strings"
	"time"
)

var (
	ErrLastAdmin = errors.New("cannot remove or disable the last active admin")
)

// RoomSummary extends Room with its active member count for admin listings.
type RoomSummary struct {
	Room
	MemberCount int
}

// StoreStats holds aggregate database metrics for the admin console.
type StoreStats struct {
	TotalUsers       int
	ActiveUsers      int
	AdminUsers       int
	ActiveRooms      int
	TotalRooms       int
	TotalMessages    int
	OfflineMessages  int
	OfflineFiles     int
	OfflineFileBytes int64
	Groups           []string
}

// HasAdminUser reports whether at least one active user has role "A".
func (s *Store) HasAdminUser() (bool, error) {
	var count int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM users WHERE is_active = 1 AND UPPER(role) = 'A'`).Scan(&count); err != nil {
		return false, err
	}
	return count > 0, nil
}

// FirstActiveAdmin returns the lowest-ID active user with role "A".
func (s *Store) FirstActiveAdmin() (*User, error) {
	row := s.db.QueryRow(`SELECT ` + userCols + ` FROM users WHERE is_active = 1 AND UPPER(role) = 'A' ORDER BY id LIMIT 1`)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

// UpdateUserAdmin updates admin-editable fields on a user account while
// preventing removal or deactivation of the last active administrator.
func (s *Store) UpdateUserAdmin(u User) error {
	if u.ID <= 0 {
		return errors.New("user id is required")
	}
	role := strings.ToUpper(strings.TrimSpace(u.Role))
	if role != "" && role != "M" && role != "A" {
		return errors.New("invalid role: must be empty, M, or A")
	}
	u.Role = role

	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingUsername, existingRole string
	var existingActive int
	err = tx.QueryRow(`SELECT username, role, is_active FROM users WHERE id = ?`, u.ID).
		Scan(&existingUsername, &existingRole, &existingActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}

	wasActiveAdmin := existingActive != 0 && strings.EqualFold(strings.TrimSpace(existingRole), "A")
	willBeActiveAdmin := u.IsActive && strings.EqualFold(u.Role, "A")
	if wasActiveAdmin && !willBeActiveAdmin {
		var adminCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE is_active = 1 AND UPPER(role) = 'A'`).Scan(&adminCount); err != nil {
			return err
		}
		if adminCount <= 1 {
			return errors.New("cannot remove or disable the last active admin")
		}
	}

	displayName := strings.TrimSpace(u.DisplayName)
	if displayName == "" {
		displayName = existingUsername
	}
	activeInt := 0
	if u.IsActive {
		activeInt = 1
	}
	if _, err := tx.Exec(`UPDATE users
		SET display_name = ?, group_name = ?, role = ?, email = ?, phone = ?, title = ?, personal_message = ?, is_active = ?
		WHERE id = ?`,
		displayName, strings.TrimSpace(u.GroupName), u.Role,
		strings.TrimSpace(u.Email), strings.TrimSpace(u.Phone), strings.TrimSpace(u.Title),
		u.PersonalMessage, activeInt, u.ID); err != nil {
		return err
	}
	return tx.Commit()
}

// DeleteUser permanently deletes a user account and dependent rows inside a
// single transaction. It refuses to delete the last active admin.
//
// Foreign-key handling for schema v1..v7:
//   - room_members, offline_messages, offline_files, starred_messages, dm_pins,
//     read_receipts, room_readers, user_settings are deleted explicitly (in
//     addition to ON DELETE CASCADE).
//   - rooms.created_by references users(id) without cascade: ownership of any
//     room created by the deleted user is transferred to another remaining
//     active room member, an active admin, or another remaining user; if no
//     other user exists in the database, those rooms are deleted.
//   - messages.sender_id references users(id) without cascade: messages authored
//     by the deleted user are deleted so authorship is never falsely reassigned.
func (s *Store) DeleteUser(id int64) error {
	if id <= 0 {
		return ErrUserNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	var existingRole string
	var existingActive int
	err = tx.QueryRow(`SELECT role, is_active FROM users WHERE id = ?`, id).Scan(&existingRole, &existingActive)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUserNotFound
	}
	if err != nil {
		return err
	}
	if existingActive != 0 && strings.EqualFold(strings.TrimSpace(existingRole), "A") {
		var adminCount int
		if err := tx.QueryRow(`SELECT COUNT(*) FROM users WHERE is_active = 1 AND UPPER(role) = 'A'`).Scan(&adminCount); err != nil {
			return err
		}
		if adminCount <= 1 {
			return errors.New("cannot delete the last active admin")
		}
	}

	// Reassign rooms.created_by (FK without ON DELETE CASCADE) before removing the user.
	rows, err := tx.Query(`SELECT room_key FROM rooms WHERE created_by = ?`, id)
	if err != nil {
		return err
	}
	var ownedRooms []string
	for rows.Next() {
		var rk string
		if err := rows.Scan(&rk); err != nil {
			_ = rows.Close()
			return err
		}
		ownedRooms = append(ownedRooms, rk)
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return err
	}
	_ = rows.Close()

	var fallbackOwner int64
	if len(ownedRooms) > 0 {
		err = tx.QueryRow(`SELECT id FROM users WHERE id <> ? ORDER BY CASE WHEN is_active = 1 AND UPPER(role) = 'A' THEN 0 WHEN is_active = 1 THEN 1 ELSE 2 END, id LIMIT 1`, id).Scan(&fallbackOwner)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	for _, rk := range ownedRooms {
		var replacement int64
		err = tx.QueryRow(`SELECT user_id FROM room_members WHERE room_key = ? AND user_id <> ? AND is_active = 1
			ORDER BY CASE UPPER(role) WHEN 'O' THEN 0 WHEN 'A' THEN 1 ELSE 2 END, user_id LIMIT 1`, rk, id).Scan(&replacement)
		if errors.Is(err, sql.ErrNoRows) {
			replacement = fallbackOwner
		} else if err != nil {
			return err
		}
		if replacement > 0 {
			if _, err := tx.Exec(`UPDATE rooms SET created_by = ? WHERE room_key = ?`, replacement, rk); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(`DELETE FROM rooms WHERE room_key = ?`, rk); err != nil {
				return err
			}
		}
	}

	// Remove rows referencing users(id) cleanly in dependency order.
	cleanupQueries := []string{
		`DELETE FROM room_members WHERE user_id = ?`,
		`DELETE FROM offline_files WHERE target_uid = ?`,
		`DELETE FROM offline_messages WHERE to_user = ?`,
		`DELETE FROM starred_messages WHERE user_id = ?`,
		`DELETE FROM dm_pins WHERE user_id = ? OR peer_id = ?`,
		`DELETE FROM read_receipts WHERE user_id = ?`,
		`DELETE FROM room_readers WHERE owner_uid = ? OR reader_uid = ?`,
		`DELETE FROM user_settings WHERE user_id = ?`,
		`DELETE FROM messages WHERE sender_id = ?`,
	}
	for _, q := range cleanupQueries {
		if strings.Count(q, "?") == 2 {
			if _, err := tx.Exec(q, id, id); err != nil {
				return err
			}
		} else {
			if _, err := tx.Exec(q, id); err != nil {
				return err
			}
		}
	}

	res, err := tx.Exec(`DELETE FROM users WHERE id = ?`, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrUserNotFound
	}
	return tx.Commit()
}

// ListAllRooms returns all rooms (active first) with their active member counts.
func (s *Store) ListAllRooms() ([]RoomSummary, error) {
	rows, err := s.db.Query(`SELECT r.room_key, r.name, r.photo_key, r.pin_message, r.admin_only, r.allow_leave, r.created_by, r.updated_at, r.is_active,
		COALESCE((SELECT COUNT(*) FROM room_members m WHERE m.room_key = r.room_key AND m.is_active = 1), 0) AS member_count
		FROM rooms r
		ORDER BY r.is_active DESC, r.updated_at DESC, r.room_key ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]RoomSummary, 0)
	for rows.Next() {
		var rs RoomSummary
		var adminOnly, allowLeave, active int
		if err := rows.Scan(&rs.Key, &rs.Name, &rs.PhotoKey, &rs.PinMessage, &adminOnly, &allowLeave, &rs.CreatedBy, &rs.UpdatedAt, &active, &rs.MemberCount); err != nil {
			return nil, err
		}
		rs.AdminOnly = adminOnly != 0
		rs.AllowLeave = allowLeave != 0
		rs.IsActive = active != 0
		out = append(out, rs)
	}
	return out, rows.Err()
}

// Stats returns aggregate user, room, message, and offline queue counts along
// with the sorted list of distinct non-empty department/group names.
func (s *Store) Stats() (StoreStats, error) {
	st := StoreStats{Groups: []string{}}
	if err := s.db.QueryRow(`SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0),
		COALESCE(SUM(CASE WHEN is_active = 1 AND UPPER(role) = 'A' THEN 1 ELSE 0 END), 0)
		FROM users`).Scan(&st.TotalUsers, &st.ActiveUsers, &st.AdminUsers); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT
		COUNT(*),
		COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0)
		FROM rooms`).Scan(&st.TotalRooms, &st.ActiveRooms); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM messages`).Scan(&st.TotalMessages); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM offline_messages`).Scan(&st.OfflineMessages); err != nil {
		return st, err
	}
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size), 0) FROM offline_files`).Scan(&st.OfflineFiles, &st.OfflineFileBytes); err != nil {
		return st, err
	}
	rows, err := s.db.Query(`SELECT DISTINCT TRIM(group_name) FROM users WHERE TRIM(group_name) <> ''`)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var g string
		if err := rows.Scan(&g); err != nil {
			return st, err
		}
		st.Groups = append(st.Groups, g)
	}
	if err := rows.Err(); err != nil {
		return st, err
	}
	sort.Slice(st.Groups, func(i, j int) bool {
		li, lj := strings.ToLower(st.Groups[i]), strings.ToLower(st.Groups[j])
		if li != lj {
			return li < lj
		}
		return st.Groups[i] < st.Groups[j]
	})
	return st, nil
}

// PurgeOfflineFiles deletes either all offline_files (when all is true) or only
// expired entries (expires_at <= now) along with their matching offline_messages
// rows, returning the removed records so the caller can remove their files on disk.
func (s *Store) PurgeOfflineFiles(all bool) ([]OfflineFile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.Query(`SELECT offer_id, seq, target_uid, path, size, hash, sid, created_at, expires_at FROM offline_files ORDER BY created_at`)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339)
	var toDelete []OfflineFile
	for rows.Next() {
		var f OfflineFile
		if err := rows.Scan(&f.OfferID, &f.Seq, &f.TargetUID, &f.Path, &f.Size, &f.Hash, &f.SID, &f.CreatedAt, &f.ExpiresAt); err != nil {
			_ = rows.Close()
			return nil, err
		}
		if all {
			toDelete = append(toDelete, f)
			continue
		}
		if exp, err := time.Parse(time.RFC3339, strings.TrimSpace(f.ExpiresAt)); err == nil {
			if !exp.After(now) {
				toDelete = append(toDelete, f)
			}
		} else if strings.TrimSpace(f.ExpiresAt) != "" && strings.TrimSpace(f.ExpiresAt) <= nowStr {
			toDelete = append(toDelete, f)
		}
	}
	if err := rows.Err(); err != nil {
		_ = rows.Close()
		return nil, err
	}
	_ = rows.Close()

	for _, f := range toDelete {
		if _, err := tx.Exec(`DELETE FROM offline_files WHERE offer_id = ?`, f.OfferID); err != nil {
			return nil, err
		}
		if f.Seq > 0 {
			if _, err := tx.Exec(`DELETE FROM offline_messages WHERE seq = ?`, f.Seq); err != nil {
				return nil, err
			}
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return toDelete, nil
}

// ClearOfflineMessages deletes queued offline_messages for userID (or for all
// users when userID <= 0) that are not referenced by persisted offline_files.
func (s *Store) ClearOfflineMessages(userID int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var (
		res sql.Result
		err error
	)
	if userID > 0 {
		res, err = s.db.Exec(`DELETE FROM offline_messages WHERE to_user = ? AND seq NOT IN (SELECT seq FROM offline_files WHERE seq > 0)`, userID)
	} else {
		res, err = s.db.Exec(`DELETE FROM offline_messages WHERE seq NOT IN (SELECT seq FROM offline_files WHERE seq > 0)`)
	}
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
