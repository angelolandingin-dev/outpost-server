// Package store is Outpost Server's durable state (SQLite via modernc.org/sqlite).
package store

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrUserExists   = errors.New("user already exists")
	ErrUserNotFound = errors.New("user not found")
	ErrBadPassword  = errors.New("invalid credentials")
)

const pbkdf2Iterations = 120000

type User struct {
	ID              int64
	Username        string
	DisplayName     string
	GroupName       string
	Email           string
	Phone           string
	Title           string
	Role            string // "" member, "M" manager, "A" admin
	PhotoKey        string
	PersonalMessage string
	IsActive        bool
	CreatedAt       string
}

type OfflineMessage struct {
	Seq       int64
	ToUser    int64
	FromJID   string
	Stanza    string
	CreatedAt string
}

type Store struct {
	db *sql.DB
	mu sync.Mutex
}

func Open(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	dsn := path + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE COLLATE NOCASE,
			password_hash TEXT NOT NULL,
			display_name TEXT NOT NULL DEFAULT '',
			group_name TEXT NOT NULL DEFAULT '',
			email TEXT NOT NULL DEFAULT '',
			phone TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT '',
			photo_key TEXT NOT NULL DEFAULT '',
			personal_message TEXT NOT NULL DEFAULT '',
			is_active INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		)`,
		`CREATE TABLE IF NOT EXISTS offline_messages (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			to_user INTEGER NOT NULL,
			from_jid TEXT NOT NULL DEFAULT '',
			stanza TEXT NOT NULL,
			created_at TEXT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_offline_to_user ON offline_messages(to_user, seq)`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return err
		}
	}
	return nil
}

func hashPassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, pbkdf2Iterations, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", pbkdf2Iterations, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

func checkPassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, password, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// CreateUser inserts a new user. DisplayName defaults to the login name and
// Username is lowercased for case-insensitive lookups.
func (s *Store) CreateUser(u User, password string) (int64, error) {
	u.Username = strings.ToLower(strings.TrimSpace(u.Username))
	if u.Username == "" {
		return 0, errors.New("username is required")
	}
	if password == "" {
		return 0, errors.New("password is required")
	}
	if strings.TrimSpace(u.DisplayName) == "" {
		u.DisplayName = u.Username
	}
	u.Role = strings.ToUpper(strings.TrimSpace(u.Role))
	hash, err := hashPassword(password)
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`INSERT INTO users (username, password_hash, display_name, group_name, email, phone, title, role, photo_key, personal_message, is_active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		u.Username, hash, u.DisplayName, u.GroupName, u.Email, u.Phone, u.Title, u.Role, u.PhotoKey, u.PersonalMessage, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return 0, ErrUserExists
		}
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) SetPassword(login, password string) error {
	u, err := s.GetUserByLogin(login)
	if err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	_, err = s.db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, u.ID)
	return err
}

const userCols = `id, username, display_name, group_name, email, phone, title, role, photo_key, personal_message, is_active, created_at`

func scanUser(row interface{ Scan(dest ...any) error }) (*User, error) {
	var u User
	var active int
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.GroupName, &u.Email, &u.Phone, &u.Title, &u.Role, &u.PhotoKey, &u.PersonalMessage, &active, &u.CreatedAt)
	if err != nil {
		return nil, err
	}
	u.IsActive = active != 0
	return &u, nil
}

// GetUserByID looks up a user by numeric server id.
func (s *Store) GetUserByID(id int64) (*User, error) {
	row := s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ?`, id)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

// GetUserByLogin accepts a numeric id, a bare JID local part ("87" or "87@a"),
// or a username. Usernames are matched case-insensitively.
func (s *Store) GetUserByLogin(login string) (*User, error) {
	login = strings.TrimSpace(login)
	login = strings.TrimPrefix(login, "@")
	if login == "" {
		return nil, ErrUserNotFound
	}
	// Full JID or user@domain suffix.
	if at := strings.Index(login, "@"); at > 0 {
		if _, err := strconv.ParseInt(login[:at], 10, 64); err == nil {
			if u, err := s.GetUserByID(mustParseInt(login[:at])); err == nil {
				return u, nil
			}
		}
		login = login[:at]
	}
	if id, err := strconv.ParseInt(login, 10, 64); err == nil {
		if u, err := s.GetUserByID(id); err == nil {
			return u, nil
		}
	}
	row := s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE username = ? COLLATE NOCASE`, login)
	u, err := scanUser(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUserNotFound
	}
	return u, err
}

func mustParseInt(s string) int64 {
	v, _ := strconv.ParseInt(s, 10, 64)
	return v
}

func (s *Store) VerifyPassword(login, password string) (*User, error) {
	u, err := s.GetUserByLogin(login)
	if err != nil {
		return nil, err
	}
	if !u.IsActive {
		return nil, ErrBadPassword
	}
	var hash string
	if err := s.db.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, u.ID).Scan(&hash); err != nil {
		return nil, err
	}
	if !checkPassword(hash, password) {
		return nil, ErrBadPassword
	}
	return u, nil
}

func (s *Store) ListUsers() ([]User, error) {
	rows, err := s.db.Query(`SELECT ` + userCols + ` FROM users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []User
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *u)
	}
	return out, rows.Err()
}

// UpdateProfile stores editable profile fields for a user.
func (s *Store) UpdateProfile(id int64, displayName, groupName, email, phone, title, photoKey, personalMessage string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE users SET display_name = ?, group_name = ?, email = ?, phone = ?, title = ?, photo_key = ?, personal_message = ? WHERE id = ?`,
		displayName, groupName, email, phone, title, photoKey, personalMessage, id)
	return err
}

func (s *Store) UpdatePersonalMessage(id int64, pm string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE users SET personal_message = ? WHERE id = ?`, pm, id)
	return err
}

// QueueOffline stores a stanza for a user who has no live connection.
func (s *Store) QueueOffline(toUser int64, fromJID, stanza string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`INSERT INTO offline_messages (to_user, from_jid, stanza, created_at) VALUES (?, ?, ?, ?)`,
		toUser, fromJID, stanza, time.Now().UTC().Format(time.RFC3339))
	return err
}

// TakeOffline returns and removes all queued stanzas for a user.
func (s *Store) TakeOffline(toUser int64) ([]OfflineMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()
	rows, err := tx.Query(`SELECT seq, to_user, from_jid, stanza, created_at FROM offline_messages WHERE to_user = ? ORDER BY seq`, toUser)
	if err != nil {
		return nil, err
	}
	var out []OfflineMessage
	for rows.Next() {
		var m OfflineMessage
		if err := rows.Scan(&m.Seq, &m.ToUser, &m.FromJID, &m.Stanza, &m.CreatedAt); err != nil {
			rows.Close()
			return nil, err
		}
		out = append(out, m)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(`DELETE FROM offline_messages WHERE to_user = ?`, toUser); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}
