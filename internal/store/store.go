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
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite"
)

var (
	ErrUserExists       = errors.New("user already exists")
	ErrUserNotFound     = errors.New("user not found")
	ErrBadPassword      = errors.New("invalid credentials")
	ErrOfflineQueueFull = errors.New("offline message queue is full")
)

const (
	pbkdf2Iterations       = 600000
	MaxOfflinePerUser      = 5000
	MaxOfflineBytesPerUser = 64 << 20 // 64 MiB
	schemaVersion          = 9
)

var (
	dummySalt = []byte("outpost-dummy-salt-v2")
	pbkdf2Sem = make(chan struct{}, max(2, runtime.NumCPU()))
)

func derivePBKDF2Key(password string, salt []byte, iter, keyLen int) ([]byte, error) {
	pbkdf2Sem <- struct{}{}
	defer func() { <-pbkdf2Sem }()
	return pbkdf2.Key(sha256.New, password, salt, iter, keyLen)
}

type User struct {
	ID              int64
	Username        string
	DisplayName     string
	GroupName       string
	Gender          string
	Email           string
	Phone           string
	Title           string
	Role            string // "" member, "M" manager, "A" admin
	PhotoKey        string
	PhotoData       string // optional base64 photo payload from vCard SET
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

type OfflineFile struct {
	OfferID   string
	Seq       int64
	TargetUID int64
	Path      string
	Size      int64
	Hash      string
	SID       string
	CreatedAt string
	ExpiresAt string
	FromJID   string
	Stanza    string
}

type Store struct {
	db                     *sql.DB
	mu                     sync.Mutex
	maxOfflineBytesPerUser int64
}

func (s *Store) maxOfflineBytes() int64 {
	if s.maxOfflineBytesPerUser > 0 {
		return s.maxOfflineBytesPerUser
	}
	return MaxOfflineBytesPerUser
}

func sqliteDSN(path string) string {
	if path == ":memory:" {
		return ":memory:?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)"
	}
	slash := filepath.ToSlash(path)
	parts := strings.Split(slash, "/")
	for i, p := range parts {
		// Preserve Windows drive letter segment (e.g. "C:").
		if i == 0 && len(p) == 2 && p[1] == ':' {
			continue
		}
		parts[i] = url.PathEscape(p)
	}
	return "file:" + strings.Join(parts, "/") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
}

func Open(path string) (*Store, error) {
	if path != ":memory:" {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, err
		}
	}
	db, err := sql.Open("sqlite", sqliteDSN(path))
	if err != nil {
		return nil, err
	}
	if path == ":memory:" {
		// In-memory SQLite databases are per-connection; keep a single shared conn.
		db.SetMaxOpenConns(1)
	} else {
		// File-backed WAL databases allow concurrent readers while s.mu serializes writers.
		maxOpen := max(4, runtime.NumCPU())
		db.SetMaxOpenConns(maxOpen)
		db.SetMaxIdleConns(4)
	}
	s := &Store{db: db}
	if err := s.migrate(); err != nil {
		_ = db.Close()
		return nil, err
	}
	if path != ":memory:" {
		_ = os.Chmod(path, 0o600)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) SchemaVersion() (int, error) {
	var v int
	if err := s.db.QueryRow(`PRAGMA user_version`).Scan(&v); err != nil {
		return 0, err
	}
	return v, nil
}

func (s *Store) hasColumn(table, column string) (bool, error) {
	return hasColumnQuery(s.db, table, column)
}

func hasColumnQuery(q interface {
	Query(query string, args ...any) (*sql.Rows, error)
}, table, column string) (bool, error) {
	rows, err := q.Query(fmt.Sprintf(`PRAGMA table_info(%s)`, table))
	if err != nil {
		return false, err
	}
	defer rows.Close()
	for rows.Next() {
		var cid int
		var name, ctype string
		var notnull, pk int
		var dflt sql.NullString
		if err := rows.Scan(&cid, &name, &ctype, &notnull, &dflt, &pk); err != nil {
			return false, err
		}
		if strings.EqualFold(name, column) {
			return true, nil
		}
	}
	return false, rows.Err()
}

func (s *Store) runMigrationTx(version int, fn func(tx *sql.Tx) error) error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := fn(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(fmt.Sprintf(`PRAGMA user_version = %d`, version)); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) tableExists(table string) (bool, error) {
	return tableExistsQuery(s.db, table)
}

func tableExistsQuery(q interface {
	QueryRow(query string, args ...any) *sql.Row
}, table string) (bool, error) {
	var name string
	err := q.QueryRow(`SELECT name FROM sqlite_master WHERE type='table' AND name=?`, table).Scan(&name)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

func (s *Store) migrate() error {
	cur, err := s.SchemaVersion()
	if err != nil {
		return err
	}
	if cur >= schemaVersion {
		return nil
	}

	if cur < 1 {
		if _, err := s.db.Exec(`CREATE TABLE IF NOT EXISTS users (
			id INTEGER PRIMARY KEY AUTOINCREMENT,
			username TEXT NOT NULL UNIQUE COLLATE NOCASE,
			password_hash TEXT NOT NULL,
			display_name TEXT NOT NULL DEFAULT '',
			group_name TEXT NOT NULL DEFAULT '',
			gender TEXT NOT NULL DEFAULT '',
			email TEXT NOT NULL DEFAULT '',
			phone TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL DEFAULT '',
			photo_key TEXT NOT NULL DEFAULT '',
			photo_data TEXT NOT NULL DEFAULT '',
			personal_message TEXT NOT NULL DEFAULT '',
			is_active INTEGER NOT NULL DEFAULT 1,
			created_at TEXT NOT NULL
		)`); err != nil {
			return err
		}

		// Rebuild legacy v0 offline_messages table if it existed without a foreign key.
		offlineExists, err := s.tableExists("offline_messages")
		if err != nil {
			return err
		}
		if offlineExists {
			tx, err := s.db.Begin()
			if err != nil {
				return err
			}
			if _, err := tx.Exec(`CREATE TABLE offline_messages_new (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				to_user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				from_jid TEXT NOT NULL DEFAULT '',
				stanza TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`); err != nil {
				_ = tx.Rollback()
				return err
			}
			if _, err := tx.Exec(`INSERT INTO offline_messages_new (seq, to_user, from_jid, stanza, created_at)
				SELECT o.seq, o.to_user, o.from_jid, o.stanza, o.created_at
				FROM offline_messages o
				INNER JOIN users u ON u.id = o.to_user`); err != nil {
				_ = tx.Rollback()
				return err
			}
			if _, err := tx.Exec(`DROP TABLE offline_messages`); err != nil {
				_ = tx.Rollback()
				return err
			}
			if _, err := tx.Exec(`ALTER TABLE offline_messages_new RENAME TO offline_messages`); err != nil {
				_ = tx.Rollback()
				return err
			}
			if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_offline_to_user ON offline_messages(to_user, seq)`); err != nil {
				_ = tx.Rollback()
				return err
			}
			if err := tx.Commit(); err != nil {
				return err
			}
		} else {
			if _, err := s.db.Exec(`CREATE TABLE offline_messages (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				to_user INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				from_jid TEXT NOT NULL DEFAULT '',
				stanza TEXT NOT NULL,
				created_at TEXT NOT NULL
			)`); err != nil {
				return err
			}
			if _, err := s.db.Exec(`CREATE INDEX IF NOT EXISTS idx_offline_to_user ON offline_messages(to_user, seq)`); err != nil {
				return err
			}
		}
		if _, err := s.db.Exec(`PRAGMA user_version = 1`); err != nil {
			return err
		}
		cur = 1
	}

	if cur < 2 {
		hasGender, err := s.hasColumn("users", "gender")
		if err != nil {
			return err
		}
		if !hasGender {
			if _, err := s.db.Exec(`ALTER TABLE users ADD COLUMN gender TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
		hasPhotoData, err := s.hasColumn("users", "photo_data")
		if err != nil {
			return err
		}
		if !hasPhotoData {
			if _, err := s.db.Exec(`ALTER TABLE users ADD COLUMN photo_data TEXT NOT NULL DEFAULT ''`); err != nil {
				return err
			}
		}
		if _, err := s.db.Exec(`PRAGMA user_version = 2`); err != nil {
			return err
		}
		cur = 2
	}

	if cur < 3 {
		v3 := []string{
			`CREATE TABLE IF NOT EXISTS rooms (
				room_key TEXT PRIMARY KEY,
				name TEXT NOT NULL,
				photo_key TEXT NOT NULL DEFAULT '',
				pin_message TEXT NOT NULL DEFAULT '',
				admin_only INTEGER NOT NULL DEFAULT 0,
				allow_leave INTEGER NOT NULL DEFAULT 1,
				created_by INTEGER NOT NULL REFERENCES users(id),
				updated_at TEXT NOT NULL,
				is_active INTEGER NOT NULL DEFAULT 1
			)`,
			`CREATE TABLE IF NOT EXISTS room_members (
				room_key TEXT NOT NULL REFERENCES rooms(room_key) ON DELETE CASCADE,
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				role TEXT NOT NULL DEFAULT 'M',
				notify INTEGER NOT NULL DEFAULT 1,
				last_seen_at TEXT NOT NULL DEFAULT '',
				is_active INTEGER NOT NULL DEFAULT 1,
				PRIMARY KEY (room_key, user_id)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_room_members_user ON room_members(user_id, is_active)`,
		}
		if err := s.runMigrationTx(3, func(tx *sql.Tx) error {
			for _, q := range v3 {
				if _, err := tx.Exec(q); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 3
	}

	if cur < 4 {
		v4 := []string{
			`CREATE TABLE IF NOT EXISTS messages (
				id INTEGER PRIMARY KEY AUTOINCREMENT,
				msg_id TEXT NOT NULL,
				convo_type TEXT NOT NULL,
				convo_key TEXT NOT NULL,
				sender_id INTEGER NOT NULL REFERENCES users(id),
				recipient_id INTEGER,
				body TEXT NOT NULL,
				reply_to TEXT NOT NULL DEFAULT '',
				is_file INTEGER NOT NULL DEFAULT 0,
				file_meta TEXT NOT NULL DEFAULT '',
				is_edited INTEGER NOT NULL DEFAULT 0,
				is_deleted INTEGER NOT NULL DEFAULT 0,
				reactions_json TEXT NOT NULL DEFAULT '{}',
				ack_required INTEGER NOT NULL DEFAULT 0,
				acked_by_json TEXT NOT NULL DEFAULT '{}',
				created_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_messages_convo ON messages(convo_type, convo_key, id)`,
			`CREATE INDEX IF NOT EXISTS idx_messages_msgid ON messages(msg_id)`,
			`CREATE TABLE IF NOT EXISTS starred_messages (
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				msg_id TEXT NOT NULL,
				convo_key TEXT NOT NULL DEFAULT '',
				body TEXT NOT NULL DEFAULT '',
				mtype TEXT NOT NULL DEFAULT '',
				is_file INTEGER NOT NULL DEFAULT 0,
				is_room INTEGER NOT NULL DEFAULT 0,
				created_at TEXT NOT NULL,
				PRIMARY KEY (user_id, msg_id)
			)`,
			`CREATE TABLE IF NOT EXISTS dm_pins (
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				peer_id INTEGER NOT NULL,
				pin_message TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL,
				PRIMARY KEY (user_id, peer_id)
			)`,
			`CREATE TABLE IF NOT EXISTS read_receipts (
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				msg_id TEXT NOT NULL,
				rmtype TEXT NOT NULL,
				updated_at TEXT NOT NULL,
				PRIMARY KEY (user_id, msg_id, rmtype)
			)`,
			`CREATE TABLE IF NOT EXISTS user_settings (
				user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				setting_key TEXT NOT NULL,
				setting_value TEXT NOT NULL DEFAULT '',
				updated_at TEXT NOT NULL,
				PRIMARY KEY (user_id, setting_key)
			)`,
		}
		if err := s.runMigrationTx(4, func(tx *sql.Tx) error {
			for _, q := range v4 {
				if _, err := tx.Exec(q); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 4
	}

	if cur < 5 {
		v5 := []string{
			`CREATE TABLE IF NOT EXISTS offline_files (
				offer_id TEXT PRIMARY KEY,
				seq INTEGER NOT NULL DEFAULT 0,
				target_uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				path TEXT NOT NULL,
				size INTEGER NOT NULL,
				hash TEXT NOT NULL,
				sid TEXT NOT NULL,
				created_at TEXT NOT NULL,
				expires_at TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_offline_files_target ON offline_files(target_uid)`,
			`CREATE INDEX IF NOT EXISTS idx_offline_files_expires ON offline_files(expires_at)`,
		}
		if err := s.runMigrationTx(5, func(tx *sql.Tx) error {
			for _, q := range v5 {
				if _, err := tx.Exec(q); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 5
	}

	if cur < 6 {
		alters := []struct{ table, column, ddl string }{
			{"read_receipts", "room_key", `ALTER TABLE read_receipts ADD COLUMN room_key TEXT NOT NULL DEFAULT ''`},
			{"read_receipts", "actor_uid", `ALTER TABLE read_receipts ADD COLUMN actor_uid INTEGER NOT NULL DEFAULT 0`},
			{"read_receipts", "actor_name", `ALTER TABLE read_receipts ADD COLUMN actor_name TEXT NOT NULL DEFAULT ''`},
			{"messages", "votes", `ALTER TABLE messages ADD COLUMN votes TEXT NOT NULL DEFAULT ''`},
		}
		if err := s.runMigrationTx(6, func(tx *sql.Tx) error {
			for _, a := range alters {
				has, err := hasColumnQuery(tx, a.table, a.column)
				if err != nil {
					return err
				}
				if !has {
					if _, err := tx.Exec(a.ddl); err != nil {
						return err
					}
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 6
	}

	if cur < 7 {
		v7 := []string{
			`CREATE TABLE IF NOT EXISTS room_readers (
				owner_uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				room_key TEXT NOT NULL,
				msg_id TEXT NOT NULL,
				reader_uid INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
				reader_name TEXT NOT NULL DEFAULT '',
				seen_at TEXT NOT NULL,
				PRIMARY KEY (room_key, msg_id, reader_uid)
			)`,
			`CREATE INDEX IF NOT EXISTS idx_room_readers_owner_seen ON room_readers(owner_uid, seen_at)`,
			// Preserve the single-reader room receipts stored in read_receipts
			// before the dedicated per-reader table existed.
			`INSERT OR IGNORE INTO room_readers (owner_uid, room_key, msg_id, reader_uid, reader_name, seen_at)
				SELECT user_id, room_key, msg_id, actor_uid, actor_name, updated_at FROM read_receipts
				WHERE rmtype = 'R' AND room_key <> '' AND actor_uid > 0`,
			`DELETE FROM read_receipts WHERE rmtype = 'R' AND room_key <> '' AND actor_uid > 0`,
		}
		if err := s.runMigrationTx(7, func(tx *sql.Tx) error {
			for _, q := range v7 {
				if _, err := tx.Exec(q); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 7
	}

	if cur < 8 {
		if err := s.runMigrationTx(8, func(tx *sql.Tx) error {
			hasMessages, err := tableExistsQuery(tx, "messages")
			if err != nil {
				return err
			}
			if hasMessages {
				hasMod, err := hasColumnQuery(tx, "messages", "modified_at")
				if err != nil {
					return err
				}
				if !hasMod {
					if _, err := tx.Exec(`ALTER TABLE messages ADD COLUMN modified_at TEXT NOT NULL DEFAULT ''`); err != nil {
						return err
					}
				}
				for _, q := range []string{
					`UPDATE messages SET modified_at = created_at WHERE modified_at = ''`,
					`CREATE INDEX IF NOT EXISTS idx_messages_dm_sender ON messages(convo_type, sender_id, id)`,
					`CREATE INDEX IF NOT EXISTS idx_messages_dm_recipient ON messages(convo_type, recipient_id, id)`,
					`CREATE INDEX IF NOT EXISTS idx_messages_modified ON messages(modified_at, id)`,
				} {
					if _, err := tx.Exec(q); err != nil {
						return err
					}
				}
			}
			if ok, err := tableExistsQuery(tx, "read_receipts"); err != nil {
				return err
			} else if ok {
				if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_read_receipts_user_updated ON read_receipts(user_id, updated_at)`); err != nil {
					return err
				}
			}
			if ok, err := tableExistsQuery(tx, "room_readers"); err != nil {
				return err
			} else if ok {
				if _, err := tx.Exec(`CREATE INDEX IF NOT EXISTS idx_room_readers_owner_msg ON room_readers(owner_uid, msg_id)`); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 8
	}

	if cur < 9 {
		if err := s.runMigrationTx(9, func(tx *sql.Tx) error {
			hasMessages, err := tableExistsQuery(tx, "messages")
			if err != nil {
				return err
			}
			if !hasMessages {
				return nil
			}
			v9 := []string{
				`CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5(
					body,
					file_meta,
					content='messages',
					content_rowid='id',
					tokenize='unicode61'
				)`,
				`CREATE TRIGGER IF NOT EXISTS messages_fts_ai AFTER INSERT ON messages BEGIN
					INSERT INTO messages_fts(rowid, body, file_meta) VALUES (new.id, new.body, new.file_meta);
				END`,
				`CREATE TRIGGER IF NOT EXISTS messages_fts_ad AFTER DELETE ON messages BEGIN
					INSERT INTO messages_fts(messages_fts, rowid, body, file_meta) VALUES ('delete', old.id, old.body, old.file_meta);
				END`,
				`CREATE TRIGGER IF NOT EXISTS messages_fts_au AFTER UPDATE OF body, file_meta, is_deleted ON messages BEGIN
					INSERT INTO messages_fts(messages_fts, rowid, body, file_meta) VALUES ('delete', old.id, old.body, old.file_meta);
					INSERT INTO messages_fts(rowid, body, file_meta) VALUES (new.id, new.body, new.file_meta);
				END`,
				`INSERT INTO messages_fts(messages_fts) VALUES('rebuild')`,
			}
			for _, q := range v9 {
				if _, err := tx.Exec(q); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		cur = 9
	}

	return nil
}

func hashPassword(password string) (string, error) {
	return hashPasswordWithIterations(password, pbkdf2Iterations)
}

func hashPasswordWithIterations(password string, iter int) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	key, err := derivePBKDF2Key(password, salt, iter, 32)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iter, base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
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
	got, err := derivePBKDF2Key(password, salt, iter, len(want))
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
	res, err := s.db.Exec(`INSERT INTO users (username, password_hash, display_name, group_name, gender, email, phone, title, role, photo_key, photo_data, personal_message, is_active, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)`,
		u.Username, hash, u.DisplayName, u.GroupName, u.Gender, u.Email, u.Phone, u.Title, u.Role, u.PhotoKey, u.PhotoData, u.PersonalMessage, time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return 0, ErrUserExists
		}
		return 0, err
	}
	return res.LastInsertId()
}

func (s *Store) SetPassword(login, password string) error {
	if password == "" {
		return errors.New("password is required")
	}
	u, err := s.GetUserByLogin(login)
	if err != nil {
		return err
	}
	hash, err := hashPassword(password)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err = s.db.Exec(`UPDATE users SET password_hash = ? WHERE id = ?`, hash, u.ID)
	return err
}

func (s *Store) SetUserActive(id int64, active bool) error {
	v := 0
	if active {
		v = 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	res, err := s.db.Exec(`UPDATE users SET is_active = ? WHERE id = ?`, v, id)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return ErrUserNotFound
	}
	return nil
}

const userCols = `id, username, display_name, group_name, gender, email, phone, title, role, photo_key, photo_data, personal_message, is_active, created_at`

func scanUser(row interface{ Scan(dest ...any) error }) (*User, error) {
	var u User
	var active int
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.GroupName, &u.Gender, &u.Email, &u.Phone, &u.Title, &u.Role, &u.PhotoKey, &u.PhotoData, &u.PersonalMessage, &active, &u.CreatedAt)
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

// GetUsersByIDs fetches users matching ids in chunked queries to avoid N+1 lookups.
func (s *Store) GetUsersByIDs(ids []int64) (map[int64]User, error) {
	out := make(map[int64]User, len(ids))
	if len(ids) == 0 {
		return out, nil
	}
	seen := make(map[int64]struct{}, len(ids))
	unique := make([]int64, 0, len(ids))
	for _, id := range ids {
		if id <= 0 {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		seen[id] = struct{}{}
		unique = append(unique, id)
	}
	const chunkSize = 400
	for start := 0; start < len(unique); start += chunkSize {
		end := start + chunkSize
		if end > len(unique) {
			end = len(unique)
		}
		chunk := unique[start:end]
		placeholders := make([]string, len(chunk))
		args := make([]any, len(chunk))
		for i, id := range chunk {
			placeholders[i] = "?"
			args[i] = id
		}
		rows, err := s.db.Query(`SELECT `+userCols+` FROM users WHERE id IN (`+strings.Join(placeholders, ",")+`)`, args...)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			u, err := scanUser(rows)
			if err != nil {
				_ = rows.Close()
				return nil, err
			}
			out[u.ID] = *u
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return nil, err
		}
		_ = rows.Close()
	}
	return out, nil
}

// GetActiveUserByID looks up an active user by numeric server id.
func (s *Store) GetActiveUserByID(id int64) (*User, error) {
	row := s.db.QueryRow(`SELECT `+userCols+` FROM users WHERE id = ? AND is_active = 1`, id)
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
	if at := strings.Index(login, "@"); at > 0 {
		if id, err := strconv.ParseInt(login[:at], 10, 64); err == nil {
			if u, err := s.GetUserByID(id); err == nil {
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

func (s *Store) VerifyPassword(login, password string) (*User, error) {
	u, err := s.GetUserByLogin(login)
	if err != nil {
		// Run dummy PBKDF2 to equalize response timing against user enumeration.
		_, _ = derivePBKDF2Key(password, dummySalt, pbkdf2Iterations, 32)
		if errors.Is(err, ErrUserNotFound) {
			return nil, ErrBadPassword
		}
		return nil, err
	}
	if !u.IsActive {
		_, _ = derivePBKDF2Key(password, dummySalt, pbkdf2Iterations, 32)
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
	return s.listUsersQuery(`SELECT ` + userCols + ` FROM users ORDER BY id`)
}

func (s *Store) ListActiveUsers() ([]User, error) {
	return s.listUsersQuery(`SELECT ` + userCols + ` FROM users WHERE is_active = 1 ORDER BY id`)
}

func (s *Store) listUsersQuery(query string) ([]User, error) {
	rows, err := s.db.Query(query)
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
func (s *Store) UpdateProfile(u User) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.db.Exec(`UPDATE users SET display_name = ?, group_name = ?, gender = ?, email = ?, phone = ?, title = ?, photo_key = ?, photo_data = ?, personal_message = ? WHERE id = ?`,
		u.DisplayName, u.GroupName, u.Gender, u.Email, u.Phone, u.Title, u.PhotoKey, u.PhotoData, u.PersonalMessage, u.ID)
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
	var count int
	var totalBytes int64
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(stanza AS BLOB))), 0) FROM offline_messages WHERE to_user = ?`, toUser).Scan(&count, &totalBytes); err != nil {
		return err
	}
	if count >= MaxOfflinePerUser || totalBytes+int64(len(stanza)) > s.maxOfflineBytes() {
		return ErrOfflineQueueFull
	}
	_, err := s.db.Exec(`INSERT INTO offline_messages (to_user, from_jid, stanza, created_at) VALUES (?, ?, ?, ?)`,
		toUser, fromJID, stanza, time.Now().UTC().Format(time.RFC3339))
	return err
}

// QueueOfflineFile atomically queues an offline SI offer stanza together with
// the persisted record for its stored file payload. The message seq is kept on
// the file record so expiry/removal can drop the matching queued stanza.
func (s *Store) QueueOfflineFile(toUser int64, fromJID, stanza string, f OfflineFile) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	var count int
	var totalBytes int64
	if err := s.db.QueryRow(`SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(stanza AS BLOB))), 0) FROM offline_messages WHERE to_user = ?`, toUser).Scan(&count, &totalBytes); err != nil {
		return err
	}
	if count >= MaxOfflinePerUser || totalBytes+int64(len(stanza)) > s.maxOfflineBytes() {
		return ErrOfflineQueueFull
	}
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := tx.Exec(`INSERT INTO offline_messages (to_user, from_jid, stanza, created_at) VALUES (?, ?, ?, ?)`,
		toUser, fromJID, stanza, now)
	if err != nil {
		return err
	}
	seq, err := res.LastInsertId()
	if err != nil {
		return err
	}
	if _, err := tx.Exec(`INSERT INTO offline_files (offer_id, seq, target_uid, path, size, hash, sid, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		f.OfferID, seq, toUser, f.Path, f.Size, f.Hash, f.SID, f.CreatedAt, f.ExpiresAt); err != nil {
		return err
	}
	return tx.Commit()
}

// ListOfflineFiles returns every persisted offline file offer, joined with
// its queued offline_messages metadata (from_jid, stanza) when present.
func (s *Store) ListOfflineFiles() ([]OfflineFile, error) {
	rows, err := s.db.Query(`SELECT f.offer_id, f.seq, f.target_uid, f.path, f.size, f.hash, f.sid, f.created_at, f.expires_at,
		COALESCE(m.from_jid, ''), COALESCE(m.stanza, '')
		FROM offline_files f
		LEFT JOIN offline_messages m ON m.seq = f.seq
		ORDER BY f.created_at`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OfflineFile
	for rows.Next() {
		var f OfflineFile
		if err := rows.Scan(&f.OfferID, &f.Seq, &f.TargetUID, &f.Path, &f.Size, &f.Hash, &f.SID, &f.CreatedAt, &f.ExpiresAt, &f.FromJID, &f.Stanza); err != nil {
			return nil, err
		}
		out = append(out, f)
	}
	return out, rows.Err()
}

// DeleteOfflineFile removes a persisted offline file record and its matching
// queued offline stanza (if still queued). It returns the removed record when
// one existed.
func (s *Store) DeleteOfflineFile(offerID string) (OfflineFile, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return OfflineFile{}, false, err
	}
	defer func() { _ = tx.Rollback() }()
	var f OfflineFile
	err = tx.QueryRow(`SELECT offer_id, seq, target_uid, path, size, hash, sid, created_at, expires_at FROM offline_files WHERE offer_id = ?`, offerID).
		Scan(&f.OfferID, &f.Seq, &f.TargetUID, &f.Path, &f.Size, &f.Hash, &f.SID, &f.CreatedAt, &f.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return OfflineFile{}, false, nil
	}
	if err != nil {
		return OfflineFile{}, false, err
	}
	if _, err := tx.Exec(`DELETE FROM offline_files WHERE offer_id = ?`, offerID); err != nil {
		return OfflineFile{}, false, err
	}
	if f.Seq > 0 {
		if _, err := tx.Exec(`DELETE FROM offline_messages WHERE seq = ?`, f.Seq); err != nil {
			return OfflineFile{}, false, err
		}
	}
	if err := tx.Commit(); err != nil {
		return OfflineFile{}, false, err
	}
	return f, true, nil
}

func (s *Store) OfflineFileBytesTotal() (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	err := s.db.QueryRow(`SELECT COALESCE(SUM(size), 0) FROM offline_files`).Scan(&total)
	return total, err
}

func (s *Store) OfflineFileBytesForUser(targetUID int64) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var total int64
	err := s.db.QueryRow(`SELECT COALESCE(SUM(size), 0) FROM offline_files WHERE target_uid = ?`, targetUID).Scan(&total)
	return total, err
}

// ListOffline returns all queued stanzas for a user in FIFO order without deleting them.
func (s *Store) ListOffline(toUser int64) ([]OfflineMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT seq, to_user, from_jid, stanza, created_at FROM offline_messages WHERE to_user = ? ORDER BY seq`, toUser)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []OfflineMessage
	for rows.Next() {
		var m OfflineMessage
		if err := rows.Scan(&m.Seq, &m.ToUser, &m.FromJID, &m.Stanza, &m.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// DeleteOfflineIDs removes the specified queued message sequence IDs for a user.
func (s *Store) DeleteOfflineIDs(toUser int64, seqs []int64) error {
	if len(seqs) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	stmt, err := tx.Prepare(`DELETE FROM offline_messages WHERE to_user = ? AND seq = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for _, seq := range seqs {
		if _, err := stmt.Exec(toUser, seq); err != nil {
			return err
		}
	}
	return tx.Commit()
}
