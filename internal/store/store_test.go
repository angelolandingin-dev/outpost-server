package store

import (
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestOpenSafePathAndSchemaVersion(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "dir with spaces #1")
	dbPath := filepath.Join(dir, "outpost #test.db")
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open(%q): %v", dbPath, err)
	}
	defer st.Close()

	ver, err := st.SchemaVersion()
	if err != nil {
		t.Fatalf("SchemaVersion: %v", err)
	}
	if ver != schemaVersion {
		t.Fatalf("SchemaVersion = %d, want %d", ver, schemaVersion)
	}
}

func TestPasswordHashingLegacyAndTimingDefense(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "auth.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	uid, err := st.CreateUser(User{Username: "alice", DisplayName: "Alice"}, "secret-123")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Verify newly created user uses 600,000 iterations.
	var storedHash string
	if err := st.db.QueryRow(`SELECT password_hash FROM users WHERE id = ?`, uid).Scan(&storedHash); err != nil {
		t.Fatalf("query hash: %v", err)
	}
	if !strings.HasPrefix(storedHash, "pbkdf2-sha256$600000$") {
		t.Fatalf("stored hash = %q, want 600000 iterations", storedHash)
	}

	// Verify legacy 120,000-iteration hashes still verify.
	legacyHash, err := hashPasswordWithIterations("legacy-pass", 120000)
	if err != nil {
		t.Fatalf("hashPasswordWithIterations: %v", err)
	}
	if !checkPassword(legacyHash, "legacy-pass") {
		t.Fatal("legacy 120k hash failed verification")
	}

	// SetPassword rejects empty.
	if err := st.SetPassword("alice", ""); err == nil {
		t.Fatal("SetPassword accepted empty password")
	}
	if err := st.SetPassword("alice", "new-pass"); err != nil {
		t.Fatalf("SetPassword: %v", err)
	}
	if _, err := st.VerifyPassword("alice", "new-pass"); err != nil {
		t.Fatalf("VerifyPassword new-pass: %v", err)
	}
	if _, err := st.VerifyPassword("nonexistent", "anything"); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("unknown user err = %v, want ErrBadPassword", err)
	}

	// Inactive user cannot authenticate and is excluded from active queries.
	if err := st.SetUserActive(uid, false); err != nil {
		t.Fatalf("SetUserActive: %v", err)
	}
	if _, err := st.VerifyPassword("alice", "new-pass"); !errors.Is(err, ErrBadPassword) {
		t.Fatalf("inactive user verify err = %v, want ErrBadPassword", err)
	}
	if _, err := st.GetActiveUserByID(uid); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("GetActiveUserByID inactive err = %v, want ErrUserNotFound", err)
	}
	active, err := st.ListActiveUsers()
	if err != nil || len(active) != 0 {
		t.Fatalf("ListActiveUsers = %v, %v; want empty", active, err)
	}
	all, err := st.ListUsers()
	if err != nil || len(all) != 1 {
		t.Fatalf("ListUsers = %v, %v; want 1", all, err)
	}
}

func TestOfflineDurableListDeleteAndForeignKey(t *testing.T) {
	st, err := Open(filepath.Join(t.TempDir(), "off.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	// Foreign key rejects queueing for nonexistent user.
	if err := st.QueueOffline(999, "1@a/om", "<message/>"); err == nil {
		t.Fatal("expected foreign key error for nonexistent recipient")
	}

	uid, err := st.CreateUser(User{Username: "bob"}, "bob-pass")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	if err := st.QueueOffline(uid, "1@a/om", "<message id='1'><body>one</body></message>"); err != nil {
		t.Fatalf("QueueOffline 1: %v", err)
	}
	if err := st.QueueOffline(uid, "1@a/om", "<message id='2'><body>two</body></message>"); err != nil {
		t.Fatalf("QueueOffline 2: %v", err)
	}

	// ListOffline does not delete messages.
	msgs, err := st.ListOffline(uid)
	if err != nil || len(msgs) != 2 {
		t.Fatalf("ListOffline = %d, %v; want 2", len(msgs), err)
	}
	msgsAgain, err := st.ListOffline(uid)
	if err != nil || len(msgsAgain) != 2 {
		t.Fatalf("second ListOffline = %d, %v; want 2", len(msgsAgain), err)
	}

	// Delete only the first message; second remains durable.
	if err := st.DeleteOfflineIDs(uid, []int64{msgs[0].Seq}); err != nil {
		t.Fatalf("DeleteOfflineIDs: %v", err)
	}
	rem, err := st.ListOffline(uid)
	if err != nil || len(rem) != 1 || rem[0].Seq != msgs[1].Seq {
		t.Fatalf("remaining = %+v, err=%v", rem, err)
	}
}

func TestMigrateFromLegacyV0Database(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "legacy.db")
	rawDB, err := sql.Open("sqlite", sqliteDSN(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	// Simulate v0.1.0 schema without FK, gender, or photo_data, plus an orphan offline row.
	_, err = rawDB.Exec(`
		CREATE TABLE users (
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
		);
		CREATE TABLE offline_messages (
			seq INTEGER PRIMARY KEY AUTOINCREMENT,
			to_user INTEGER NOT NULL,
			from_jid TEXT NOT NULL DEFAULT '',
			stanza TEXT NOT NULL,
			created_at TEXT NOT NULL
		);
		INSERT INTO users (id, username, password_hash, display_name, created_at) VALUES (1, 'alice', 'h', 'Alice', '2026-01-01T00:00:00Z');
		INSERT INTO offline_messages (to_user, from_jid, stanza, created_at) VALUES (1, '2@a/om', '<message/>', '2026-01-01T00:00:00Z');
		INSERT INTO offline_messages (to_user, from_jid, stanza, created_at) VALUES (999, '2@a/om', '<message/>', '2026-01-01T00:00:00Z');
	`)
	_ = rawDB.Close()
	if err != nil {
		t.Fatalf("seed legacy db: %v", err)
	}

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrated db: %v", err)
	}
	defer st.Close()

	ver, _ := st.SchemaVersion()
	if ver != schemaVersion {
		t.Fatalf("migrated SchemaVersion = %d, want %d", ver, schemaVersion)
	}
	msgs, err := st.ListOffline(1)
	if err != nil || len(msgs) != 1 {
		t.Fatalf("migrated offline for user 1: %+v, %v", msgs, err)
	}
	if err := st.QueueOffline(999, "1@a/om", "<message/>"); err == nil {
		t.Fatal("expected FK enforcement after v0 migration")
	}
}

func TestOfflineQueueByteCapAndPBKDF2Semaphore(t *testing.T) {
	if MaxOfflineBytesPerUser != 64<<20 {
		t.Fatalf("MaxOfflineBytesPerUser = %d, want %d", MaxOfflineBytesPerUser, 64<<20)
	}
	if wantCap := max(2, runtime.NumCPU()); cap(pbkdf2Sem) != wantCap {
		t.Fatalf("cap(pbkdf2Sem) = %d, want %d", cap(pbkdf2Sem), wantCap)
	}

	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()
	uid, err := st.CreateUser(User{Username: "capuser"}, "secret-pass")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	st.maxOfflineBytesPerUser = 200

	msg := "<message>" + strings.Repeat("a", 80) + "</message>" // 99 bytes
	if err := st.QueueOffline(uid, "1@a", msg); err != nil {
		t.Fatalf("first QueueOffline: %v", err)
	}
	if err := st.QueueOffline(uid, "1@a", msg); err != nil {
		t.Fatalf("second QueueOffline: %v", err)
	}
	// Third message pushes total bytes to 297 > 200 even though count is only 2.
	if err := st.QueueOffline(uid, "1@a", msg); !errors.Is(err, ErrOfflineQueueFull) {
		t.Fatalf("third QueueOffline err = %v, want ErrOfflineQueueFull", err)
	}
	if err := st.QueueOfflineFile(uid, "1@a", msg, OfflineFile{
		OfferID:   "o1",
		TargetUID: uid,
		Path:      "p",
		Size:      10,
		Hash:      "h",
		SID:       "s",
		CreatedAt: "2026-01-01T00:00:00Z",
		ExpiresAt: "2026-01-02T00:00:00Z",
	}); !errors.Is(err, ErrOfflineQueueFull) {
		t.Fatalf("QueueOfflineFile over byte cap err = %v, want ErrOfflineQueueFull", err)
	}
}

func TestWALConcurrentReadersAndUserSettingsCap(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "wal.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	uid, err := st.CreateUser(User{Username: "alice", DisplayName: "Alice"}, "secret")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	// Verify v8 indexes exist.
	for _, idx := range []string{"idx_read_receipts_user_updated", "idx_room_readers_owner_msg"} {
		var name string
		if err := st.db.QueryRow(`SELECT name FROM sqlite_master WHERE type='index' AND name=?`, idx).Scan(&name); err != nil {
			t.Fatalf("missing expected index %s: %v", idx, err)
		}
	}

	// Concurrent readers and writers on WAL DB should not hit SQLITE_BUSY.
	errCh := make(chan error, 16)
	for w := 0; w < 2; w++ {
		go func(worker int) {
			for i := 0; i < 25; i++ {
				if _, err := st.InsertMessageIfAbsent(&StoredMessage{
					MsgID:     fmt.Sprintf("w%d_%d", worker, i),
					ConvoType: "dm",
					ConvoKey:  fmt.Sprintf("%d:%d", uid, uid),
					SenderID:  uid,
					Body:      "concurrent",
				}, nil); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}(w)
	}
	for r := 0; r < 6; r++ {
		go func() {
			for i := 0; i < 25; i++ {
				if _, err := st.ListMessagesForUserSince(uid, "2000-01-01 00:00:00", 50); err != nil {
					errCh <- err
					return
				}
			}
			errCh <- nil
		}()
	}
	for i := 0; i < 8; i++ {
		if err := <-errCh; err != nil {
			t.Fatalf("concurrent WAL error: %v", err)
		}
	}

	// User settings row & size cap enforcement.
	if err := st.UpsertUserSettings(uid, map[string]string{
		"huge": strings.Repeat("x", MaxUserSettingValueBytes+1),
	}, ""); !errors.Is(err, ErrUserSettingsLimitExceeded) {
		t.Fatalf("oversized setting value err = %v, want ErrUserSettingsLimitExceeded", err)
	}
	bigMap := make(map[string]string, MaxUserSettingsPerUser+1)
	for i := 0; i <= MaxUserSettingsPerUser; i++ {
		bigMap[fmt.Sprintf("k%04d", i)] = `"v"`
	}
	if err := st.UpsertUserSettings(uid, bigMap, ""); !errors.Is(err, ErrUserSettingsLimitExceeded) {
		t.Fatalf("over-row-cap settings err = %v, want ErrUserSettingsLimitExceeded", err)
	}
}
