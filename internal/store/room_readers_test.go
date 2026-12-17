package store

import (
	"database/sql"
	"path/filepath"
	"reflect"
	"testing"
)

func TestRoomReadersMigrateFromV6(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v6.db")
	raw, err := sql.Open("sqlite", sqliteDSN(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	_, err = raw.Exec(`
		CREATE TABLE users (id INTEGER PRIMARY KEY);
		CREATE TABLE read_receipts (
			user_id INTEGER NOT NULL,
			msg_id TEXT NOT NULL,
			rmtype TEXT NOT NULL,
			room_key TEXT NOT NULL DEFAULT '',
			actor_uid INTEGER NOT NULL DEFAULT 0,
			actor_name TEXT NOT NULL DEFAULT '',
			updated_at TEXT NOT NULL,
			PRIMARY KEY (user_id, msg_id, rmtype)
		);
		INSERT INTO users (id) VALUES (1), (2);
		INSERT INTO read_receipts (user_id, msg_id, rmtype, room_key, actor_uid, actor_name, updated_at)
			VALUES (1, 'old-room-msg', 'R', 'room1@conference.a', 2, 'Bob', '2026-12-16 10:00:00');
		INSERT INTO read_receipts (user_id, msg_id, rmtype, room_key, actor_uid, actor_name, updated_at)
			VALUES (1, 'dm1', 'R', '', 2, 'Bob', '2026-12-16 10:00:01');
		PRAGMA user_version = 6;
	`)
	if err != nil {
		_ = raw.Close()
		t.Fatalf("seed v6: %v", err)
	}
	_ = raw.Close()

	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open migrate: %v", err)
	}
	defer st.Close()
	readers, err := st.ListRoomReadersSince(1, "")
	if err != nil || len(readers) != 1 || readers[0].MsgID != "old-room-msg" || readers[0].ReaderName != "Bob" || readers[0].RoomKey != "room1@conference.a" {
		t.Fatalf("migrated room_readers = %+v, %v", readers, err)
	}
	recs, err := st.ListReadReceiptsSince(1, "")
	if err != nil || len(recs) != 1 || recs[0].MsgID != "dm1" || recs[0].RMType != "R" {
		t.Fatalf("remaining read_receipts = %+v, %v", recs, err)
	}
}

func TestRoomReadersStoreAndAggregation(t *testing.T) {
	st, alice, bob, carol := openHistoryStore(t)
	const room = "room1@conference.a"
	if _, err := st.InsertMessageIfAbsent(&StoredMessage{
		MsgID: "m1", ConvoType: "room", ConvoKey: room, SenderID: alice, Body: "hello", CreatedAt: "2026-12-16 09:59:00",
	}, nil); err != nil {
		t.Fatalf("insert room message: %v", err)
	}

	if changed, err := st.UpsertRoomReader(alice, room, "m1", bob, "Bob", "2026-12-16 10:00:00"); err != nil || !changed {
		t.Fatalf("UpsertRoomReader bob = %v, %v; want changed", changed, err)
	}
	if changed, err := st.UpsertRoomReader(alice, room, "m1", bob, "Bob", "2026-12-16 10:05:00"); err != nil || changed {
		t.Fatalf("duplicate UpsertRoomReader bob = %v, %v; want unchanged", changed, err)
	}
	if changed, err := st.UpsertRoomReader(alice, room, "m1", carol, "Carol", "2026-12-16 10:01:00"); err != nil || !changed {
		t.Fatalf("UpsertRoomReader carol = %v, %v; want changed", changed, err)
	}
	if changed, err := st.UpsertRoomReader(alice, room, "m1", carol, "Carol B", "2026-12-16 10:02:00"); err != nil || !changed {
		t.Fatalf("rename UpsertRoomReader carol = %v, %v; want changed", changed, err)
	}

	readers, err := st.ListRoomReadersSince(alice, "")
	if err != nil || len(readers) != 2 {
		t.Fatalf("ListRoomReadersSince = %+v, %v", readers, err)
	}
	if readers[0].ReaderUID != bob || readers[0].ReaderName != "Bob" || readers[0].SeenAt != "2026-12-16 10:00:00" {
		t.Fatalf("first reader = %+v", readers[0])
	}
	if readers[1].ReaderUID != carol || readers[1].ReaderName != "Carol B" || readers[1].SeenAt != "2026-12-16 10:01:00" {
		t.Fatalf("second reader = %+v", readers[1])
	}
	recent, err := st.ListRoomReadersSince(alice, "2026-12-16 10:00:00")
	if err != nil || len(recent) != 1 || recent[0].ReaderUID != carol {
		t.Fatalf("ListRoomReadersSince since = %+v, %v", recent, err)
	}
	if other, _ := st.ListRoomReadersSince(bob, ""); len(other) != 0 {
		t.Fatalf("reader rows leaked to another owner: %+v", other)
	}

	names, err := st.RoomReadersForMessages(alice, []string{"m1", "m1", "missing"})
	if err != nil {
		t.Fatalf("RoomReadersForMessages: %v", err)
	}
	if !reflect.DeepEqual(names["m1"], []string{"Bob", "Carol B"}) {
		t.Fatalf("RoomReadersForMessages[m1] = %v", names["m1"])
	}
	if len(names["missing"]) != 0 {
		t.Fatalf("unexpected readers for missing message: %v", names["missing"])
	}

	owners, err := st.RoomMessageOwners(room, []string{"m1", "missing"})
	if err != nil || owners["m1"] != alice || len(owners) != 1 {
		t.Fatalf("RoomMessageOwners = %+v, %v", owners, err)
	}

	// Deleting a reader removes their room_readers rows during user cleanup.
	if err := st.DeleteUser(bob); err != nil {
		t.Fatalf("DeleteUser bob: %v", err)
	}
	readers, _ = st.ListRoomReadersSince(alice, "")
	if len(readers) != 1 || readers[0].ReaderUID != carol {
		t.Fatalf("readers after bob delete = %+v", readers)
	}
}
