package store

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
)

func TestSearchMessagesFTS5AuthAndFilters(t *testing.T) {
	st, alice, bob, carol := openHistoryStore(t)
	ctx := context.Background()

	ver, err := st.SchemaVersion()
	if err != nil || ver != 9 {
		t.Fatalf("SchemaVersion = %d, %v; want 9", ver, err)
	}

	// Seed rooms:
	// - eng@conference.a: active, alice & bob are active members (carol is not)
	// - exec@conference.a: active, bob & carol are active members (alice is inactive member)
	// - old@conference.a: inactive room, alice is active member
	seedRooms := []string{
		`INSERT INTO rooms (room_key, name, created_by, updated_at, is_active) VALUES ('eng@conference.a', 'Engineering', 1, '2026-01-01 00:00:00', 1)`,
		`INSERT INTO rooms (room_key, name, created_by, updated_at, is_active) VALUES ('exec@conference.a', 'Executive', 2, '2026-01-01 00:00:00', 1)`,
		`INSERT INTO rooms (room_key, name, created_by, updated_at, is_active) VALUES ('old@conference.a', 'Archived', 1, '2026-01-01 00:00:00', 0)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('eng@conference.a', 1, 'O', 1)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('eng@conference.a', 2, 'M', 1)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('exec@conference.a', 1, 'M', 0)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('exec@conference.a', 2, 'O', 1)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('exec@conference.a', 3, 'M', 1)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('old@conference.a', 1, 'O', 1)`,
	}
	for _, q := range seedRooms {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatalf("seed rooms: %v", err)
		}
	}

	insert := func(m *StoredMessage) {
		t.Helper()
		ok, err := st.InsertMessageIfAbsent(m, nil)
		if err != nil || !ok {
			t.Fatalf("insert %s: ok=%v err=%v", m.MsgID, ok, err)
		}
	}

	// Visible to Alice:
	insert(&StoredMessage{
		MsgID: "dm_ab_1", ConvoType: "dm", ConvoKey: "1:2", SenderID: alice, RecipientID: bob,
		Body: "Check the quarterly roadmap at https://example.com/roadmap", CreatedAt: "2026-01-10 09:00:00",
	})
	insert(&StoredMessage{
		MsgID: "dm_ab_2", ConvoType: "dm", ConvoKey: "1:2", SenderID: bob, RecipientID: alice,
		Body: "Uploaded budget sheet", IsFile: true, FileMeta: `{"filename":"budget-q1.xlsx","size":"4096"}`,
		CreatedAt: "2026-01-15 12:30:00",
	})
	insert(&StoredMessage{
		MsgID: "room_eng_1", ConvoType: "room", ConvoKey: "eng@conference.a", SenderID: bob,
		Body: "Deploying quarterly release tonight", CreatedAt: "2026-01-20 18:00:00",
	})
	insert(&StoredMessage{
		MsgID: "dm_ab_del", ConvoType: "dm", ConvoKey: "1:2", SenderID: alice, RecipientID: bob,
		Body: "quarterly secret deleted", CreatedAt: "2026-01-21 10:00:00",
	})
	if ok, err := st.DeleteMessage("dm", "1:2", "dm_ab_del"); err != nil || !ok {
		t.Fatalf("DeleteMessage: %v %v", ok, err)
	}

	// NOT visible to Alice (authorization isolation):
	insert(&StoredMessage{
		MsgID: "dm_bc_secret", ConvoType: "dm", ConvoKey: "2:3", SenderID: bob, RecipientID: carol,
		Body: "quarterly private dm between bob and carol", CreatedAt: "2026-01-18 10:00:00",
	})
	insert(&StoredMessage{
		MsgID: "room_exec_secret", ConvoType: "room", ConvoKey: "exec@conference.a", SenderID: carol,
		Body: "quarterly executive salary plan", CreatedAt: "2026-01-19 10:00:00",
	})
	insert(&StoredMessage{
		MsgID: "room_old_secret", ConvoType: "room", ConvoKey: "old@conference.a", SenderID: alice,
		Body: "quarterly archived room note", CreatedAt: "2026-01-19 11:00:00",
	})

	// 1. FTS5 query + authorization isolation for Alice.
	res, err := st.SearchMessagesForUser(ctx, alice, SearchFilter{Query: "quarterly"})
	if err != nil {
		t.Fatalf("SearchMessagesForUser(alice, quarterly): %v", err)
	}
	if len(res) != 2 || res[0].MsgID != "room_eng_1" || res[1].MsgID != "dm_ab_1" {
		t.Fatalf("alice quarterly results = %+v; want [room_eng_1, dm_ab_1]", res)
	}

	// Carol cannot see eng@conference.a or alice<->bob DMs, only her own DM and exec room.
	res, err = st.SearchMessagesForUser(ctx, carol, SearchFilter{Query: "quarterly"})
	if err != nil {
		t.Fatalf("SearchMessagesForUser(carol, quarterly): %v", err)
	}
	if len(res) != 2 || res[0].MsgID != "room_exec_secret" || res[1].MsgID != "dm_bc_secret" {
		t.Fatalf("carol quarterly results = %+v; want [room_exec_secret, dm_bc_secret]", res)
	}

	// 2. Search by filename in file_meta via FTS5.
	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{Query: "budget-q1"})
	if err != nil {
		t.Fatalf("SearchMessagesForUser(filename): %v", err)
	}
	if len(res) != 1 || res[0].MsgID != "dm_ab_2" || res[0].FileName != "budget-q1.xlsx" {
		t.Fatalf("filename search = %+v; want dm_ab_2 with FileName budget-q1.xlsx", res)
	}

	// 3. EditMessage updates FTS5 index via trigger.
	if ok, err := st.EditMessage("dm", "1:2", "dm_ab_1", "Updated annual roadmap at https://example.com/roadmap"); err != nil || !ok {
		t.Fatalf("EditMessage: %v %v", ok, err)
	}
	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{Query: "annual"})
	if err != nil || len(res) != 1 || res[0].MsgID != "dm_ab_1" {
		t.Fatalf("after edit search 'annual' = %+v, %v", res, err)
	}
	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{Query: "quarterly"})
	if err != nil || len(res) != 1 || res[0].MsgID != "room_eng_1" {
		t.Fatalf("after edit search 'quarterly' = %+v, %v", res, err)
	}

	// 4. Filters: HasFile, HasLink, From, Convo, Before, After, Limit.
	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{HasFile: true})
	if err != nil || len(res) != 1 || res[0].MsgID != "dm_ab_2" {
		t.Fatalf("HasFile filter = %+v, %v", res, err)
	}

	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{HasLink: true})
	if err != nil || len(res) != 1 || res[0].MsgID != "dm_ab_1" {
		t.Fatalf("HasLink filter = %+v, %v", res, err)
	}

	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{From: "bob"})
	if err != nil || len(res) != 2 || res[0].MsgID != "room_eng_1" || res[1].MsgID != "dm_ab_2" {
		t.Fatalf("From=bob filter = %+v, %v", res, err)
	}

	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{Convo: "engineering"})
	if err != nil || len(res) != 1 || res[0].MsgID != "room_eng_1" {
		t.Fatalf("Convo=engineering filter = %+v, %v", res, err)
	}

	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{Convo: "bob"})
	if err != nil || len(res) != 2 || res[0].MsgID != "dm_ab_2" || res[1].MsgID != "dm_ab_1" {
		t.Fatalf("Convo=bob filter = %+v, %v", res, err)
	}

	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{After: "2026-01-12", Before: "2026-01-18"})
	if err != nil || len(res) != 1 || res[0].MsgID != "dm_ab_2" {
		t.Fatalf("After/Before filter = %+v, %v", res, err)
	}

	res, err = st.SearchMessagesForUser(ctx, alice, SearchFilter{Limit: 1})
	if err != nil || len(res) != 1 || res[0].MsgID != "room_eng_1" {
		t.Fatalf("Limit=1 = %+v, %v", res, err)
	}
}

func TestSchemaV9BackfillsExistingMessages(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "v8.db")

	// Open normally first to create schema, then downgrade to v8 without FTS5
	// and insert a pre-existing row to verify v9 backfill.
	st, err := Open(dbPath)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	alice, err := st.CreateUser(User{Username: "alice", DisplayName: "Alice"}, "alice-pass")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	bob, err := st.CreateUser(User{Username: "bob", DisplayName: "Bob"}, "bob-pass")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}
	_ = st.Close()

	rawDB, err := sql.Open("sqlite", sqliteDSN(dbPath))
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	for _, q := range []string{
		`DROP TRIGGER IF EXISTS messages_fts_ai`,
		`DROP TRIGGER IF EXISTS messages_fts_ad`,
		`DROP TRIGGER IF EXISTS messages_fts_au`,
		`DROP TABLE IF EXISTS messages_fts`,
		`PRAGMA user_version = 8`,
		`INSERT INTO messages (msg_id, convo_type, convo_key, sender_id, recipient_id, body, created_at, modified_at)
		 VALUES ('pre_v9', 'dm', '1:2', 1, 2, 'legacy backfill needle', '2026-01-05 08:00:00', '2026-01-05 08:00:00')`,
	} {
		if _, err := rawDB.Exec(q); err != nil {
			t.Fatalf("downgrade exec %q: %v", q, err)
		}
	}
	_ = rawDB.Close()

	// Re-open with Store.Open -> triggers v9 migration + backfill.
	st2, err := Open(dbPath)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	defer st2.Close()

	res, err := st2.SearchMessagesForUser(context.Background(), bob, SearchFilter{Query: "backfill"})
	if err != nil {
		t.Fatalf("SearchMessagesForUser after backfill: %v", err)
	}
	if len(res) != 1 || res[0].MsgID != "pre_v9" || res[0].SenderID != alice {
		t.Fatalf("backfill search = %+v; want pre_v9", res)
	}
}
