package store

import (
	"encoding/json"
	"path/filepath"
	"sync"
	"testing"
)

func openHistoryStore(t *testing.T) (*Store, int64, int64, int64) {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "history.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	alice, err := st.CreateUser(User{Username: "alice", DisplayName: "Alice"}, "alice-pass")
	if err != nil {
		t.Fatalf("CreateUser alice: %v", err)
	}
	bob, err := st.CreateUser(User{Username: "bob", DisplayName: "Bob"}, "bob-pass")
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}
	carol, err := st.CreateUser(User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("CreateUser carol: %v", err)
	}
	return st, alice, bob, carol
}

func TestHistoryStoreMessagesVisibilityAndState(t *testing.T) {
	st, alice, bob, carol := openHistoryStore(t)

	// Insert DM alice -> bob with an S receipt in the same transaction.
	m1 := &StoredMessage{
		MsgID: "m1", ConvoType: "dm", ConvoKey: "1:2", SenderID: alice, RecipientID: bob,
		Body: "hello", ReplyTo: "r0", AckRequired: true, CreatedAt: "2026-12-16 10:00:00",
	}
	inserted, err := st.InsertMessageIfAbsent(m1, &ReadReceipt{UserID: alice, MsgID: "m1", RMType: "S", UpdatedAt: "2026-12-16 10:00:00"})
	if err != nil || !inserted || m1.ID <= 0 {
		t.Fatalf("InsertMessageIfAbsent m1 = %v, %v (id=%d)", inserted, err, m1.ID)
	}
	// Duplicate (convo, msg_id) is ignored and does not overwrite the body.
	dup := &StoredMessage{MsgID: "m1", ConvoType: "dm", ConvoKey: "1:2", SenderID: alice, RecipientID: bob, Body: "dup"}
	if inserted, err := st.InsertMessageIfAbsent(dup, nil); err != nil || inserted {
		t.Fatalf("duplicate insert = %v, %v; want false, nil", inserted, err)
	}
	got1, err := st.FindMessage("dm", "1:2", "m1")
	if err != nil || got1 == nil || got1.Body != "hello" || got1.ReplyTo != "r0" || !got1.AckRequired || got1.RecipientID != bob {
		t.Fatalf("FindMessage m1 = %+v, %v", got1, err)
	}
	receipts, err := st.ListReadReceiptsSince(alice, "")
	if err != nil || len(receipts) != 1 || receipts[0].RMType != "S" || receipts[0].MsgID != "m1" {
		t.Fatalf("S receipt after insert = %+v, %v", receipts, err)
	}

	// Other conversations: carol -> alice DM, bob <-> carol DM, room messages.
	insert := func(m *StoredMessage) {
		t.Helper()
		ok, err := st.InsertMessageIfAbsent(m, nil)
		if err != nil || !ok {
			t.Fatalf("insert %s: ok=%v err=%v", m.MsgID, ok, err)
		}
	}
	m2 := &StoredMessage{MsgID: "m2", ConvoType: "dm", ConvoKey: "1:3", SenderID: carol, RecipientID: alice, Body: "hi alice", CreatedAt: "2026-12-16 10:01:00"}
	m3 := &StoredMessage{MsgID: "m3", ConvoType: "dm", ConvoKey: "2:3", SenderID: bob, RecipientID: carol, Body: "secret", CreatedAt: "2026-12-16 10:01:30"}
	rm1 := &StoredMessage{MsgID: "rm1", ConvoType: "room", ConvoKey: "room1@conference.a", SenderID: alice, Body: "room one", CreatedAt: "2026-12-16 10:02:00"}
	rm2 := &StoredMessage{MsgID: "rm2", ConvoType: "room", ConvoKey: "room2@conference.a", SenderID: bob, Body: "room two", CreatedAt: "2026-12-16 10:02:00"}
	rm3 := &StoredMessage{MsgID: "rm3", ConvoType: "room", ConvoKey: "room3@conference.a", SenderID: alice, Body: "inactive room", CreatedAt: "2026-12-16 10:02:00"}
	insert(m2)
	insert(m3)
	insert(rm1)
	insert(rm2)
	insert(rm3)

	// Seed schema v3 rooms / room_members directly (same package test).
	seedSQL := []string{
		`INSERT INTO rooms (room_key, name, created_by, updated_at, is_active) VALUES ('room1@conference.a', 'Room One', 1, '2026-12-16 10:00:00', 1)`,
		`INSERT INTO rooms (room_key, name, created_by, updated_at, is_active) VALUES ('room2@conference.a', 'Room Two', 2, '2026-12-16 10:00:00', 1)`,
		`INSERT INTO rooms (room_key, name, created_by, updated_at, is_active) VALUES ('room3@conference.a', 'Room Three', 1, '2026-12-16 10:00:00', 0)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('room1@conference.a', 1, 'O', 1)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('room2@conference.a', 1, 'M', 0)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('room3@conference.a', 1, 'M', 1)`,
		`INSERT INTO room_members (room_key, user_id, role, is_active) VALUES ('room2@conference.a', 2, 'O', 1)`,
	}
	for _, q := range seedSQL {
		if _, err := st.db.Exec(q); err != nil {
			t.Fatalf("seed rooms: %v", err)
		}
	}

	keys, err := st.ListUserRoomKeys(alice)
	if err != nil || len(keys) != 1 || keys[0] != "room1@conference.a" {
		t.Fatalf("ListUserRoomKeys(alice) = %v, %v", keys, err)
	}
	bobKeys, err := st.ListUserRoomKeys(bob)
	if err != nil || len(bobKeys) != 1 || bobKeys[0] != "room2@conference.a" {
		t.Fatalf("ListUserRoomKeys(bob) = %v, %v", bobKeys, err)
	}
	if ok, err := st.IsRoomMember("room1@conference.a", alice); err != nil || !ok {
		t.Fatalf("IsRoomMember room1 alice = %v, %v", ok, err)
	}
	if ok, err := st.IsRoomMember("room2@conference.a", alice); err != nil || ok {
		t.Fatalf("IsRoomMember room2 alice = %v, %v; want false", ok, err)
	}
	if ok, err := st.IsRoomMember("room3@conference.a", alice); err != nil || ok {
		t.Fatalf("IsRoomMember room3 alice = %v, %v; want false", ok, err)
	}
	if name, err := st.GetRoomNameForSync("room1@conference.a"); err != nil || name != "Room One" {
		t.Fatalf("GetRoomNameForSync = %q, %v", name, err)
	}
	if name, err := st.GetRoomNameForSync("missing@conference.a"); err != nil || name != "" {
		t.Fatalf("GetRoomNameForSync missing = %q, %v", name, err)
	}
	if role, err := st.GetRoomMemberRole("room1@conference.a", alice); err != nil || role != "O" {
		t.Fatalf("GetRoomMemberRole alice = %q, %v", role, err)
	}
	if role, err := st.GetRoomMemberRole("room2@conference.a", alice); err != nil || role != "" {
		t.Fatalf("GetRoomMemberRole alice room2 = %q, %v", role, err)
	}

	// Alice sees only her own DMs (1:2, 1:3) plus active-member room1 messages.
	vis, err := st.ListMessagesForUserSince(alice, "2026-01-01 00:00:00", 100)
	if err != nil {
		t.Fatalf("ListMessagesForUserSince: %v", err)
	}
	if len(vis) != 3 {
		t.Fatalf("visible for alice = %d rows (%+v), want 3", len(vis), vis)
	}
	if vis[0].MsgID != "m1" || vis[1].MsgID != "m2" || vis[2].MsgID != "rm1" {
		t.Fatalf("visible order = %s,%s,%s; want m1,m2,rm1", vis[0].MsgID, vis[1].MsgID, vis[2].MsgID)
	}
	if vis[0].ID >= vis[1].ID || vis[1].ID >= vis[2].ID {
		t.Fatalf("visible rows not ordered by id: %d,%d,%d", vis[0].ID, vis[1].ID, vis[2].ID)
	}

	// Cutoff filters by created_at >= cutoff.
	vis, err = st.ListMessagesForUserSince(alice, "2026-12-16 10:01:00", 100)
	if err != nil || len(vis) != 2 || vis[0].MsgID != "m2" || vis[1].MsgID != "rm1" {
		t.Fatalf("cutoff visible = %+v, %v", vis, err)
	}
	// Limit bounds the page.
	vis, err = st.ListMessagesForUserSince(alice, "2026-01-01 00:00:00", 1)
	if err != nil || len(vis) != 1 || vis[0].MsgID != "m1" {
		t.Fatalf("limit visible = %+v, %v", vis, err)
	}
	// Future cutoff yields nothing.
	vis, err = st.ListMessagesForUserSince(alice, "2999-01-01 00:00:00", 100)
	if err != nil || len(vis) != 0 {
		t.Fatalf("future cutoff visible = %d, %v; want 0", len(vis), err)
	}

	// Edit + delete tombstones.
	if ok, err := st.EditMessage("dm", "1:2", "m1", "edited"); err != nil || !ok {
		t.Fatalf("EditMessage = %v, %v", ok, err)
	}
	got1, _ = st.FindMessage("dm", "1:2", "m1")
	if got1 == nil || got1.Body != "edited" || !got1.IsEdited || got1.IsDeleted {
		t.Fatalf("after edit m1 = %+v", got1)
	}

	// Reactions: add, toggle off, replace, multi-user, clear.
	checkReactions := func(want string) {
		t.Helper()
		row, err := st.FindMessage("dm", "1:2", "m1")
		if err != nil || row == nil {
			t.Fatalf("FindMessage reaction: %v", err)
		}
		if row.ReactionsJSON != want {
			t.Fatalf("ReactionsJSON = %q, want %q", row.ReactionsJSON, want)
		}
		var entries []ReactionEntry
		if err := json.Unmarshal([]byte(row.ReactionsJSON), &entries); err != nil {
			t.Fatalf("reactions json invalid: %v", err)
		}
	}
	if ok, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", "👍"); err != nil || !ok {
		t.Fatalf("reaction add = %v, %v", ok, err)
	}
	checkReactions(`[{"user":"Bob","uid":2,"emoji":"👍"}]`)
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", alice, "Alice", "🔥"); err != nil {
		t.Fatalf("reaction add alice: %v", err)
	}
	checkReactions(`[{"user":"Bob","uid":2,"emoji":"👍"},{"user":"Alice","uid":1,"emoji":"🔥"}]`)
	// Same user same emoji toggles off.
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", "👍"); err != nil {
		t.Fatalf("reaction toggle off: %v", err)
	}
	checkReactions(`[{"user":"Alice","uid":1,"emoji":"🔥"}]`)
	// Different emoji adds a second distinct reaction for the same user.
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", "❤"); err != nil {
		t.Fatalf("reaction add bob2: %v", err)
	}
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", "😀"); err != nil {
		t.Fatalf("reaction add bob3: %v", err)
	}
	checkReactions(`[{"user":"Alice","uid":1,"emoji":"🔥"},{"user":"Bob","uid":2,"emoji":"❤"},{"user":"Bob","uid":2,"emoji":"😀"}]`)
	// Toggling off one of Bob's emojis keeps his other distinct emoji.
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", "❤"); err != nil {
		t.Fatalf("reaction toggle off one of bob's: %v", err)
	}
	checkReactions(`[{"user":"Alice","uid":1,"emoji":"🔥"},{"user":"Bob","uid":2,"emoji":"😀"}]`)
	// Add another emoji for Bob, then empty emoji clears all of Bob's entries while preserving Alice's.
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", "🎉"); err != nil {
		t.Fatalf("reaction add bob4: %v", err)
	}
	if _, err := st.ToggleMessageReaction("dm", "1:2", "m1", bob, "Bob", ""); err != nil {
		t.Fatalf("reaction clear bob: %v", err)
	}
	checkReactions(`[{"user":"Alice","uid":1,"emoji":"🔥"}]`)
	// Missing message is a no-op.
	if ok, err := st.ToggleMessageReaction("dm", "1:2", "missing", bob, "Bob", "👍"); err != nil || ok {
		t.Fatalf("reaction missing = %v, %v; want false, nil", ok, err)
	}

	// Ack request + ack map.
	if ok, err := st.SetMessageAckRequired("dm", "1:2", "m1"); err != nil || !ok {
		t.Fatalf("SetMessageAckRequired = %v, %v", ok, err)
	}
	if ok, err := st.AddMessageAck("dm", "1:2", "m1", bob, "Bob"); err != nil || !ok {
		t.Fatalf("AddMessageAck bob = %v, %v", ok, err)
	}
	if ok, err := st.AddMessageAck("dm", "1:2", "m1", alice, "Alice"); err != nil || !ok {
		t.Fatalf("AddMessageAck alice = %v, %v", ok, err)
	}
	got1, _ = st.FindMessage("dm", "1:2", "m1")
	if got1.AckedByJSON != `{"1":"Alice","2":"Bob"}` || !got1.AckRequired {
		t.Fatalf("acked_by_json = %q ack_required=%v", got1.AckedByJSON, got1.AckRequired)
	}
	if ok, err := st.SetMessageAckRequired("dm", "1:2", "missing"); err != nil || ok {
		t.Fatalf("ack request missing = %v, %v", ok, err)
	}
	if ok, err := st.AddMessageAck("dm", "1:2", "missing", bob, "Bob"); err != nil || ok {
		t.Fatalf("AddMessageAck missing = %v, %v", ok, err)
	}

	// FindMessageAnyConvo and delete.
	if any, err := st.FindMessageAnyConvo("m2"); err != nil || any == nil || any.ConvoKey != "1:3" {
		t.Fatalf("FindMessageAnyConvo m2 = %+v, %v", any, err)
	}
	if any, err := st.FindMessageAnyConvo("nope"); err != nil || any != nil {
		t.Fatalf("FindMessageAnyConvo missing = %+v, %v; want nil, nil", any, err)
	}
	if ok, err := st.DeleteMessage("dm", "1:2", "m1"); err != nil || !ok {
		t.Fatalf("DeleteMessage = %v, %v", ok, err)
	}
	got1, _ = st.FindMessage("dm", "1:2", "m1")
	if got1 == nil || !got1.IsDeleted || !got1.IsEdited || got1.Body != "" {
		t.Fatalf("after delete m1 = %+v", got1)
	}
	vis, err = st.ListMessagesForUserSince(alice, "2026-01-01 00:00:00", 100)
	if err != nil || len(vis) != 2 || vis[0].MsgID != "m2" || vis[1].MsgID != "rm1" {
		t.Fatalf("visible after delete = %+v, %v", vis, err)
	}
}

func TestHistoryStoreStarsPinsReceiptsSettings(t *testing.T) {
	st, alice, bob, _ := openHistoryStore(t)

	// Starred messages: per-user, ordered, since filter, upsert, delete.
	if err := st.UpsertStarredMessage(StarredMessage{UserID: alice, MsgID: "s1", ConvoKey: "1:2", Body: "one", MType: "S", CreatedAt: "2026-12-16 10:00:00"}); err != nil {
		t.Fatalf("UpsertStarredMessage s1: %v", err)
	}
	if err := st.UpsertStarredMessage(StarredMessage{UserID: alice, MsgID: "s2", ConvoKey: "room1@conference.a", Body: "two", MType: "R", IsRoom: true, IsFile: true, CreatedAt: "2026-12-16 11:00:00"}); err != nil {
		t.Fatalf("UpsertStarredMessage s2: %v", err)
	}
	if err := st.UpsertStarredMessage(StarredMessage{UserID: bob, MsgID: "s1", ConvoKey: "1:2", Body: "bob star", CreatedAt: "2026-12-16 10:00:00"}); err != nil {
		t.Fatalf("UpsertStarredMessage bob: %v", err)
	}
	// Upsert updates existing row without duplicating.
	if err := st.UpsertStarredMessage(StarredMessage{UserID: alice, MsgID: "s1", ConvoKey: "1:2", Body: "one updated", MType: "S", CreatedAt: "2026-12-16 10:00:00"}); err != nil {
		t.Fatalf("UpsertStarredMessage update: %v", err)
	}
	stars, err := st.ListStarredMessages(alice, "")
	if err != nil || len(stars) != 2 {
		t.Fatalf("ListStarredMessages alice = %+v, %v", stars, err)
	}
	if stars[0].MsgID != "s1" || stars[0].Body != "one updated" || stars[1].MsgID != "s2" || !stars[1].IsRoom || !stars[1].IsFile {
		t.Fatalf("stars alice = %+v", stars)
	}
	stars, err = st.ListStarredMessages(alice, "2026-12-16 10:30:00")
	if err != nil || len(stars) != 1 || stars[0].MsgID != "s2" {
		t.Fatalf("stars alice since = %+v, %v", stars, err)
	}
	if err := st.DeleteStarredMessage(alice, "s1"); err != nil {
		t.Fatalf("DeleteStarredMessage: %v", err)
	}
	stars, _ = st.ListStarredMessages(alice, "")
	if len(stars) != 1 || stars[0].MsgID != "s2" {
		t.Fatalf("stars alice after delete = %+v", stars)
	}
	bobStars, _ := st.ListStarredMessages(bob, "")
	if len(bobStars) != 1 || bobStars[0].Body != "bob star" {
		t.Fatalf("bob stars = %+v", bobStars)
	}

	// DM pins: per-user, upsert, empty unpin row, strict since filter.
	if err := st.UpsertDmPin(DmPin{UserID: alice, PeerID: bob, PinMessage: `{"Message":"pinned"}`, UpdatedAt: "2026-12-16 10:00:00"}); err != nil {
		t.Fatalf("UpsertDmPin: %v", err)
	}
	if err := st.UpsertDmPin(DmPin{UserID: bob, PeerID: alice, PinMessage: `{"Message":"bob pin"}`, UpdatedAt: "2026-12-16 10:00:00"}); err != nil {
		t.Fatalf("UpsertDmPin bob: %v", err)
	}
	pins, err := st.ListDmPins(alice, "")
	if err != nil || len(pins) != 1 || pins[0].PeerID != bob || pins[0].PinMessage != `{"Message":"pinned"}` {
		t.Fatalf("ListDmPins alice = %+v, %v", pins, err)
	}
	if err := st.UpsertDmPin(DmPin{UserID: alice, PeerID: bob, PinMessage: "", UpdatedAt: "2026-12-16 11:00:00"}); err != nil {
		t.Fatalf("UpsertDmPin unpin: %v", err)
	}
	pins, _ = st.ListDmPins(alice, "")
	if len(pins) != 1 || pins[0].PinMessage != "" || pins[0].UpdatedAt != "2026-12-16 11:00:00" {
		t.Fatalf("pins after unpin = %+v", pins)
	}
	if pins, _ = st.ListDmPins(alice, "2026-12-16 10:30:00"); len(pins) != 1 {
		t.Fatalf("pins since 10:30 = %+v; want 1", pins)
	}
	if pins, _ = st.ListDmPins(alice, "2026-12-16 11:00:00"); len(pins) != 0 {
		t.Fatalf("pins since 11:00 = %+v; want 0 (strict >)", pins)
	}
	bobPins, _ := st.ListDmPins(bob, "")
	if len(bobPins) != 1 || bobPins[0].PeerID != alice {
		t.Fatalf("bob pins = %+v", bobPins)
	}

	// Read receipts: upsert same key refreshes timestamp, per-user, since filter.
	for _, r := range []ReadReceipt{
		{UserID: alice, MsgID: "m1", RMType: "S", UpdatedAt: "2026-12-16 10:00:00"},
		{UserID: alice, MsgID: "m1", RMType: "R", UpdatedAt: "2026-12-16 10:01:00"},
		{UserID: bob, MsgID: "m1", RMType: "S", UpdatedAt: "2026-12-16 10:00:00"},
		{UserID: alice, MsgID: "m1", RMType: "S", UpdatedAt: "2026-12-16 10:02:00"},
	} {
		if err := st.UpsertReadReceipt(r); err != nil {
			t.Fatalf("UpsertReadReceipt: %v", err)
		}
	}
	recs, err := st.ListReadReceiptsSince(alice, "")
	if err != nil || len(recs) != 2 {
		t.Fatalf("ListReadReceiptsSince alice = %+v, %v", recs, err)
	}
	if recs[0].RMType != "R" || recs[0].UpdatedAt != "2026-12-16 10:01:00" || recs[1].RMType != "S" || recs[1].UpdatedAt != "2026-12-16 10:02:00" {
		t.Fatalf("receipts alice = %+v", recs)
	}
	recs, _ = st.ListReadReceiptsSince(alice, "2026-12-16 10:01:00")
	if len(recs) != 1 || recs[0].RMType != "S" {
		t.Fatalf("receipts since = %+v; want only S", recs)
	}
	recs, _ = st.ListReadReceiptsSince(bob, "")
	if len(recs) != 1 || recs[0].UserID != bob {
		t.Fatalf("bob receipts = %+v", recs)
	}

	// Settings: batch upsert, sorted listing, update, per-user isolation.
	if err := st.UpsertUserSettings(alice, map[string]string{
		"theme":    `"dark"`,
		"fontSize": "14",
		"notif":    `{"sound":true}`,
	}, "2026-12-16 10:00:00"); err != nil {
		t.Fatalf("UpsertUserSettings: %v", err)
	}
	settings, err := st.ListUserSettings(alice)
	if err != nil || len(settings) != 3 {
		t.Fatalf("ListUserSettings alice = %+v, %v", settings, err)
	}
	if settings[0].Key != "fontSize" || settings[0].Value != "14" || settings[1].Key != "notif" || settings[2].Key != "theme" || settings[2].Value != `"dark"` {
		t.Fatalf("settings order/values = %+v", settings)
	}
	if err := st.UpsertUserSettings(alice, map[string]string{"theme": `"light"`, "extra": "true"}, "2026-12-16 11:00:00"); err != nil {
		t.Fatalf("UpsertUserSettings update: %v", err)
	}
	settings, _ = st.ListUserSettings(alice)
	if len(settings) != 4 || settings[0].Key != "extra" || settings[0].UpdatedAt != "2026-12-16 11:00:00" {
		t.Fatalf("settings after update = %+v", settings)
	}
	for _, s := range settings {
		if s.Key == "theme" && (s.Value != `"light"` || s.UpdatedAt != "2026-12-16 11:00:00") {
			t.Fatalf("theme after update = %+v", s)
		}
	}
	if err := st.UpsertUserSettings(alice, map[string]string{}, "2026-12-16 12:00:00"); err != nil {
		t.Fatalf("empty UpsertUserSettings: %v", err)
	}
	bobSettings, _ := st.ListUserSettings(bob)
	if len(bobSettings) != 0 {
		t.Fatalf("bob settings = %+v; want empty", bobSettings)
	}
}

func TestHistoryStoreConcurrentWrites(t *testing.T) {
	st, alice, bob, _ := openHistoryStore(t)
	if _, err := st.InsertMessageIfAbsent(&StoredMessage{
		MsgID: "c1", ConvoType: "dm", ConvoKey: "1:2", SenderID: alice, RecipientID: bob, Body: "concurrent",
	}, nil); err != nil {
		t.Fatalf("insert c1: %v", err)
	}
	var wg sync.WaitGroup
	errCh := make(chan error, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			emoji := "👍"
			if i%2 == 0 {
				emoji = "🔥"
			}
			if _, err := st.ToggleMessageReaction("dm", "1:2", "c1", int64(1+i%2), "U", emoji); err != nil {
				errCh <- err
			}
			if _, err := st.AddMessageAck("dm", "1:2", "c1", int64(1+i), "U"); err != nil {
				errCh <- err
			}
			if err := st.UpsertReadReceipt(ReadReceipt{UserID: alice, MsgID: "c1", RMType: "R"}); err != nil {
				errCh <- err
			}
			if err := st.UpsertUserSettings(alice, map[string]string{"k": "1"}, ""); err != nil {
				errCh <- err
			}
			if _, err := st.ListMessagesForUserSince(alice, "2000-01-01 00:00:00", 10); err != nil {
				errCh <- err
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent write error: %v", err)
	}
}
