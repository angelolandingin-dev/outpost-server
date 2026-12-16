package store

import (
	"errors"
	"path/filepath"
	"testing"
)

func openRoomsTestStore(t *testing.T) (*Store, int64, int64, int64) {
	t.Helper()
	st, err := Open(filepath.Join(t.TempDir(), "rooms.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	alice, err := st.CreateUser(User{Username: "alice", DisplayName: "Alice"}, "alice-pass")
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bob, err := st.CreateUser(User{Username: "bob", DisplayName: "Bob"}, "bob-pass")
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}
	carol, err := st.CreateUser(User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	return st, alice, bob, carol
}

func TestRoomCreateMembershipAndConfigTransactions(t *testing.T) {
	st, alice, bob, carol := openRoomsTestStore(t)
	const key = "room1@conference.a"

	if _, err := st.GetRoom(key); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("GetRoom missing err = %v, want ErrRoomNotFound", err)
	}
	room := Room{
		Key:        key,
		Name:       "Room One",
		AllowLeave: true,
		CreatedBy:  alice,
		UpdatedAt:  "2026-01-01 10:00:00",
		IsActive:   true,
	}
	if err := st.CreateRoom(room, alice); err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	got, err := st.GetRoom(key)
	if err != nil {
		t.Fatalf("GetRoom: %v", err)
	}
	if got.Name != "Room One" || got.CreatedBy != alice || !got.AllowLeave || got.AdminOnly || !got.IsActive || got.UpdatedAt != "2026-01-01 10:00:00" {
		t.Fatalf("unexpected room: %+v", got)
	}
	m, err := st.GetRoomMember(key, alice)
	if err != nil {
		t.Fatalf("GetRoomMember alice: %v", err)
	}
	if m.Role != "O" || !m.IsActive || !m.Notify || m.DisplayName != "Alice" {
		t.Fatalf("unexpected owner member: %+v", m)
	}
	rooms, err := st.ListRoomsForUser(alice)
	if err != nil || len(rooms) != 1 || rooms[0].Key != key {
		t.Fatalf("ListRoomsForUser alice = %+v, %v", rooms, err)
	}
	rooms, err = st.ListRoomsForUser(bob)
	if err != nil || len(rooms) != 0 {
		t.Fatalf("ListRoomsForUser bob = %+v, %v; want empty", rooms, err)
	}

	// EnsureRoomMember adds as M, preserves an active role, and re-roles on reactivation.
	if err := st.EnsureRoomMember(key, bob, "M"); err != nil {
		t.Fatalf("EnsureRoomMember bob: %v", err)
	}
	if err := st.EnsureRoomMember(key, bob, "O"); err != nil {
		t.Fatalf("EnsureRoomMember bob active again: %v", err)
	}
	bm, err := st.GetRoomMember(key, bob)
	if err != nil || bm.Role != "M" || !bm.IsActive {
		t.Fatalf("active EnsureRoomMember must keep role M: %+v, %v", bm, err)
	}
	if err := st.SetRoomMemberNotify(key, bob, false); err != nil {
		t.Fatalf("SetRoomMemberNotify: %v", err)
	}
	if err := st.SetRoomMemberLastSeen(key, bob, "2026-01-02 03:04:05"); err != nil {
		t.Fatalf("SetRoomMemberLastSeen: %v", err)
	}

	// SaveRoomConfig updates settings and replaces membership atomically,
	// removing carol while preserving bob's notify/last_seen values.
	if err := st.EnsureRoomMember(key, carol, "M"); err != nil {
		t.Fatalf("EnsureRoomMember carol: %v", err)
	}
	r2 := *got
	r2.Name = "Room Two"
	r2.PhotoKey = "photo2"
	r2.PinMessage = `{"id":"m1"}`
	r2.AdminOnly = true
	r2.AllowLeave = false
	r2.UpdatedAt = "2026-02-03 04:05:06"
	if err := st.SaveRoomConfig(r2, []RoomMember{
		{RoomKey: key, UserID: alice, Role: "O"},
		{RoomKey: key, UserID: bob, Role: "A"},
	}); err != nil {
		t.Fatalf("SaveRoomConfig: %v", err)
	}
	got2, err := st.GetRoom(key)
	if err != nil {
		t.Fatalf("GetRoom after save: %v", err)
	}
	if got2.Name != "Room Two" || got2.PhotoKey != "photo2" || got2.PinMessage != `{"id":"m1"}` || !got2.AdminOnly || got2.AllowLeave || got2.UpdatedAt != "2026-02-03 04:05:06" {
		t.Fatalf("unexpected saved room: %+v", got2)
	}
	members, err := st.ListRoomMembers(key)
	if err != nil || len(members) != 2 {
		t.Fatalf("ListRoomMembers after save = %+v, %v; want 2", members, err)
	}
	if members[0].UserID != alice || members[0].Role != "O" || members[1].UserID != bob || members[1].Role != "A" {
		t.Fatalf("unexpected saved members: %+v", members)
	}
	if members[1].Notify || members[1].LastSeenAt != "2026-01-02 03:04:05" || members[1].DisplayName != "Bob" {
		t.Fatalf("bob notify/last_seen/display not preserved: %+v", members[1])
	}
	cm, err := st.GetRoomMember(key, carol)
	if err != nil || cm.IsActive {
		t.Fatalf("carol should be inactive after omission: %+v, %v", cm, err)
	}
	if err := st.EnsureRoomMember(key, carol, "A"); err != nil {
		t.Fatalf("reactivate carol: %v", err)
	}
	cm, err = st.GetRoomMember(key, carol)
	if err != nil || !cm.IsActive || cm.Role != "A" {
		t.Fatalf("reactivated carol = %+v, %v; want active A", cm, err)
	}

	// A bad member id rolls back the whole SaveRoomConfig transaction.
	bad := r2
	bad.Name = "Should Not Persist"
	if err := st.SaveRoomConfig(bad, []RoomMember{
		{RoomKey: key, UserID: alice, Role: "O"},
		{RoomKey: key, UserID: 99999, Role: "M"},
	}); err == nil {
		t.Fatal("SaveRoomConfig with nonexistent user unexpectedly succeeded")
	}
	got3, err := st.GetRoom(key)
	if err != nil || got3.Name != "Room Two" {
		t.Fatalf("failed SaveRoomConfig was not atomic: %+v, %v", got3, err)
	}
	cm, err = st.GetRoomMember(key, carol)
	if err != nil || !cm.IsActive || cm.Role != "A" {
		t.Fatalf("failed SaveRoomConfig altered carol: %+v, %v", cm, err)
	}

	// UpdateRoomPin / UpdateRoomPhotoKey persist and bump updated_at.
	if err := st.UpdateRoomPin(key, "pin-body", "2026-03-01 00:00:00"); err != nil {
		t.Fatalf("UpdateRoomPin: %v", err)
	}
	if err := st.UpdateRoomPhotoKey(key, "pk-new", "2026-03-02 00:00:00"); err != nil {
		t.Fatalf("UpdateRoomPhotoKey: %v", err)
	}
	got4, err := st.GetRoom(key)
	if err != nil || got4.PinMessage != "pin-body" || got4.PhotoKey != "pk-new" || got4.UpdatedAt != "2026-03-02 00:00:00" {
		t.Fatalf("unexpected room after pin/photo updates: %+v, %v", got4, err)
	}
	if err := st.UpdateRoomPhotoKey("missing@conference.a", "pk", "2026-03-02 00:00:00"); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("UpdateRoomPhotoKey missing err = %v, want ErrRoomNotFound", err)
	}
}

func TestRoomLastSeenDeleteAndRecreate(t *testing.T) {
	st, alice, bob, _ := openRoomsTestStore(t)
	const key = "room2@conference.a"

	room := Room{Key: key, Name: "Seen Room", AllowLeave: true, CreatedBy: alice, UpdatedAt: "2026-04-01 00:00:00", IsActive: true}
	if err := st.CreateRoom(room, alice); err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	if err := st.EnsureRoomMember(key, bob, "M"); err != nil {
		t.Fatalf("EnsureRoomMember: %v", err)
	}
	if ids, err := st.ListRoomSeenSince(key, ""); err != nil || len(ids) != 0 {
		t.Fatalf("empty since = %v, %v; want empty", ids, err)
	}
	if err := st.SetRoomMemberLastSeen(key, bob, "2026-04-01 10:00:00"); err != nil {
		t.Fatalf("SetRoomMemberLastSeen: %v", err)
	}
	ids, err := st.ListRoomSeenSince(key, "2026-04-01 09:59:59")
	if err != nil || len(ids) != 1 || ids[0] != bob {
		t.Fatalf("ListRoomSeenSince include = %v, %v; want [%d]", ids, err, bob)
	}
	ids, err = st.ListRoomSeenSince(key, "2026-04-01 10:00:01")
	if err != nil || len(ids) != 0 {
		t.Fatalf("ListRoomSeenSince exclude = %v, %v; want empty", ids, err)
	}
	if err := st.SetRoomMemberActive(key, bob, false); err != nil {
		t.Fatalf("SetRoomMemberActive false: %v", err)
	}
	ids, err = st.ListRoomSeenSince(key, "2026-04-01 09:00:00")
	if err != nil || len(ids) != 0 {
		t.Fatalf("inactive member leaked into ListRoomSeenSince: %v, %v", ids, err)
	}

	if err := st.DeleteRoom(key); err != nil {
		t.Fatalf("DeleteRoom: %v", err)
	}
	del, err := st.GetRoom(key)
	if err != nil || del.IsActive {
		t.Fatalf("deleted room = %+v, %v; want inactive", del, err)
	}
	if rooms, err := st.ListRoomsForUser(alice); err != nil || len(rooms) != 0 {
		t.Fatalf("inactive room listed for alice: %+v, %v", rooms, err)
	}
	if err := st.SaveRoomConfig(*del, []RoomMember{{RoomKey: key, UserID: alice, Role: "O"}}); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("SaveRoomConfig inactive room err = %v, want ErrRoomNotFound", err)
	}

	// Recreating a deleted room reactivates it and clears stale memberships.
	if err := st.SetRoomMemberActive(key, bob, true); err != nil {
		t.Fatalf("re-activate bob for stale check: %v", err)
	}
	recreated := room
	recreated.Name = "Fresh Room"
	recreated.UpdatedAt = "2026-05-01 00:00:00"
	if err := st.CreateRoom(recreated, alice); err != nil {
		t.Fatalf("CreateRoom recreate: %v", err)
	}
	fresh, err := st.GetRoom(key)
	if err != nil || !fresh.IsActive || fresh.Name != "Fresh Room" {
		t.Fatalf("recreated room = %+v, %v", fresh, err)
	}
	bm, err := st.GetRoomMember(key, bob)
	if err != nil || bm.IsActive {
		t.Fatalf("stale bob membership survived room recreation: %+v, %v", bm, err)
	}
	am, err := st.GetRoomMember(key, alice)
	if err != nil || !am.IsActive || am.Role != "O" || !am.Notify {
		t.Fatalf("alice owner not reset on recreation: %+v, %v", am, err)
	}
}
