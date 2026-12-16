package store

import (
	"errors"
	"testing"
)

func TestRoomMembershipAndPhotoKeyUpdates(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()

	aliceID, err := st.CreateUser(User{Username: "alice", DisplayName: "Alice"}, "alice-pass")
	if err != nil {
		t.Fatalf("create alice: %v", err)
	}
	bobID, err := st.CreateUser(User{Username: "bob", DisplayName: "Bob"}, "bob-pass")
	if err != nil {
		t.Fatalf("create bob: %v", err)
	}

	roomKey := "team@conference.a"
	if err := st.PutRoomRecord(Room{Key: roomKey, Name: "Team", CreatedBy: aliceID, IsActive: true, AllowLeave: true}); err != nil {
		t.Fatalf("PutRoomRecord: %v", err)
	}
	if err := st.PutRoomMemberRecord(RoomMember{RoomKey: roomKey, UserID: aliceID, Role: "O", Notify: true, IsActive: true}); err != nil {
		t.Fatalf("PutRoomMemberRecord alice: %v", err)
	}
	if err := st.PutRoomMemberRecord(RoomMember{RoomKey: roomKey, UserID: bobID, Role: "M", Notify: true, IsActive: false}); err != nil {
		t.Fatalf("PutRoomMemberRecord bob: %v", err)
	}

	room, err := st.GetRoom("TEAM@conference.a")
	if err != nil {
		t.Fatalf("GetRoom case-insensitive: %v", err)
	}
	if room.Key != roomKey || room.Name != "Team" || !room.IsActive {
		t.Fatalf("unexpected room: %+v", room)
	}

	ok, err := st.IsActiveRoomMember(roomKey, aliceID)
	if err != nil || !ok {
		t.Fatalf("alice membership ok=%v err=%v", ok, err)
	}
	ok, err = st.IsActiveRoomMember(roomKey, bobID)
	if err != nil || ok {
		t.Fatalf("inactive bob membership ok=%v err=%v", ok, err)
	}
	if _, err := st.RoomMemberRole(roomKey, bobID); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("inactive bob role err=%v, want ErrRoomNotFound", err)
	}
	role, err := st.RoomMemberRole(roomKey, aliceID)
	if err != nil || role != "O" {
		t.Fatalf("alice role=%q err=%v", role, err)
	}
	ids, err := st.ListActiveRoomMemberIDs(roomKey)
	if err != nil || len(ids) != 1 || ids[0] != aliceID {
		t.Fatalf("active members=%v err=%v", ids, err)
	}

	if err := st.UpdateRoomPhotoKey(roomKey, "C1test.jpg"); err != nil {
		t.Fatalf("UpdateRoomPhotoKey: %v", err)
	}
	room, err = st.GetRoom(roomKey)
	if err != nil || room.PhotoKey != "C1test.jpg" {
		t.Fatalf("updated room photo key=%q err=%v", room.PhotoKey, err)
	}
	if err := st.UpdateRoomPhotoKey("missing@conference.a", "x"); !errors.Is(err, ErrRoomNotFound) {
		t.Fatalf("missing room update err=%v, want ErrRoomNotFound", err)
	}
	if err := st.UpdateUserPhotoKey(aliceID, "U1test"); err != nil {
		t.Fatalf("UpdateUserPhotoKey: %v", err)
	}
	u, err := st.GetActiveUserByID(aliceID)
	if err != nil || u.PhotoKey != "U1test" {
		t.Fatalf("updated user photo key=%q err=%v", u.PhotoKey, err)
	}
	if err := st.UpdateUserPhotoKey(99999, "x"); !errors.Is(err, ErrUserNotFound) {
		t.Fatalf("missing user update err=%v, want ErrUserNotFound", err)
	}

	// Inactive room hides its members as well.
	if err := st.PutRoomRecord(Room{Key: roomKey, Name: "Team", CreatedBy: aliceID, IsActive: false}); err != nil {
		t.Fatalf("deactivate room: %v", err)
	}
	ok, err = st.IsActiveRoomMember(roomKey, aliceID)
	if err != nil || ok {
		t.Fatalf("inactive room membership ok=%v err=%v", ok, err)
	}
}
