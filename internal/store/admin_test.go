package store

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAdminUserLifecycleAndLastAdminProtection(t *testing.T) {
	st, err := Open(":memory:")
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	has, err := st.HasAdminUser()
	if err != nil || has {
		t.Fatalf("HasAdminUser on empty db = (%v, %v), want (false, nil)", has, err)
	}

	admin1, err := st.CreateUser(User{Username: "admin1", DisplayName: "Admin One", GroupName: "Ops", Role: "A"}, "pw1")
	if err != nil {
		t.Fatalf("CreateUser admin1: %v", err)
	}
	has, err = st.HasAdminUser()
	if err != nil || !has {
		t.Fatalf("HasAdminUser = (%v, %v), want (true, nil)", has, err)
	}

	// Cannot demote or disable the last active admin.
	if err := st.UpdateUserAdmin(User{ID: admin1, DisplayName: "Admin One", Role: "M", IsActive: true}); err == nil || !strings.Contains(err.Error(), "last active admin") {
		t.Fatalf("expected last-admin error on demote, got %v", err)
	}
	if err := st.UpdateUserAdmin(User{ID: admin1, DisplayName: "Admin One", Role: "A", IsActive: false}); err == nil || !strings.Contains(err.Error(), "last active admin") {
		t.Fatalf("expected last-admin error on disable, got %v", err)
	}
	if err := st.DeleteUser(admin1); err == nil || !strings.Contains(err.Error(), "last active admin") {
		t.Fatalf("expected last-admin error on delete, got %v", err)
	}

	// Add a second admin and a regular user.
	admin2, err := st.CreateUser(User{Username: "admin2", DisplayName: "Admin Two", GroupName: "Engineering", Role: "A"}, "pw2")
	if err != nil {
		t.Fatalf("CreateUser admin2: %v", err)
	}
	bob, err := st.CreateUser(User{Username: "bob", DisplayName: "Bob", GroupName: "Dev", Role: ""}, "pwbob")
	if err != nil {
		t.Fatalf("CreateUser bob: %v", err)
	}

	// Now admin2 can be demoted and edited.
	if err := st.UpdateUserAdmin(User{
		ID:              admin2,
		DisplayName:     "Admin Two Updated",
		GroupName:       "Security",
		Role:            "M",
		Email:           "a2@example.com",
		Phone:           "555-2222",
		Title:           "Lead",
		PersonalMessage: "hello",
		IsActive:        true,
	}); err != nil {
		t.Fatalf("UpdateUserAdmin admin2: %v", err)
	}
	got2, err := st.GetUserByID(admin2)
	if err != nil {
		t.Fatalf("GetUserByID: %v", err)
	}
	if got2.DisplayName != "Admin Two Updated" || got2.Role != "M" || got2.GroupName != "Security" || got2.Email != "a2@example.com" {
		t.Fatalf("updated user mismatch: %+v", got2)
	}

	// Create room owned by bob and messages sent by bob to test FK-safe DeleteUser.
	if err := st.CreateRoom(Room{
		Key:        "dev@conference.a",
		Name:       "Dev Room",
		AllowLeave: true,
		CreatedBy:  bob,
		UpdatedAt:  "2026-01-01 00:00:00",
		IsActive:   true,
	}, bob); err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	if err := st.EnsureRoomMember("dev@conference.a", admin1, "A"); err != nil {
		t.Fatalf("EnsureRoomMember: %v", err)
	}
	if _, err := st.InsertMessageIfAbsent(&StoredMessage{
		MsgID:     "m1",
		ConvoType: "room",
		ConvoKey:  "dev@conference.a",
		SenderID:  bob,
		Body:      "hi from bob",
		CreatedAt: "2026-01-01 00:00:01",
	}, nil); err != nil {
		t.Fatalf("InsertMessageIfAbsent: %v", err)
	}
	if err := st.QueueOffline(bob, "1@a", "<message/>"); err != nil {
		t.Fatalf("QueueOffline: %v", err)
	}

	if err := st.DeleteUser(bob); err != nil {
		t.Fatalf("DeleteUser(bob): %v", err)
	}
	if _, err := st.GetUserByID(bob); err != ErrUserNotFound {
		t.Fatalf("GetUserByID(bob) after delete = %v, want ErrUserNotFound", err)
	}
	room, err := st.GetRoom("dev@conference.a")
	if err != nil {
		t.Fatalf("GetRoom after bob delete: %v", err)
	}
	if room.CreatedBy != admin1 {
		t.Fatalf("room.CreatedBy = %d, want reassigned to %d", room.CreatedBy, admin1)
	}
}

func TestAdminRoomsStatsAndOfflineCleanup(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer st.Close()

	u1, _ := st.CreateUser(User{Username: "alice", GroupName: "Ops", Role: "A"}, "pw")
	u2, _ := st.CreateUser(User{Username: "bob", GroupName: "Dev", Role: ""}, "pw")

	if err := st.CreateRoom(Room{Key: "r1@conference.a", Name: "Room 1", AllowLeave: true, CreatedBy: u1, UpdatedAt: "2026-01-02 00:00:00", IsActive: true}, u1); err != nil {
		t.Fatalf("CreateRoom r1: %v", err)
	}
	if err := st.EnsureRoomMember("r1@conference.a", u2, "M"); err != nil {
		t.Fatalf("EnsureRoomMember: %v", err)
	}
	if err := st.CreateRoom(Room{Key: "r2@conference.a", Name: "Room 2", AllowLeave: true, CreatedBy: u1, UpdatedAt: "2026-01-01 00:00:00", IsActive: true}, u1); err != nil {
		t.Fatalf("CreateRoom r2: %v", err)
	}
	if err := st.DeleteRoom("r2@conference.a"); err != nil {
		t.Fatalf("DeleteRoom r2: %v", err)
	}

	rooms, err := st.ListAllRooms()
	if err != nil {
		t.Fatalf("ListAllRooms: %v", err)
	}
	if len(rooms) != 2 || rooms[0].Key != "r1@conference.a" || rooms[0].MemberCount != 2 || !rooms[0].IsActive || rooms[1].IsActive {
		t.Fatalf("ListAllRooms unexpected: %+v", rooms)
	}

	// Queue one normal offline message and two offline files (one expired, one active).
	if err := st.QueueOffline(u2, "1@a", "<message>plain</message>"); err != nil {
		t.Fatalf("QueueOffline: %v", err)
	}
	f1 := filepath.Join(dir, "expired.bin")
	f2 := filepath.Join(dir, "fresh.bin")
	_ = os.WriteFile(f1, []byte("abc"), 0o600)
	_ = os.WriteFile(f2, []byte("abcdef"), 0o600)

	now := time.Now().UTC()
	if err := st.QueueOfflineFile(u2, "1@a", "<iq id='off1'/>", OfflineFile{
		OfferID:   "off1",
		TargetUID: u2,
		Path:      f1,
		Size:      3,
		Hash:      "h1",
		SID:       "s1",
		CreatedAt: now.Add(-48 * time.Hour).Format(time.RFC3339),
		ExpiresAt: now.Add(-1 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("QueueOfflineFile 1: %v", err)
	}
	if err := st.QueueOfflineFile(u2, "1@a", "<iq id='off2'/>", OfflineFile{
		OfferID:   "off2",
		TargetUID: u2,
		Path:      f2,
		Size:      6,
		Hash:      "h2",
		SID:       "s2",
		CreatedAt: now.Format(time.RFC3339),
		ExpiresAt: now.Add(24 * time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("QueueOfflineFile 2: %v", err)
	}

	stats, err := st.Stats()
	if err != nil {
		t.Fatalf("Stats: %v", err)
	}
	if stats.TotalUsers != 2 || stats.ActiveUsers != 2 || stats.AdminUsers != 1 ||
		stats.TotalRooms != 2 || stats.ActiveRooms != 1 ||
		stats.OfflineMessages != 3 || stats.OfflineFiles != 2 || stats.OfflineFileBytes != 9 {
		t.Fatalf("Stats mismatch: %+v", stats)
	}
	if len(stats.Groups) != 2 || stats.Groups[0] != "Dev" || stats.Groups[1] != "Ops" {
		t.Fatalf("Groups mismatch: %+v", stats.Groups)
	}

	// ClearOfflineMessages removes non-file stanzas only.
	cleared, err := st.ClearOfflineMessages(0)
	if err != nil || cleared != 1 {
		t.Fatalf("ClearOfflineMessages = (%d, %v), want (1, nil)", cleared, err)
	}

	// Purge expired only removes off1.
	purged, err := st.PurgeOfflineFiles(false)
	if err != nil || len(purged) != 1 || purged[0].OfferID != "off1" {
		t.Fatalf("PurgeOfflineFiles(false) = (%+v, %v), want 1 (off1)", purged, err)
	}

	// Purge all removes remaining off2.
	purgedAll, err := st.PurgeOfflineFiles(true)
	if err != nil || len(purgedAll) != 1 || purgedAll[0].OfferID != "off2" {
		t.Fatalf("PurgeOfflineFiles(true) = (%+v, %v), want 1 (off2)", purgedAll, err)
	}
}
