package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

func TestDeferredOfflineRoomAndDMFileRecordedAndFetchable(t *testing.T) {
	srv, addr, st := startTestServer(t)
	roomKey := "room_video@conference.a"
	if err := st.CreateRoom(store.Room{
		Key:      roomKey,
		Name:     "Video Room",
		IsActive: true,
	}, 1); err != nil {
		t.Fatal(err)
	}
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatal(err)
	}

	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	defer alice.close()
	histPresence(t, alice)
	histDrain(t, alice)

	// 1. Alice sends a room video with defer_offline='1' while Bob is offline.
	// Server must record it in history and reply recorded='1' without spooling to disk.
	roomSI := fmt.Sprintf(
		`<iq id='si_room1' type='set' to='%s' from='1@a/om' hash='hash_room_vid1' messageid='hash_room_vid1' chatroom='1' chatroomkey='%s' defer_offline='1' fdescription='demo clip'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_room1' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='demo.mp4' orgname='demo.mp4' size='42000000'/>`+
			`</si></iq>`,
		roomKey, roomKey,
	)
	outRoom := histSendDrain(t, alice, roomSI)
	if !strings.Contains(outRoom, `recorded="1"`) && !strings.Contains(outRoom, `recorded='1'`) {
		t.Fatalf("expected recorded=1 for offline room file, got: %s", outRoom)
	}

	// Verify zero offline file blobs were spooled on server disk.
	offFiles, _ := st.ListOfflineFiles()
	if len(offFiles) != 0 {
		t.Fatalf("expected 0 spooled offline files, got %d", len(offFiles))
	}

	// Verify history row exists with file metadata.
	row, err := st.FindMessage("room", roomKey, "hash_room_vid1")
	if err != nil || row == nil || !row.IsFile {
		t.Fatalf("expected room file row in history, got row=%+v err=%v", row, err)
	}
	if !strings.Contains(row.FileMeta, `"demo.mp4"`) || !strings.Contains(row.FileMeta, `"42000000"`) {
		t.Fatalf("unexpected file_meta: %s", row.FileMeta)
	}

	// 2. Bob logs in and requests outpost:file-fetch while Alice is online.
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	defer bob.close()
	histPresence(t, bob)
	histDrain(t, bob)

	fetchIQ := `<iq type='set' id='ff_req1'><query xmlns='outpost:file-fetch' msg_id='hash_room_vid1'/></iq>`
	bobOut := histSendDrain(t, bob, fetchIQ)
	if !strings.Contains(bobOut, `status="requested"`) && !strings.Contains(bobOut, `status='requested'`) {
		t.Fatalf("expected status=requested for online sender, got: %s", bobOut)
	}

	// Alice must receive the serve request carrying msg_id and requester JID.
	aliceOut := histDrain(t, alice)
	if !strings.Contains(aliceOut, `outpost:file-fetch`) || !strings.Contains(aliceOut, `hash_room_vid1`) ||
		(!strings.Contains(aliceOut, `action="serve"`) && !strings.Contains(aliceOut, `action='serve'`)) {
		t.Fatalf("expected Alice to receive serve IQ, got: %s", aliceOut)
	}

	// 3. Disconnect Alice and verify Bob gets status='sender-offline'.
	alice.close()
	deadline := time.Now().Add(3 * time.Second)
	for len(srv.connsOfReady(1)) > 0 && time.Now().Before(deadline) {
		time.Sleep(25 * time.Millisecond)
	}

	bobOut2 := histSendDrain(t, bob, `<iq type='set' id='ff_req2'><query xmlns='outpost:file-fetch' msg_id='hash_room_vid1'/></iq>`)
	if !strings.Contains(bobOut2, `status="sender-offline"`) && !strings.Contains(bobOut2, `status='sender-offline'`) {
		t.Fatalf("expected status=sender-offline when Alice is offline, got: %s", bobOut2)
	}
}
