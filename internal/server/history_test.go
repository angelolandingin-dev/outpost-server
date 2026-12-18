package server

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

var histPingSeq atomic.Uint64

// histDrain sends a ping and returns all bytes the server sent before the ping
// response. Because one connection is processed sequentially, every reply,
// echo or streamed history stanza produced by earlier stanzas is captured
// deterministically.
func histDrain(t *testing.T, tc *testClient) string {
	t.Helper()
	id := fmt.Sprintf("hxping%d", histPingSeq.Add(1))
	tc.send(`<iq type='get' id='` + id + `'><ping xmlns='urn:xmpp:ping'/></iq>`)
	out := tc.readUntil(`id="` + id + `"`)
	if _, err := tc.br.ReadString('>'); err != nil {
		t.Fatalf("ping drain tail: %v", err)
	}
	return out
}

func histSendDrain(t *testing.T, tc *testClient, stanza string) string {
	t.Helper()
	tc.send(stanza)
	return histDrain(t, tc)
}

func histLogin(t *testing.T, addr, user, pass, res string) *testClient {
	t.Helper()
	tc := dialClient(t, addr)
	tc.login(user, pass, res)
	return tc
}

func histPresence(t *testing.T, tc *testClient) {
	t.Helper()
	tc.send(`<presence><priority>5</priority></presence>`)
}

func histBodyText(t *testing.T, raw string) string {
	t.Helper()
	idx := strings.LastIndex(raw, "<body>")
	if idx < 0 {
		t.Fatalf("no <body> element in %q", raw)
	}
	rest := raw[idx+len("<body>"):]
	end := strings.Index(rest, "</body>")
	if end < 0 {
		t.Fatalf("unterminated <body> in %q", raw)
	}
	return rest[:end]
}

func TestHistoryDetailSaveLogOnServer(t *testing.T) {
	_, addr, _ := startTestServer(t)
	tc := dialClient(t, addr)
	_, detail := tc.loginWithDetail("alice", "alice-pass", "om")
	fields := strings.Split(detail, "^")
	if len(fields) != 65 || fields[31] != "1" {
		t.Fatalf("Detail fields=%d f31=%q; want 65 fields and f31=1", len(fields), fields[31])
	}
}

func TestHistoryDirectMessagePersistenceEditsReactionsAcks(t *testing.T) {
	_, addr, st := startTestServer(t)
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histPresence(t, alice)
	histPresence(t, bob)
	histDrain(t, alice)
	histDrain(t, bob)

	// Normal DM send persists message + sender S receipt.
	out := histSendDrain(t, alice, `<message to='2@a' type='chat' id='dm1'><body>hello bob</body></message>`)
	if !strings.Contains(out, "<serverdelivered/>") {
		t.Fatalf("missing serverdelivered for dm1: %q", out)
	}
	row, err := st.FindMessage("dm", "1:2", "dm1")
	if err != nil || row == nil {
		t.Fatalf("FindMessage dm1 = %+v, %v", row, err)
	}
	if row.SenderID != 1 || row.RecipientID != 2 || row.Body != "hello bob" || row.IsFile || row.IsEdited || row.IsDeleted || row.AckRequired {
		t.Fatalf("unexpected dm1 row: %+v", row)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", row.CreatedAt); err != nil {
		t.Fatalf("bad CreatedAt %q: %v", row.CreatedAt, err)
	}
	receipts, _ := st.ListReadReceiptsSince(1, "")
	if len(receipts) != 1 || receipts[0].MsgID != "dm1" || receipts[0].RMType != "S" {
		t.Fatalf("alice receipts after send = %+v", receipts)
	}

	// Duplicate msg_id is ignored.
	histSendDrain(t, alice, `<message to='2@a' type='chat' id='dm1'><body>duplicate</body></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.Body != "hello bob" {
		t.Fatalf("duplicate id overwrote body: %+v", row)
	}

	// Sender edits body.
	histSendDrain(t, alice, `<message to='2@a' type='chat'><body>edited body</body><replace xmlns='urn:xmpp:message-correct:0' id='dm1'/></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.Body != "edited body" || !row.IsEdited || row.IsDeleted {
		t.Fatalf("after edit dm1 = %+v", row)
	}

	// Non-sender cannot edit or delete.
	histSendDrain(t, bob, `<message to='1@a' type='chat'><body>hacked</body><replace xmlns='urn:xmpp:message-correct:0' id='dm1'/></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.Body != "edited body" {
		t.Fatalf("unauthorized edit changed body: %+v", row)
	}
	histSendDrain(t, bob, `<message to='1@a' type='chat'><body></body><replace xmlns='urn:xmpp:message-correct:0' id='dm1'/></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.IsDeleted {
		t.Fatalf("unauthorized delete tombstoned dm1: %+v", row)
	}

	// Reactions toggle and update reactions_json.
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm='👍'><x xmlns='jabber:x:event'><reacted/><id>dm1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.ReactionsJSON != `[{"user":"Bob","uid":2,"emoji":"👍"}]` {
		t.Fatalf("reactions after add = %q", row.ReactionsJSON)
	}
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm='👍'><x xmlns='jabber:x:event'><reacted/><id>dm1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.ReactionsJSON != `[]` {
		t.Fatalf("reactions after toggle off = %q", row.ReactionsJSON)
	}
	histSendDrain(t, alice, `<message to='2@a' from='1@a/om' type='chat' rm='🔥'><x xmlns='jabber:x:event'><reacted/><id>dm1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.ReactionsJSON != `[{"user":"Alice","uid":1,"emoji":"🔥"}]` {
		t.Fatalf("reactions after alice add = %q", row.ReactionsJSON)
	}

	// Ack request + acknowledgement from Bob (owner Alice gets A receipt).
	histSendDrain(t, alice, `<message to='2@a' type='chat'><x xmlns='jabber:x:event'><acknowledge/><id>dm1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if !row.AckRequired {
		t.Fatalf("ack request not persisted: %+v", row)
	}
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat'><x xmlns='jabber:x:event'><acknowledged/><id>dm1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if row.AckedByJSON != `{"2":"Bob"}` {
		t.Fatalf("acked_by_json = %q", row.AckedByJSON)
	}

	// Displayed receipt from Bob stores R receipt for Alice.
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat'><x xmlns='jabber:x:event'><displayed/><id>dm1</id></x></message>`)
	receipts, _ = st.ListReadReceiptsSince(1, "")
	codes := map[string]bool{}
	for _, r := range receipts {
		if r.MsgID == "dm1" {
			codes[r.RMType] = true
		}
	}
	if !codes["S"] || !codes["R"] || !codes["A"] {
		t.Fatalf("expected S/R/A receipts for dm1, got %+v", codes)
	}
	if bobRecs, _ := st.ListReadReceiptsSince(2, ""); len(bobRecs) != 0 {
		t.Fatalf("bob should not receive receipts for alice's message: %+v", bobRecs)
	}

	// Sender delete tombstone.
	histSendDrain(t, alice, `<message to='2@a' type='chat'><body></body><replace xmlns='urn:xmpp:message-correct:0' id='dm1'/></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm1")
	if !row.IsDeleted || !row.IsEdited || row.Body != "" {
		t.Fatalf("after delete dm1 = %+v", row)
	}

	// File / reply / ack attributes stored on new message.
	histSendDrain(t, alice, `<message to='2@a' type='chat' id='dm2' rid='dm1' ack='1' file='1' fdescription='spec'><body>file msg</body></message>`)
	row, _ = st.FindMessage("dm", "1:2", "dm2")
	if row == nil || row.ReplyTo != "dm1" || !row.AckRequired || !row.IsFile || !strings.Contains(row.FileMeta, "spec") {
		t.Fatalf("dm2 attrs = %+v", row)
	}
}

func TestHistoryBacklogSyncCutoffAndAuthorization(t *testing.T) {
	_, addr, st := startTestServer(t)
	if _, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass"); err != nil {
		t.Fatalf("create carol: %v", err)
	}
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	carol := histLogin(t, addr, "carol", "carol-pass", "om")

	histSendDrain(t, alice, `<message to='2@a' type='chat' id='h1'><body>from alice to bob</body></message>`)
	histSendDrain(t, bob, `<message to='1@a' type='chat' id='h2'><body>from bob to alice</body></message>`)
	histSendDrain(t, carol, `<message to='1@a' type='chat' id='c1'><body>carol to alice</body></message>`)

	// Old message in A-B history, inserted directly with an old timestamp.
	if _, err := st.InsertMessageIfAbsent(&store.StoredMessage{
		MsgID: "old1", ConvoType: "dm", ConvoKey: "1:2", SenderID: 1, RecipientID: 2,
		Body: "ancient", CreatedAt: "2020-01-01 00:00:00",
	}, nil); err != nil {
		t.Fatalf("insert old1: %v", err)
	}

	// Carol can only see her own conversation; A<->B messages never leak.
	carolOut := histSendDrain(t, carol, `<message type='custom' from='3@a/om' mt='15' mcnt='0' synclog='1' mday='3' os='win' offline='1'/>`)
	if !strings.Contains(carolOut, `<message type="chat" from="3@a" to="1@a" id="c1" dt="`) || !strings.Contains(carolOut, `<body>carol to alice</body>`) {
		t.Fatalf("carol backlog missing her own message: %q", carolOut)
	}
	for _, leaked := range []string{`id="h1"`, `id="h2"`, `id="old1"`, "from alice to bob", "from bob to alice"} {
		if strings.Contains(carolOut, leaked) {
			t.Fatalf("carol backlog leaked another user's data %q: %q", leaked, carolOut)
		}
	}
	if !strings.Contains(carolOut, `cmd="61"`) || !strings.Contains(carolOut, `synclog="1"`) || !strings.Contains(carolOut, `type="custom"`) || !strings.Contains(carolOut, `from="a"`) {
		t.Fatalf("carol backlog missing cmd61 end marker: %q", carolOut)
	}

	// Bob sees both DM directions with correct from/to plus attrs and marker.
	bobOut := histSendDrain(t, bob, `<message type='custom' from='2@a/om' mt='15' mcnt='0' synclog='1' mday='3' os='win' offline='1'/>`)
	for _, want := range []string{
		`<message type="chat" from="1@a" to="2@a" id="h1" dt="`,
		`<message type="chat" from="2@a" to="1@a" id="h2" dt="`,
		`offline="true"`,
		`<body>from alice to bob</body>`,
		`<body>from bob to alice</body>`,
	} {
		if !strings.Contains(bobOut, want) {
			t.Fatalf("bob backlog missing %q: %q", want, bobOut)
		}
	}
	for _, unwanted := range []string{`id="c1"`, `id="old1"`} {
		if strings.Contains(bobOut, unwanted) {
			t.Fatalf("bob backlog unexpectedly contains %q: %q", unwanted, bobOut)
		}
	}
	markerStart := strings.Index(bobOut, `cmd="61"`)
	if markerStart < 0 {
		t.Fatalf("bob backlog missing end marker: %q", bobOut)
	}
	marker := bobOut[markerStart:]
	if !strings.Contains(bobOut[:markerStart], `mt="5"`) || !strings.Contains(marker, `tcnt="2"`) || !strings.Contains(marker, `matched="1"`) || !strings.Contains(marker, `synclog="1"`) {
		t.Fatalf("bob cmd61 marker shape wrong: %q", marker)
	}

	// tdt cursor overrides mday and includes the old row.
	aliceOut := histSendDrain(t, alice, `<message type='custom' from='1@a/om' mt='15' mcnt='0' synclog='1' mday='3' tdt='2019-12-31 00:00:00'/>`)
	for _, want := range []string{
		`<message type="chat" from="1@a" to="2@a" id="old1" dt="2020-01-01 00:00:00" offline="true"><body>ancient</body></message>`,
		`<message type="chat" from="1@a" to="2@a" id="h1" dt="`,
		`<message type="chat" from="2@a" to="1@a" id="h2" dt="`,
		`<message type="chat" from="3@a" to="1@a" id="c1" dt="`,
		`tcnt="4"`,
	} {
		if !strings.Contains(aliceOut, want) {
			t.Fatalf("alice tdt backlog missing %q: %q", want, aliceOut)
		}
	}
}

func TestHistoryStarSyncToggleAndIsolation(t *testing.T) {
	_, addr, st := startTestServer(t)
	a1 := histLogin(t, addr, "alice", "alice-pass", "om")
	a2 := histLogin(t, addr, "alice", "alice-pass", "om2")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histPresence(t, a1)
	histPresence(t, a2)
	histPresence(t, bob)
	histDrain(t, a1)
	histDrain(t, a2)
	histDrain(t, bob)

	// Star a DM message from session 1 -> echoed only to Alice's other session.
	a1Out := histSendDrain(t, a1, `<message id='smsg1' to='2@a' from='1@a/om' type='star' mtype='S' dt='2026-12-16 10:00:00'><body>starred text</body></message>`)
	if strings.Contains(a1Out, `type="star"`) {
		t.Fatalf("sending session should not receive its own star echo: %q", a1Out)
	}
	a2Out := histDrain(t, a2)
	if !strings.Contains(a2Out, `type="star"`) || !strings.Contains(a2Out, `id="smsg1"`) || !strings.Contains(a2Out, `<body>starred text</body>`) {
		t.Fatalf("alice second session missing star echo: %q", a2Out)
	}
	bobOut := histDrain(t, bob)
	if strings.Contains(bobOut, "smsg1") || strings.Contains(bobOut, "starred text") {
		t.Fatalf("star leaked to peer bob: %q", bobOut)
	}
	stars, _ := st.ListStarredMessages(1, "")
	if len(stars) != 1 || stars[0].MsgID != "smsg1" || stars[0].ConvoKey != "1:2" || stars[0].Body != "starred text" || stars[0].MType != "S" || stars[0].IsRoom || stars[0].CreatedAt != "2026-12-16 10:00:00" {
		t.Fatalf("alice starred rows = %+v", stars)
	}

	// Star sync returns the row as type='star' + cmd61 end marker.
	syncOut := histSendDrain(t, a1, `<message type='custom' from='1@a/om' mt='15' mtype='star'/>`)
	wantStanza := `<message type="star" from="2@a" to="1@a/om" id="smsg1" mtype="S" dt="2026-12-16 10:00:00"><body>starred text</body></message>`
	if !strings.Contains(syncOut, wantStanza) {
		t.Fatalf("star sync missing %q: %q", wantStanza, syncOut)
	}
	if !strings.Contains(syncOut, `cmd="61"`) || !strings.Contains(syncOut, `mtype="star"`) || !strings.Contains(syncOut, `tcnt="1"`) || !strings.Contains(syncOut, `matched="1"`) {
		t.Fatalf("star sync end marker wrong: %q", syncOut)
	}
	// tdt filter excludes older stars.
	filteredOut := histSendDrain(t, a1, `<message type='custom' from='1@a/om' mt='15' mtype='star' tdt='2999-01-01 00:00:00'/>`)
	if strings.Contains(filteredOut, `id="smsg1"`) || !strings.Contains(filteredOut, `tcnt="0"`) || !strings.Contains(filteredOut, `cmd="61"`) {
		t.Fatalf("star tdt filter wrong: %q", filteredOut)
	}

	// Room star persists as chatroom='1' and syncs with the room as source.
	histSendDrain(t, a1, `<message id='rsmsg1' to='room1@conference.a/Alice' from='1@a/om' type='star' chatroom='1' mtype='R' dt='2026-12-16 11:00:00' fi='1'><body>room star</body></message>`)
	roomEcho := histDrain(t, a2)
	if !strings.Contains(roomEcho, `id="rsmsg1"`) || !strings.Contains(roomEcho, `type="star"`) {
		t.Fatalf("second session missing room star echo: %q", roomEcho)
	}
	stars, _ = st.ListStarredMessages(1, "")
	if len(stars) != 2 {
		t.Fatalf("alice starred rows after room star = %+v", stars)
	}
	var roomStar *store.StarredMessage
	for i := range stars {
		if stars[i].MsgID == "rsmsg1" {
			roomStar = &stars[i]
		}
	}
	if roomStar == nil || !roomStar.IsRoom || !roomStar.IsFile || roomStar.ConvoKey != "room1@conference.a" {
		t.Fatalf("room star row wrong: %+v", roomStar)
	}
	syncOut = histSendDrain(t, a1, `<message type='custom' from='1@a/om' mt='15' mtype='star'/>`)
	wantRoomStanza := `<message type="star" from="room1@conference.a" to="1@a/om" id="rsmsg1" mtype="R" dt="2026-12-16 11:00:00" fi="1" chatroom="1"><body>room star</body></message>`
	if !strings.Contains(syncOut, wantRoomStanza) || !strings.Contains(syncOut, `tcnt="2"`) {
		t.Fatalf("star sync missing room stanza %q: %q", wantRoomStanza, syncOut)
	}

	// Unstar removes only the sender's row and echoes to other sessions.
	histSendDrain(t, a1, `<message id='smsg1' to='2@a' from='1@a/om' type='star' dt='2026-12-16 10:00:00'/>`)
	unstarEcho := histDrain(t, a2)
	if !strings.Contains(unstarEcho, `type="star"`) || !strings.Contains(unstarEcho, `id="smsg1"`) {
		t.Fatalf("second session missing unstar echo: %q", unstarEcho)
	}
	stars, _ = st.ListStarredMessages(1, "")
	if len(stars) != 1 || stars[0].MsgID != "rsmsg1" {
		t.Fatalf("alice starred rows after unstar = %+v", stars)
	}
	syncOut = histSendDrain(t, a1, `<message type='custom' from='1@a/om' mt='15' mtype='star'/>`)
	if strings.Contains(syncOut, `id="smsg1"`) || !strings.Contains(syncOut, `id="rsmsg1"`) {
		t.Fatalf("star sync after unstar = %q", syncOut)
	}
	bobAll := histDrain(t, bob)
	if strings.Contains(bobAll, "smsg1") || strings.Contains(bobAll, "rsmsg1") || strings.Contains(bobAll, `type="star"`) {
		t.Fatalf("star traffic leaked to bob: %q", bobAll)
	}

	// Stars are per-user: Bob's star of the same message id is isolated.
	histSendDrain(t, bob, `<message id='smsg1' to='1@a' from='2@a/om' type='star' mtype='S' dt='2026-12-16 12:00:00'><body>bob star</body></message>`)
	bobStars, _ := st.ListStarredMessages(2, "")
	if len(bobStars) != 1 || bobStars[0].Body != "bob star" || bobStars[0].ConvoKey != "1:2" {
		t.Fatalf("bob starred rows = %+v", bobStars)
	}
	aliceStars, _ := st.ListStarredMessages(1, "")
	if len(aliceStars) != 1 || aliceStars[0].MsgID != "rsmsg1" {
		t.Fatalf("bob star altered alice rows: %+v", aliceStars)
	}
	bobSync := histSendDrain(t, bob, `<message type='custom' from='2@a/om' mt='15' mtype='star'/>`)
	if !strings.Contains(bobSync, `<message type="star" from="1@a" to="2@a/om" id="smsg1" mtype="S" dt="2026-12-16 12:00:00"><body>bob star</body></message>`) {
		t.Fatalf("bob star sync wrong: %q", bobSync)
	}
}

func TestHistoryDmPinSyncLiveEchoAndIsolation(t *testing.T) {
	_, addr, st := startTestServer(t)
	a1 := histLogin(t, addr, "alice", "alice-pass", "om")
	a2 := histLogin(t, addr, "alice", "alice-pass", "om2")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histPresence(t, a1)
	histPresence(t, a2)
	histPresence(t, bob)
	histDrain(t, a1)
	histDrain(t, a2)
	histDrain(t, bob)

	// Empty GET -> JSON array [] reply with syncdate, only to requester.
	out := histSendDrain(t, a1, `<message id='pg0' from='1@a/om' type='custom' mt='5' cmd='151' sessionid='x' mode='GET' syncdate=''/>`)
	if !strings.Contains(out, `cmd="151"`) || !strings.Contains(out, `mode="GET"`) || !strings.Contains(out, `type="custom"`) || !strings.Contains(out, `from="1@a"`) || !strings.Contains(out, `to="1@a/om"`) {
		t.Fatalf("empty pin GET reply shape wrong: %q", out)
	}
	if histBodyText(t, out) != "[]" {
		t.Fatalf("empty pin GET body = %q, want []", histBodyText(t, out))
	}
	if strings.Contains(out, `syncdate=""`) {
		t.Fatalf("pin GET reply syncdate should be non-empty: %q", out)
	}
	if a2Out := histDrain(t, a2); strings.Contains(a2Out, `cmd="151"`) {
		t.Fatalf("pin GET replied to second session: %q", a2Out)
	}

	// Live pin persists raw JSON body and echoes only to Alice's other session.
	payload := `{"UserID":1,"DisplayName":"Alice","MessageID":"m1","Message":"pinned msg","MessageDate":"2026-12-16 10:00:00"}`
	a1Out := histSendDrain(t, a1, `<message id='p1' to='2@a' from='1@a/om' type='custom' mt='5' cmd='151' chatroom='0'><body>`+payload+`</body></message>`)
	if strings.Contains(a1Out, `cmd="151"`) {
		t.Fatalf("live pin echoed back to sending session: %q", a1Out)
	}
	a2Out := histDrain(t, a2)
	if !strings.Contains(a2Out, `cmd="151"`) || !strings.Contains(a2Out, `mode="Add"`) || !strings.Contains(a2Out, `chatroom="0"`) ||
		!strings.Contains(a2Out, `from="1@a"`) || !strings.Contains(a2Out, `to="2@a"`) || !strings.Contains(a2Out, `id="p1"`) ||
		!strings.Contains(a2Out, `<body>`+payload+`</body>`) {
		t.Fatalf("live pin echo missing fields: %q", a2Out)
	}
	if bobOut := histDrain(t, bob); strings.Contains(bobOut, `cmd="151"`) || strings.Contains(bobOut, "pinned msg") {
		t.Fatalf("DM pin leaked to peer bob: %q", bobOut)
	}
	pins, err := st.ListDmPins(1, "")
	if err != nil || len(pins) != 1 || pins[0].PeerID != 2 || pins[0].PinMessage != payload || pins[0].UpdatedAt == "" {
		t.Fatalf("alice pins = %+v, %v", pins, err)
	}
	if bobPins, _ := st.ListDmPins(2, ""); len(bobPins) != 0 {
		t.Fatalf("bob pins should be empty: %+v", bobPins)
	}

	// GET returns JSON array item matching Phoenix's pin sync parser.
	out = histSendDrain(t, a1, `<message type='custom' mt='5' cmd='151' mode='GET' syncdate=''/>`)
	var items []struct {
		PinID        int64  `json:"pin_id"`
		UserID       int64  `json:"user_id"`
		PinUserID    int64  `json:"pin_user_id"`
		Message      string `json:"Message"`
		ModifiedDate string `json:"modified_date"`
	}
	if err := json.Unmarshal([]byte(histBodyText(t, out)), &items); err != nil {
		t.Fatalf("pin GET body not JSON: %v (%q)", err, out)
	}
	if len(items) != 1 || items[0].UserID != 1 || items[0].PinUserID != 2 || items[0].PinID == 0 || items[0].Message != payload || items[0].ModifiedDate == "" {
		t.Fatalf("pin GET items = %+v", items)
	}
	if strings.Contains(out, `syncdate=""`) {
		t.Fatalf("pin GET with data missing syncdate: %q", out)
	}
	if a2Out := histDrain(t, a2); strings.Contains(a2Out, `cmd="151"`) {
		t.Fatalf("second pin GET replied to second session: %q", a2Out)
	}

	// Unpin stores empty pin_message, echoes empty body; GET reports empty Message.
	a1Out = histSendDrain(t, a1, `<message id='p2' to='2@a' from='1@a/om' type='custom' mt='5' cmd='151' chatroom='0'/>`)
	if strings.Contains(a1Out, `cmd="151"`) {
		t.Fatalf("unpin echoed back to sender: %q", a1Out)
	}
	a2Out = histDrain(t, a2)
	if !strings.Contains(a2Out, `id="p2"`) || !strings.Contains(a2Out, `mode="Add"`) || !strings.Contains(a2Out, `<body/>`) {
		t.Fatalf("unpin echo wrong: %q", a2Out)
	}
	if bobOut := histDrain(t, bob); strings.Contains(bobOut, `cmd="151"`) {
		t.Fatalf("unpin leaked to bob: %q", bobOut)
	}
	pins, _ = st.ListDmPins(1, "")
	if len(pins) != 1 || pins[0].PinMessage != "" || pins[0].UpdatedAt == "" {
		t.Fatalf("pins after unpin = %+v", pins)
	}
	out = histSendDrain(t, a1, `<message type='custom' mt='5' cmd='151' mode='GET' syncdate=''/>`)
	items = nil
	if err := json.Unmarshal([]byte(histBodyText(t, out)), &items); err != nil {
		t.Fatalf("pin GET body after unpin not JSON: %v", err)
	}
	if len(items) != 1 || items[0].Message != "" {
		t.Fatalf("pin GET after unpin = %+v", items)
	}
}

func TestHistorySettingsSyncCmd143(t *testing.T) {
	_, addr, st := startTestServer(t)
	a1 := histLogin(t, addr, "alice", "alice-pass", "om")
	a2 := histLogin(t, addr, "alice", "alice-pass", "om2")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histPresence(t, a1)
	histPresence(t, a2)
	histPresence(t, bob)
	histDrain(t, a1)
	histDrain(t, a2)
	histDrain(t, bob)

	// Empty GET -> {} snapshot with empty syncdate.
	out := histSendDrain(t, a1, `<message type='custom' mt='5' cmd='143' mode='GET' syncdate=''/>`)
	if !strings.Contains(out, `cmd="143"`) || !strings.Contains(out, `mode="GET"`) || !strings.Contains(out, `syncdate=""`) {
		t.Fatalf("empty settings GET shape wrong: %q", out)
	}
	if histBodyText(t, out) != "{}" {
		t.Fatalf("empty settings GET body = %q, want {}", histBodyText(t, out))
	}
	if a2Out := histDrain(t, a2); strings.Contains(a2Out, `cmd="143"`) {
		t.Fatalf("settings GET replied to other session: %q", a2Out)
	}

	// ADD stores each top-level JSON member, normalized type-exact, and echoes
	// an empty-body syncdate stanza to the user's other sessions.
	addBody := `{"theme":"dark","fontSize":14,"notif":{"sound":true},"flags":["a","b"],"enabled":true,"nothing":null}`
	a1Out := histSendDrain(t, a1, `<message type='custom' mt='5' cmd='143' mode='ADD'><body>`+addBody+`</body></message>`)
	if strings.Contains(a1Out, `cmd="143"`) {
		t.Fatalf("settings ADD echoed to sending session: %q", a1Out)
	}
	a2Out := histDrain(t, a2)
	if !strings.Contains(a2Out, `cmd="143"`) || !strings.Contains(a2Out, `mode="ADD"`) || !strings.Contains(a2Out, `syncdate="`) ||
		!strings.Contains(a2Out, `sessionid="`) || !strings.Contains(a2Out, `from="1@a"`) || !strings.Contains(a2Out, `to="1@a/om2"`) {
		t.Fatalf("settings ADD echo shape wrong: %q", a2Out)
	}
	if strings.Contains(a2Out, "theme") {
		t.Fatalf("settings ADD echo should be empty-body: %q", a2Out)
	}
	rows, err := st.ListUserSettings(1)
	if err != nil || len(rows) != 6 {
		t.Fatalf("stored settings = %+v, %v", rows, err)
	}
	wantVals := map[string]string{
		"enabled":  "true",
		"flags":    `["a","b"]`,
		"fontSize": "14",
		"nothing":  "null",
		"notif":    `{"sound":true}`,
		"theme":    `"dark"`,
	}
	for _, r := range rows {
		if wantVals[r.Key] != r.Value {
			t.Fatalf("setting %q = %q, want %q", r.Key, r.Value, wantVals[r.Key])
		}
		if r.UpdatedAt == "" {
			t.Fatalf("setting %q missing updated_at", r.Key)
		}
	}

	// ADDMULTIPLE from second session updates/creates and echoes to a1.
	histSendDrain(t, a2, `<message type='custom' mt='5' cmd='143' mode='ADDMULTIPLE'><body>{"theme":"light","extra":42}</body></message>`)
	a1Out = histDrain(t, a1)
	if !strings.Contains(a1Out, `cmd="143"`) || !strings.Contains(a1Out, `mode="ADDMULTIPLE"`) || !strings.Contains(a1Out, `syncdate="`) {
		t.Fatalf("ADDMULTIPLE echo missing: %q", a1Out)
	}

	// Malformed / non-object ADD is ignored (no store change, no echo).
	histSendDrain(t, a1, `<message type='custom' mt='5' cmd='143' mode='ADD'><body>{not json</body></message>`)
	histSendDrain(t, a1, `<message type='custom' mt='5' cmd='143' mode='ADD'><body>[1,2]</body></message>`)
	histSendDrain(t, a1, `<message type='custom' mt='5' cmd='143' mode='ADD'><body></body></message>`)
	if a2Out := histDrain(t, a2); strings.Contains(a2Out, `cmd="143"`) {
		t.Fatalf("malformed settings ADD produced echo: %q", a2Out)
	}

	// GET returns full sorted snapshot equal to latest updated_at.
	out = histSendDrain(t, a2, `<message type='custom' mt='5' cmd='143' mode='GET'/>`)
	if !strings.Contains(out, `cmd="143"`) || !strings.Contains(out, `mode="GET"`) {
		t.Fatalf("settings GET shape wrong: %q", out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(histBodyText(t, out)), &got); err != nil {
		t.Fatalf("settings GET body invalid JSON: %v (%q)", err, histBodyText(t, out))
	}
	if len(got) != 7 || got["theme"] != "light" || got["fontSize"] != float64(14) || got["enabled"] != true || got["nothing"] != nil || got["extra"] != float64(42) {
		t.Fatalf("settings GET values = %#v", got)
	}
	if notif, ok := got["notif"].(map[string]any); !ok || notif["sound"] != true {
		t.Fatalf("settings GET notif = %#v", got["notif"])
	}
	if flags, ok := got["flags"].([]any); !ok || len(flags) != 2 || flags[0] != "a" || flags[1] != "b" {
		t.Fatalf("settings GET flags = %#v", got["flags"])
	}
	rows, _ = st.ListUserSettings(1)
	latest := ""
	for _, r := range rows {
		if r.UpdatedAt > latest {
			latest = r.UpdatedAt
		}
	}
	if sd := extractAttrValue(out, `syncdate="`); sd == "" || sd != latest {
		t.Fatalf("settings GET syncdate = %q, want latest %q", sd, latest)
	}
	if strings.Contains(out, `mode="GET" syncdate=""`) {
		t.Fatalf("settings GET with data has empty syncdate: %q", out)
	}

	// Settings are isolated per user.
	bobOut := histSendDrain(t, bob, `<message type='custom' mt='5' cmd='143' mode='GET'/>`)
	if body := histBodyText(t, bobOut); body != "{}" {
		t.Fatalf("bob settings GET body = %q, want {}", body)
	}
	if bobRows, _ := st.ListUserSettings(2); len(bobRows) != 0 {
		t.Fatalf("bob settings rows = %+v, want empty", bobRows)
	}
}

func TestHistoryReadStateSyncCmd74AndCmd89(t *testing.T) {
	_, addr, st := startTestServer(t)
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")

	histSendDrain(t, alice, `<message to='2@a' type='chat' id='rm1'><body>read me</body></message>`)
	histSendDrain(t, alice, `<message to='2@a' type='chat'><x xmlns='jabber:x:event'><acknowledge/><id>rm1</id></x></message>`)
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat'><x xmlns='jabber:x:event'><displayed/><id>rm1</id></x></message>`)
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat'><x xmlns='jabber:x:event'><acknowledged/><id>rm1</id></x></message>`)

	row, _ := st.FindMessage("dm", "1:2", "rm1")
	if row == nil || row.AckedByJSON != `{"2":"Bob"}` || !row.AckRequired {
		t.Fatalf("rm1 row = %+v", row)
	}
	tbl := "M" + row.CreatedAt[0:4] + row.CreatedAt[5:7]

	// cmd 89 DM activity pull returns all persisted codes for the user.
	out := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='S|rm1|||2026-12-16 00:00:00' dt=''/>`)
	if !strings.Contains(out, `cmd="89"`) || !strings.Contains(out, `matched="1"`) || strings.Contains(out, `chatroom="1"`) {
		t.Fatalf("cmd89 DM reply shape wrong: %q", out)
	}
	if !strings.Contains(out, `lastsyncid="S|rm1"`) {
		t.Fatalf("cmd89 DM reply missing lastsyncid: %q", out)
	}
	entries := strings.Split(histBodyText(t, out), ",")
	byCode := map[string][]string{}
	for _, ent := range entries {
		fields := strings.Split(ent, "|")
		if len(fields) == 0 || fields[0] == "" {
			continue
		}
		byCode[fields[0]] = fields
	}
	if len(byCode) != 3 {
		t.Fatalf("cmd89 DM entries = %q", histBodyText(t, out))
	}
	if f := byCode["S"]; len(f) != 5 || f[1] != "rm1" || f[2] != "1" || f[4] != tbl {
		t.Fatalf("cmd89 S entry = %v", byCode["S"])
	}
	if f := byCode["R"]; len(f) != 5 || f[1] != "rm1" || f[2] != "1" || f[4] != tbl {
		t.Fatalf("cmd89 R entry = %v", byCode["R"])
	}
	if f := byCode["A"]; len(f) != 5 || f[1] != "rm1" || f[2] != "1" || f[3] != "2" || f[4] != tbl {
		t.Fatalf("cmd89 A entry = %v", byCode["A"])
	}

	// dt in the future filters out all rows but still replies matched=1.
	futureOut := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='S|rm1|||2026-12-16 00:00:00' dt='2999-01-01 00:00:00'/>`)
	if !strings.Contains(futureOut, `cmd="89"`) || !strings.Contains(futureOut, `matched="1"`) || strings.Contains(futureOut, "rm1") {
		t.Fatalf("cmd89 future dt reply wrong: %q", futureOut)
	}

	// Bob cannot see receipts that belong to Alice.
	bobOut := histSendDrain(t, bob, `<message type='custom' mt='5' cmd='89' mid='S|rm1|||2026-12-16 00:00:00' dt=''/>`)
	if strings.Contains(bobOut, "rm1") || strings.Contains(bobOut, `S|`) || strings.Contains(bobOut, `A|`) {
		t.Fatalf("bob cmd89 leaked alice receipts: %q", bobOut)
	}

	// cmd 74 legacy A: field[0]=msgID, field[2]=actorUID, field[4]=table.
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' mid='rm1|1' amid='rm1' rmtype='A'/>`)
	if !strings.Contains(out, `cmd="74"`) || !strings.Contains(out, `rmtype="A"`) || !strings.Contains(out, `matched="1"`) {
		t.Fatalf("cmd74 A shape wrong: %q", out)
	}
	f := strings.Split(histBodyText(t, out), "|")
	if len(f) != 5 || f[0] != "rm1" || f[1] == "" || f[2] != "2" || f[4] != tbl {
		t.Fatalf("cmd74 A fields = %v (raw %q)", f, histBodyText(t, out))
	}

	// cmd 74 S and R legacy replies: field[0]=msgID.
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' mid='rm1' amid='rm1' rmtype='S'/>`)
	if f := strings.Split(histBodyText(t, out), "|"); len(f) != 3 || f[0] != "rm1" || f[1] == "" || f[2] != "1" {
		t.Fatalf("cmd74 S fields = %v (raw %q)", f, histBodyText(t, out))
	}
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' mid='rm1' amid='rm1' rmtype='R'/>`)
	if !strings.Contains(out, `rmtype="R"`) {
		t.Fatalf("cmd74 R rmtype wrong: %q", out)
	}
	if f := strings.Split(histBodyText(t, out), "|"); len(f) != 3 || f[0] != "rm1" || f[2] != "1" {
		t.Fatalf("cmd74 R fields = %v", f)
	}

	// cmd 74 GA with no room receipts -> empty body, matched=1.
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' mid='none|1' rmtype='GA'/>`)
	if !strings.Contains(out, `rmtype="GA"`) || !strings.Contains(out, `matched="1"`) || strings.Contains(out, "none") {
		t.Fatalf("cmd74 empty GA reply wrong: %q", out)
	}
}

func TestHistoryRoomMessagePersistenceAndRoomSync(t *testing.T) {
	srv, addr, st := startTestServer(t)

	u1, err := st.GetUserByID(1)
	if err != nil {
		t.Fatalf("GetUserByID alice: %v", err)
	}
	u2, err := st.GetUserByID(2)
	if err != nil {
		t.Fatalf("GetUserByID bob: %v", err)
	}
	aliceSnap := connSnapshot{hasUser: true, user: *u1, bound: true, fullJID: "1@a/om", bareJID: "1@a", sessionID: "s1"}
	bobSnap := connSnapshot{hasUser: true, user: *u2, bound: true, fullJID: "2@a/om", bareJID: "2@a", sessionID: "s2"}
	parse := func(raw string) *xmlstream.Node {
		t.Helper()
		n, err := xmlstream.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return n
	}
	const room = "room1@conference.a"

	// Normal room message persists under convo_type=room, recipient 0.
	record := func(snap connSnapshot, raw string) {
		t.Helper()
		srv.recordRoomMessage(snap, parse(raw), room)
	}
	record(aliceSnap, `<message type='groupchat' id='rmsg1' to='room1@conference.a/Alice'><body>hello room</body></message>`)
	row, err := st.FindMessage("room", room, "rmsg1")
	if err != nil || row == nil {
		t.Fatalf("FindMessage rmsg1 = %+v, %v", row, err)
	}
	if row.SenderID != 1 || row.RecipientID != 0 || row.Body != "hello room" || row.ConvoType != "room" {
		t.Fatalf("rmsg1 row = %+v", row)
	}
	if any, _ := st.FindMessageAnyConvo("rmsg1"); any == nil || any.ConvoType != "room" {
		t.Fatalf("FindMessageAnyConvo rmsg1 = %+v", any)
	}

	// Typing / empty body is ignored.
	record(aliceSnap, `<message type='groupchat' to='room1@conference.a/Alice'/>`)
	if _, err := st.FindMessage("room", room, ""); err != nil {
		t.Fatalf("FindMessage empty: %v", err)
	}

	// Edit by sender; edit by non-sender is rejected.
	record(aliceSnap, `<message type='groupchat'><body>edited room</body><replace xmlns='urn:xmpp:message-correct:0' id='rmsg1'/></message>`)
	row, _ = st.FindMessage("room", room, "rmsg1")
	if row.Body != "edited room" || !row.IsEdited || row.IsDeleted {
		t.Fatalf("room edit failed: %+v", row)
	}
	record(bobSnap, `<message type='groupchat'><body>hacked room</body><replace xmlns='urn:xmpp:message-correct:0' id='rmsg1'/></message>`)
	row, _ = st.FindMessage("room", room, "rmsg1")
	if row.Body != "edited room" {
		t.Fatalf("unauthorized room edit changed body: %+v", row)
	}

	// Second message for events.
	record(aliceSnap, `<message type='groupchat' id='rmsg2' to='room1@conference.a/Alice'><body>second</body></message>`)
	record(bobSnap, `<message type='groupchat' to='room1@conference.a/Bob' rm='🎉'><x xmlns='jabber:x:event'><reacted/><id>rmsg2</id></x></message>`)
	row, _ = st.FindMessage("room", room, "rmsg2")
	if row.ReactionsJSON != `[{"user":"Bob","uid":2,"emoji":"🎉"}]` {
		t.Fatalf("room reactions = %q", row.ReactionsJSON)
	}
	record(bobSnap, `<message type='groupchat' to='room1@conference.a/Bob'><x xmlns='jabber:x:event'><acknowledged/><id>rmsg2</id></x></message>`)
	row, _ = st.FindMessage("room", room, "rmsg2")
	if row.AckedByJSON != `{"2":"Bob"}` {
		t.Fatalf("room acked_by_json = %q", row.AckedByJSON)
	}
	record(bobSnap, `<message type='groupchat' to='room1@conference.a/Bob'><x xmlns='jabber:x:event'><displayed/><id>rmsg2</id></x></message>`)

	// Delete by sender; delete by non-sender rejected.
	record(bobSnap, `<message type='groupchat'><body></body><replace xmlns='urn:xmpp:message-correct:0' id='rmsg1'/></message>`)
	row, _ = st.FindMessage("room", room, "rmsg1")
	if row.IsDeleted {
		t.Fatalf("unauthorized room delete tombstoned rmsg1")
	}
	record(aliceSnap, `<message type='groupchat'><body></body><replace xmlns='urn:xmpp:message-correct:0' id='rmsg1'/></message>`)
	row, _ = st.FindMessage("room", room, "rmsg1")
	if !row.IsDeleted || row.Body != "" {
		t.Fatalf("room delete failed: %+v", row)
	}

	// Room acks stay in read_receipts while per-reader seen-by rows live in
	// room_readers (multiple readers per message must not collide).
	recs, _ := st.ListReadReceiptsSince(1, "")
	codes := map[string]bool{}
	for _, r := range recs {
		if r.MsgID == "rmsg2" {
			codes[r.RMType] = true
		}
	}
	readers, _ := st.ListRoomReadersSince(1, "")
	foundReader := false
	for _, rr := range readers {
		if rr.MsgID == "rmsg2" && rr.RoomKey == room && rr.ReaderUID == 2 && rr.ReaderName == "Bob" {
			foundReader = true
		}
	}
	if !codes["GA"] || !foundReader {
		t.Fatalf("expected GA receipt + R room reader for rmsg2, got codes=%+v readers=%+v", codes, readers)
	}
	row, _ = st.FindMessage("room", room, "rmsg2")
	tbl := "M" + row.CreatedAt[0:4] + row.CreatedAt[5:7]

	// End-to-end room sync replies over TCP (no room rows are needed for the
	// requesting owner's own receipts).
	alice := histLogin(t, addr, "alice", "alice-pass", "om")

	// cmd 89 GA query replies chatroom="1" with applyRoom 7-field entries.
	out := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='GA|rmsg2|1|room1@conference.a|2026-12-16 00:00:00' dt=''/>`)
	if !strings.Contains(out, `cmd="89"`) || !strings.Contains(out, `matched="1"`) || !strings.Contains(out, `chatroom="1"`) {
		t.Fatalf("room cmd89 reply shape wrong: %q", out)
	}
	entries := strings.Split(histBodyText(t, out), ",")
	if len(entries) != 2 {
		t.Fatalf("room cmd89 entries = %q, want 2", histBodyText(t, out))
	}
	foundGA, foundR := false, false
	for _, ent := range entries {
		f := strings.Split(ent, "|")
		if len(f) != 7 {
			t.Fatalf("room cmd89 entry not 7 fields: %v", f)
		}
		if f[1] != "rmsg2" || f[4] != room || f[5] != tbl {
			t.Fatalf("room cmd89 entry fields wrong: %v", f)
		}
		if f[0] == "GA" && f[3] == "2" && f[6] == "Bob" {
			foundGA = true
		}
		if f[0] == "R" && f[6] != "" {
			foundR = true
		}
	}
	if !foundGA || !foundR {
		t.Fatalf("room cmd89 entries missing expected GA(Bob)/R: %q", histBodyText(t, out))
	}

	// Non-room cmd89 query must not include Alice's room receipts.
	dm89 := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='S|||2026-12-16 00:00:00' dt=''/>`)
	if strings.Contains(dm89, "rmsg2") || strings.Contains(dm89, `chatroom="1"`) {
		t.Fatalf("non-room cmd89 included room receipts: %q", dm89)
	}

	// Legacy cmd74 GA reply (no chatroom attr): field[0]=msgID, field[2]=actorUID, field[5]=table.
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' mid='rmsg2|1' rmtype='GA'/>`)
	if strings.Contains(out, `chatroom="1"`) || !strings.Contains(out, `rmtype="GA"`) || !strings.Contains(out, `matched="1"`) {
		t.Fatalf("room cmd74 GA reply shape wrong: %q", out)
	}
	foundGA = false
	for _, ent := range strings.Split(histBodyText(t, out), ",") {
		f := strings.Split(ent, "|")
		if len(f) != 6 || f[0] != "rmsg2" || f[5] != tbl {
			t.Fatalf("cmd74 GA entry wrong: %v", f)
		}
		if f[2] == "2" {
			foundGA = true
		}
	}
	if !foundGA {
		t.Fatalf("cmd74 GA entries missing actor 2: %q", histBodyText(t, out))
	}

	// Explicit chatroom cmd74 request also returns applyRoom entries.
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' mid='rmsg2|1' rmtype='R' chatroom='1'/>`)
	if !strings.Contains(out, `chatroom="1"`) || !strings.Contains(histBodyText(t, out), "|rmsg2|") {
		t.Fatalf("chatroom cmd74 reply wrong: %q", out)
	}
}

func TestHistoryDeliveredStarRemovedVotesAndRoomActorColumns(t *testing.T) {
	srv, addr, st := startTestServer(t)
	u1, err := st.GetUserByID(1)
	if err != nil {
		t.Fatalf("GetUserByID alice: %v", err)
	}
	u2, err := st.GetUserByID(2)
	if err != nil {
		t.Fatalf("GetUserByID bob: %v", err)
	}
	aliceSnap := connSnapshot{hasUser: true, user: *u1, bound: true, fullJID: "1@a/om", bareJID: "1@a", sessionID: "s1"}
	bobSnap := connSnapshot{hasUser: true, user: *u2, bound: true, fullJID: "2@a/om", bareJID: "2@a", sessionID: "s2"}
	parse := func(raw string) *xmlstream.Node {
		t.Helper()
		n, err := xmlstream.Parse(raw)
		if err != nil {
			t.Fatalf("parse %q: %v", raw, err)
		}
		return n
	}

	// Delivered receipt from Bob persists as DL for sender Alice with actor fields.
	srv.recordDirectMessage(aliceSnap, parse(`<message type='chat' to='2@a' id='dm1'><body>hi</body></message>`), 2, "2@a")
	srv.recordDirectMessage(bobSnap, parse(`<message from='2@a/om' to='1@a' type='chat'><x xmlns='jabber:x:event'><delivered/><id>dm1</id></x></message>`), 1, "1@a")
	recs, _ := st.ListReadReceiptsSince(1, "")
	foundDL := false
	for _, r := range recs {
		if r.MsgID == "dm1" && r.RMType == "DL" {
			if r.ActorUID != 2 || r.ActorName != "Bob" {
				t.Fatalf("DL receipt actor = %d %q, want 2 Bob", r.ActorUID, r.ActorName)
			}
			foundDL = true
		}
	}
	if !foundDL {
		t.Fatalf("DL receipt not stored: %+v", recs)
	}

	// Vote tally persists on the message and appears in history sync.
	srv.recordDirectMessage(bobSnap, parse(`<message from='2@a/om' to='1@a' type='chat' vm='2:yes'><x xmlns='jabber:x:event'><voted/><id>dm1</id></x></message>`), 1, "1@a")
	row, _ := st.FindMessage("dm", "1:2", "dm1")
	if row == nil || row.Votes != "2:yes" {
		t.Fatalf("stored votes = %+v, want 2:yes", row)
	}
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	out := histSendDrain(t, alice, `<message type='custom' from='1@a/om' mt='15' synclog='1' mday='1'/>`)
	if !strings.Contains(out, `vm="2:yes"`) || !strings.Contains(out, `id="dm1"`) {
		t.Fatalf("history sync missing votes: %q", out)
	}
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='DL|dm1' dt=''/>`)
	if !strings.Contains(histBodyText(t, out), "DL|dm1") {
		t.Fatalf("cmd89 missing DL entry: %q", out)
	}

	// Unstar writes SR so other sessions remove the star.
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histSendDrain(t, bob, `<message type='star' from='2@a/om' to='1@a' id='dm1' mtype='R' dt='2026-12-16 10:00:00'><body>hi</body></message>`)
	histSendDrain(t, bob, `<message type='star' from='2@a/om' to='1@a' id='dm1' dt='2026-12-16 10:00:00'><body></body></message>`)
	bobRecs, _ := st.ListReadReceiptsSince(2, "")
	foundSR := false
	for _, r := range bobRecs {
		if r.MsgID == "dm1" && r.RMType == "SR" {
			foundSR = true
		}
	}
	if !foundSR {
		t.Fatalf("SR receipt not stored: %+v", bobRecs)
	}
	out = histSendDrain(t, bob, `<message type='custom' mt='5' cmd='89' mid='SR|dm1' dt=''/>`)
	if !strings.Contains(histBodyText(t, out), "SR|dm1") {
		t.Fatalf("cmd89 missing SR entry: %q", out)
	}

	// Room receipts persist room_key and actor columns.
	const room = "room1@conference.a"
	srv.recordRoomMessage(aliceSnap, parse(`<message type='groupchat' id='r1' to='room1@conference.a/Alice'><body>room hi</body></message>`), room)
	srv.recordRoomMessage(bobSnap, parse(`<message type='groupchat' to='room1@conference.a/Bob'><x xmlns='jabber:x:event'><displayed/><id>r1</id></x></message>`), room)
	readers, _ := st.ListRoomReadersSince(1, "")
	foundRoomR := false
	for _, rr := range readers {
		if rr.MsgID == "r1" {
			if rr.RoomKey != room || rr.ReaderUID != 2 || rr.ReaderName != "Bob" {
				t.Fatalf("room reader row = %+v", rr)
			}
			foundRoomR = true
		}
	}
	if !foundRoomR {
		t.Fatalf("room reader row not stored: %+v", readers)
	}
	out = histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='R|r1' chatroom='1' dt=''/>`)
	body := histBodyText(t, out)
	if !strings.Contains(body, "|r1|") || !strings.Contains(body, "|"+room+"|") || !strings.Contains(body, "|Bob") {
		t.Fatalf("room cmd89 missing actor/room columns: %q", out)
	}
}

func TestUnauthorizedDMReplaceDroppedAndDMDisplayedCap(t *testing.T) {
	_, addr, st := startTestServer(t)
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	bob2 := histLogin(t, addr, "bob", "bob-pass", "om2")
	histPresence(t, alice)
	histPresence(t, bob)
	histPresence(t, bob2)
	histDrain(t, alice)
	histDrain(t, bob)
	histDrain(t, bob2)

	// Alice sends dm_orig to Bob.
	histSendDrain(t, alice, `<message to='2@a' type='chat' id='dm_orig'><body>alice original</body></message>`)
	_ = histDrain(t, bob)
	_ = histDrain(t, bob2)

	// Bob tries unauthorized <replace> on Alice's message -> dropped completely (no live relay, no serverdelivered, no echo).
	bobOut := histSendDrain(t, bob, `<message to='1@a' type='chat' id='dm_bad_rep'><body>forged</body><replace xmlns='urn:xmpp:message-correct:0' id='dm_orig'/></message>`)
	if strings.Contains(bobOut, "serverdelivered") || strings.Contains(bobOut, "dm_orig") {
		t.Fatalf("unauthorized DM replace got serverdelivered: %q", bobOut)
	}
	if aliceOut := histDrain(t, alice); strings.Contains(aliceOut, "dm_bad_rep") || strings.Contains(aliceOut, "forged") {
		t.Fatalf("unauthorized DM replace relayed live to Alice: %q", aliceOut)
	}
	if bob2Out := histDrain(t, bob2); strings.Contains(bob2Out, "dm_bad_rep") || strings.Contains(bob2Out, "forged") {
		t.Fatalf("unauthorized DM replace echoed to Bob's other session: %q", bob2Out)
	}

	// Disconnect Alice and verify unauthorized <replace> is NOT queued offline.
	alice.close()
	time.Sleep(50 * time.Millisecond)
	histSendDrain(t, bob, `<message to='1@a' type='chat' id='dm_bad_off'><body>forged offline</body><replace xmlns='urn:xmpp:message-correct:0' id='dm_orig'/></message>`)
	if off, _ := st.ListOffline(1); len(off) != 0 {
		t.Fatalf("unauthorized DM replace queued offline for Alice: %+v", off)
	}

	// DM displayed cap: at most historyMaxDMDisplayedIDs (200) IDs processed per stanza.
	ids := make([]string, 0, historyMaxDMDisplayedIDs+15)
	for i := 0; i < historyMaxDMDisplayedIDs+15; i++ {
		id := fmt.Sprintf("cap_dm_%03d", i)
		ids = append(ids, id)
		_, err := st.InsertMessageIfAbsent(&store.StoredMessage{
			MsgID: id, ConvoType: "dm", ConvoKey: "1:2", SenderID: 1, RecipientID: 2, Body: "hi",
		}, nil)
		if err != nil {
			t.Fatalf("insert %s: %v", id, err)
		}
	}
	histSendDrain(t, bob, `<message to='1@a' type='chat'><x xmlns='jabber:x:event'><displayed/><id>`+strings.Join(ids, ",")+`</id></x></message>`)
	recs, _ := st.ListReadReceiptsSince(1, "")
	rCount := 0
	for _, r := range recs {
		if r.RMType == "R" && strings.HasPrefix(r.MsgID, "cap_dm_") {
			rCount++
		}
	}
	if rCount != historyMaxDMDisplayedIDs {
		t.Fatalf("DM displayed R receipts = %d, want capped at %d", rCount, historyMaxDMDisplayedIDs)
	}
}

func TestDMReceiptInjectionRejectedAndReceiptLookupScoped(t *testing.T) {
	srv, addr, st := startTestServer(t)
	carolID, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	daveID, err := st.CreateUser(store.User{Username: "dave", DisplayName: "Dave"}, "dave-pass")
	if err != nil {
		t.Fatalf("create dave: %v", err)
	}

	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histPresence(t, bob)
	histDrain(t, bob)

	// Bob tries to inject displayed, acknowledged, and delivered receipts for nonexistent message IDs to Alice.
	histSendDrain(t, bob, `<message to='1@a' type='chat'><x xmlns='jabber:x:event'><displayed/><id>forged_disp</id></x></message>`)
	histSendDrain(t, bob, `<message to='1@a' type='chat'><x xmlns='jabber:x:event'><acknowledged/><id>forged_ack</id></x></message>`)
	histSendDrain(t, bob, `<message to='1@a' type='chat'><x xmlns='jabber:x:event'><delivered/><id>forged_dl</id></x></message>`)

	if recs, _ := st.ListReadReceiptsSince(1, ""); len(recs) != 0 {
		t.Fatalf("forged DM receipts injected into Alice's read_receipts: %+v", recs)
	}

	// Cross-conversation collision: Carol sends "shared_id" in a private room with Dave;
	// Bob (not a member) sends a DM receipt for "shared_id" to Alice -> must NOT inject.
	const secretRoom = "secret@conference.a"
	if err := st.CreateRoom(store.Room{Key: secretRoom, Name: "Secret", CreatedBy: carolID, UpdatedAt: "2026-12-16 10:00:00", IsActive: true}, carolID); err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	if err := st.EnsureRoomMember(secretRoom, daveID, "M"); err != nil {
		t.Fatalf("EnsureRoomMember: %v", err)
	}
	if _, err := st.InsertMessageIfAbsent(&store.StoredMessage{
		MsgID: "shared_id", ConvoType: "room", ConvoKey: secretRoom, SenderID: carolID, Body: "top secret", CreatedAt: "2026-12-16 10:00:00",
	}, nil); err != nil {
		t.Fatalf("insert secret room msg: %v", err)
	}

	histSendDrain(t, bob, `<message to='1@a' type='chat'><x xmlns='jabber:x:event'><displayed/><id>shared_id</id></x></message>`)
	if recs, _ := st.ListReadReceiptsSince(1, ""); len(recs) != 0 {
		t.Fatalf("cross-convo receipt injected for Alice: %+v", recs)
	}

	// Scoped lookup: FindMessageForUser must NOT return Carol's secret room message to Bob.
	if leaked, err := st.FindMessageForUser(2, "shared_id"); err != nil || leaked != nil {
		t.Fatalf("FindMessageForUser leaked secret room msg to Bob: %+v, err=%v", leaked, err)
	}
	// Dave (an active member of secretRoom) CAN resolve it.
	if visible, err := st.FindMessageForUser(daveID, "shared_id"); err != nil || visible == nil || visible.ConvoKey != secretRoom {
		t.Fatalf("FindMessageForUser failed for member Dave: %+v, err=%v", visible, err)
	}

	// Even if Bob somehow has an SR receipt for "shared_id", cmd 89 must not classify it using Carol's secretRoom!
	if err := st.UpsertReadReceipt(store.ReadReceipt{
		UserID: 2, MsgID: "shared_id", RMType: "S", UpdatedAt: "2026-12-16 10:05:00",
	}); err != nil {
		t.Fatalf("UpsertReadReceipt: %v", err)
	}
	u2, _ := st.GetUserByID(2)
	views := historyBuildReceiptViews(st, connSnapshot{hasUser: true, user: *u2}, []store.ReadReceipt{
		{UserID: 2, MsgID: "shared_id", RMType: "S", UpdatedAt: "2026-12-16 10:05:00"},
	})
	if len(views) != 1 || views[0].isRoom || views[0].groupKey != "" || views[0].msg != nil {
		t.Fatalf("historyBuildReceiptViews leaked foreign room metadata: %+v", views)
	}
	_ = srv
}

func TestReadSyncNonStarvationAndCursorModifiedSync(t *testing.T) {
	_, addr, st := startTestServer(t)

	// 1. Seed 1050 room reader rows (all older than the DM receipt) + 1 DM "R" receipt.
	// Without pre-slice filtering, the 1000-row slice would starve the DM receipt.
	const roomKey = "busy@conference.a"
	if err := st.CreateRoom(store.Room{Key: roomKey, Name: "Busy", CreatedBy: 1, UpdatedAt: "2026-12-16 10:00:00", IsActive: true}, 1); err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("EnsureRoomMember: %v", err)
	}
	for i := 0; i < 1050; i++ {
		msgID := fmt.Sprintf("rm_%04d", i)
		if _, err := st.UpsertRoomReader(1, roomKey, msgID, 2, "Bob", "2026-12-16 09:00:00"); err != nil {
			t.Fatalf("UpsertRoomReader %d: %v", i, err)
		}
	}
	if _, err := st.InsertMessageIfAbsent(&store.StoredMessage{
		MsgID: "dm_target", ConvoType: "dm", ConvoKey: "1:2", SenderID: 1, RecipientID: 2,
		Body: "hello", CreatedAt: "2026-12-16 10:00:00",
	}, &store.ReadReceipt{UserID: 1, MsgID: "dm_target", RMType: "S", UpdatedAt: "2026-12-16 10:00:00"}); err != nil {
		t.Fatalf("insert dm_target: %v", err)
	}
	if err := st.UpsertReadReceipt(store.ReadReceipt{
		UserID: 1, MsgID: "dm_target", RMType: "R", ActorUID: 2, ActorName: "Bob", UpdatedAt: "2026-12-16 10:05:00",
	}); err != nil {
		t.Fatalf("UpsertReadReceipt R: %v", err)
	}

	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")

	// DM cmd="89" must NOT be starved by the 1050 room_readers rows.
	dmOut89 := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='R|0' dt=''/>`)
	if !strings.Contains(histBodyText(t, dmOut89), "R|dm_target") {
		t.Fatalf("cmd89 DM read sync was starved by room readers: %q", dmOut89)
	}
	// DM cmd="74" rmtype="R" must also NOT be starved.
	dmOut74 := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='74' rmtype='R' dt=''/>`)
	if !strings.Contains(histBodyText(t, dmOut74), "dm_target|") {
		t.Fatalf("cmd74 DM R read sync was starved: %q", dmOut74)
	}

	// 2. Unauthorized DM <acknowledge/> by non-author Bob must be dropped.
	histPresence(t, alice)
	histPresence(t, bob)
	histDrain(t, alice)
	histDrain(t, bob)
	bobAckResp := histSendDrain(t, bob, `<message to='1@a' type='chat' id='bad_dm_ack'><x xmlns='jabber:x:event'><acknowledge/><id>dm_target</id></x></message>`)
	_ = bobAckResp
	if row, _ := st.FindMessage("dm", "1:2", "dm_target"); row == nil || row.AckRequired {
		t.Fatalf("non-author DM acknowledge mutated ack_required: %+v", row)
	}
	if aliceDrain := histDrain(t, alice); strings.Contains(aliceDrain, "bad_dm_ack") {
		t.Fatalf("unauthorized DM acknowledge relayed to Alice: %q", aliceDrain)
	}

	// 3. Cursor pagination (after_id + limit) and modified_at sync for older edited/deleted messages.
	for i := 1; i <= 5; i++ {
		if _, err := st.InsertMessageIfAbsent(&store.StoredMessage{
			MsgID: fmt.Sprintf("pg_%d", i), ConvoType: "dm", ConvoKey: "1:2", SenderID: 1, RecipientID: 2,
			Body: fmt.Sprintf("body %d", i), CreatedAt: "2026-12-16 11:00:00",
		}, nil); err != nil {
			t.Fatalf("insert pg_%d: %v", i, err)
		}
	}
	// Insert an old message (created 2020) and edit it now -> modified_at is updated to now!
	if _, err := st.InsertMessageIfAbsent(&store.StoredMessage{
		MsgID: "old_edited", ConvoType: "dm", ConvoKey: "1:2", SenderID: 1, RecipientID: 2,
		Body: "original old", CreatedAt: "2020-01-01 00:00:00",
	}, nil); err != nil {
		t.Fatalf("insert old_edited: %v", err)
	}
	if _, err := st.InsertMessageIfAbsent(&store.StoredMessage{
		MsgID: "old_deleted", ConvoType: "dm", ConvoKey: "1:2", SenderID: 1, RecipientID: 2,
		Body: "to delete", CreatedAt: "2020-01-01 00:00:00",
	}, nil); err != nil {
		t.Fatalf("insert old_deleted: %v", err)
	}
	if ok, err := st.EditMessage("dm", "1:2", "old_edited", "updated old"); err != nil || !ok {
		t.Fatalf("EditMessage old_edited = %v, %v", ok, err)
	}
	if ok, err := st.DeleteMessage("dm", "1:2", "old_deleted"); err != nil || !ok {
		t.Fatalf("DeleteMessage old_deleted = %v, %v", ok, err)
	}

	// Paginate 2 rows at a time from tdt='2026-12-16 10:30:00'.
	var collected []string
	afterID := ""
	for page := 0; page < 10; page++ {
		q := `<message type='custom' from='1@a/om' mt='15' synclog='1' tdt='2026-12-16 10:30:00' limit='2'`
		if afterID != "" {
			q += fmt.Sprintf(` after_id='%s'`, afterID)
		}
		q += `/>`
		out := histSendDrain(t, alice, q)
		collected = append(collected, out)
		if !strings.Contains(out, `has_more="1"`) {
			break
		}
		idx := strings.Index(out, `next_after_id="`)
		if idx < 0 {
			t.Fatalf("missing next_after_id when has_more=1: %q", out)
		}
		rest := out[idx+len(`next_after_id="`):]
		end := strings.IndexByte(rest, '"')
		afterID = rest[:end]
	}
	joined := strings.Join(collected, "\n")
	for _, want := range []string{`id="pg_1"`, `id="pg_5"`, `id="old_edited"`, `<body>updated old</body>`, `id="old_deleted"`, `<replace xmlns="urn:xmpp:message-correct:0" id="old_deleted"`} {
		if !strings.Contains(joined, want) {
			t.Fatalf("paginated modified_at sync missing %q in:\n%s", want, joined)
		}
	}
}
