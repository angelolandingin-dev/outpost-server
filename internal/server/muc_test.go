package server

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

func mucReadMatch(t *testing.T, tc *testClient, desc string, pred func(*xmlstream.Node) bool) *xmlstream.Node {
	t.Helper()
	_ = tc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for i := 0; i < 200; i++ {
		_ = tc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
		r := xmlstream.NewReader(tc.br)
		tok, err := r.Next()
		if err != nil {
			t.Fatalf("read %s: %v", desc, err)
		}
		if tok.Kind == xmlstream.KindStanza && tok.Stanza != nil && pred(tok.Stanza) {
			return tok.Stanza
		}
	}
	t.Fatalf("too many stanzas before %s", desc)
	return nil
}

func mucPingSync(t *testing.T, tc *testClient, id string) []*xmlstream.Node {
	t.Helper()
	tc.send(`<iq type='get' id='` + id + `'><ping xmlns='urn:xmpp:ping'/></iq>`)
	var before []*xmlstream.Node
	_ = tc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	for {
		_ = tc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
		r := xmlstream.NewReader(tc.br)
		tok, err := r.Next()
		if err != nil {
			t.Fatalf("ping sync %s: %v", id, err)
		}
		if tok.Kind != xmlstream.KindStanza || tok.Stanza == nil {
			continue
		}
		if strings.EqualFold(tok.Stanza.Local, "iq") && tok.Stanza.Get("id") == id {
			return before
		}
		before = append(before, tok.Stanza)
	}
}

func mucLoginReady(t *testing.T, addr, user, pass, res string) (*testClient, string) {
	t.Helper()
	tc := dialClient(t, addr)
	jid := tc.login(user, pass, res)
	tc.send(`<presence><priority>5</priority></presence>`)
	_ = mucPingSync(t, tc, "muc_ready_"+user+"_"+res)
	return tc, jid
}

func mucPresencePred(from, typ string) func(*xmlstream.Node) bool {
	return func(n *xmlstream.Node) bool {
		if !strings.EqualFold(n.Local, "presence") {
			return false
		}
		if from != "" && !strings.EqualFold(strings.TrimSpace(n.Get("from")), from) {
			return false
		}
		if typ == "" {
			return strings.TrimSpace(n.Get("type")) == ""
		}
		return strings.EqualFold(strings.TrimSpace(n.Get("type")), typ)
	}
}

func mucMessageIDPred(id string) func(*xmlstream.Node) bool {
	return func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == id
	}
}

func mucIQIDPred(id string) func(*xmlstream.Node) bool {
	return func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "iq") && n.Get("id") == id
	}
}

func mucNodeHasDescendant(n *xmlstream.Node, local string) bool {
	if n == nil {
		return false
	}
	if strings.EqualFold(n.Local, local) {
		return true
	}
	for _, ch := range n.Children {
		if mucNodeHasDescendant(ch, local) {
			return true
		}
	}
	return false
}

func mucFieldValues(query *xmlstream.Node, varName string) []string {
	if query == nil {
		return nil
	}
	x := query.Child("x")
	if x == nil {
		return nil
	}
	for _, f := range x.ChildrenNamed("field") {
		if strings.EqualFold(strings.TrimSpace(f.Get("var")), varName) {
			var out []string
			for _, v := range f.ChildrenNamed("value") {
				out = append(out, v.Text)
			}
			return out
		}
	}
	return nil
}

func mucFirstInviteX(n *xmlstream.Node) *xmlstream.Node {
	x := n.Child("x")
	if x == nil {
		return nil
	}
	return x
}

func mucNoMessageWithID(nodes []*xmlstream.Node, id string) bool {
	for _, n := range nodes {
		if strings.EqualFold(n.Local, "message") && n.Get("id") == id {
			return false
		}
	}
	return true
}

func TestMucCreateJoinRejectAndCleanupPresence(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")

	// Unknown room without owner='1' is rejected and not created.
	alice.send(`<presence to='room1@conference.a/Alice' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	errP := mucReadMatch(t, alice, "create reject", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "error") && n.Get("from") == "room1@conference.a/Alice"
	})
	if !mucNodeHasDescendant(errP, "registration-required") || errP.Child("error") == nil || errP.Child("error").Get("type") != "auth" {
		t.Fatalf("unexpected create reject presence: %s", errP.Serialize())
	}
	if _, err := st.GetRoom(roomKey); err == nil {
		t.Fatal("room was created without owner='1'")
	}

	// Create room via owner='1' + chatroomname; canonical lowercase key and owner row.
	alice.send(`<presence to='ROOM1@CONFERENCE.A/Alice' owner='1' chatroom='1' chatroomname='Dev Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "after_create")
	room, err := st.GetRoom(roomKey)
	if err != nil {
		t.Fatalf("GetRoom after create: %v", err)
	}
	if room.Name != "Dev Room" || !room.IsActive || !room.AllowLeave || room.AdminOnly || room.CreatedBy != 1 {
		t.Fatalf("unexpected created room: %+v", room)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", room.UpdatedAt); err != nil {
		t.Fatalf("created room updated_at = %q: %v", room.UpdatedAt, err)
	}
	ownerRow, err := st.GetRoomMember(roomKey, 1)
	if err != nil || ownerRow.Role != "O" || !ownerRow.IsActive || !ownerRow.Notify {
		t.Fatalf("unexpected owner row: %+v, %v", ownerRow, err)
	}

	// Existing room rejects non-member join.
	bob.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	errP = mucReadMatch(t, bob, "non-member reject", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "error") && n.Get("from") == "room1@conference.a/Bob"
	})
	if !mucNodeHasDescendant(errP, "registration-required") {
		t.Fatalf("unexpected non-member reject presence: %s", errP.Serialize())
	}

	// Add Bob as member, then join with an uppercase room JID: canonical key is lowercase.
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("EnsureRoomMember bob: %v", err)
	}
	bob.send(`<presence to='ROOM1@CONFERENCE.A/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)

	// Joiner receives existing occupant's presence; existing occupant receives joiner's presence.
	joinToBob := mucReadMatch(t, bob, "alice occupant presence", mucPresencePred("room1@conference.a/Alice", ""))
	if joinToBob.Get("to") != "2@a/om" {
		t.Fatalf("alice occupant presence missing to=2@a/om: %s", joinToBob.Serialize())
	}
	joinToAlice := mucReadMatch(t, alice, "bob occupant presence", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && n.Get("from") == "room1@conference.a/Bob" && strings.TrimSpace(n.Get("type")) == ""
	})
	if joinToAlice.Get("to") != "1@a/om" {
		t.Fatalf("bob occupant presence missing to=1@a/om: %s", joinToAlice.Serialize())
	}

	// Closing Bob's connection broadcasts unavailable room presence to Alice.
	bob.close()
	gone := mucReadMatch(t, alice, "bob cleanup unavailable", mucPresencePred("room1@conference.a/Bob", "unavailable"))
	if gone.Get("to") != "1@a/om" {
		t.Fatalf("cleanup unavailable missing to=1@a/om: %s", gone.Serialize())
	}
}

func TestMucOwnerConfigGetSetAndBroadcast(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")

	alice.send(`<presence to='room1@conference.a/Alice' owner='1' chatroom='1' chatroomname='Initial'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "cfg_create")

	// Owner SET updates room name/flags/photo/pin and members (bob added as admin with ||display value).
	alice.send(`<iq id='rc1' type='set' to='room1@conference.a' dt='2026-02-03 04:05:06' adminonlychat='1' leaveroom='0' notify='1' pkey='rpk1' pinmsg='pinned'>` +
		`<query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>` +
		`<field var='FORM_TYPE'><value>http://jabber.org/protocol/muc#roomconfig</value></field>` +
		`<field var='muc#roomconfig_roomname'><value>Renamed Room</value></field>` +
		`<field var='muc#roomconfig_roomowners'><value>1@a</value></field>` +
		`<field var='muc#roomconfig_roomadmins'><value>2@a||Bob</value></field>` +
		`<field var='muc#roomconfig_roommembers'></field>` +
		`</x></query></iq>`)

	// Online new member receives the updated muc#owner roomconfig broadcast (new id, type=set).
	bcast := mucReadMatch(t, bob, "roomconfig broadcast", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "iq") && strings.EqualFold(n.Get("type"), "set") && n.Get("from") == roomKey
	})
	if bcast.Get("id") == "" || bcast.Get("id") == "rc1" {
		t.Fatalf("broadcast id not fresh: %s", bcast.Serialize())
	}
	if bcast.Get("to") != "2@a/om" || bcast.Get("dt") != "2026-02-03 04:05:06" || bcast.Get("adminonlychat") != "1" ||
		bcast.Get("leaveroom") != "0" || bcast.Get("pkey") != "rpk1" || bcast.Get("pinmsg") != "pinned" || bcast.Get("notify") != "1" {
		t.Fatalf("unexpected broadcast attrs: %s", bcast.Serialize())
	}
	bq := bcast.Child("query")
	if bq == nil || bq.Space != nsMucOwner || bq.Child("x") == nil || bq.Child("x").Get("type") != "submit" {
		t.Fatalf("unexpected broadcast query: %s", bcast.Serialize())
	}
	if got := mucFieldValues(bq, "muc#roomconfig_roomname"); len(got) != 1 || got[0] != "Renamed Room" {
		t.Fatalf("broadcast roomname = %v", got)
	}
	if got := mucFieldValues(bq, "muc#roomconfig_roomowners"); len(got) != 1 || got[0] != "1@a" {
		t.Fatalf("broadcast owners = %v", got)
	}
	if got := mucFieldValues(bq, "muc#roomconfig_roomadmins"); len(got) != 1 || got[0] != "2@a" {
		t.Fatalf("broadcast admins = %v", got)
	}
	if got := mucFieldValues(bq, "muc#roomconfig_roommembers"); len(got) != 0 {
		t.Fatalf("broadcast members = %v, want empty", got)
	}

	// Requester receives result IQ.
	res := mucReadMatch(t, alice, "config set result", mucIQIDPred("rc1"))
	if res.Get("type") != "result" || res.Get("from") != roomKey || res.Get("to") != "1@a/om" {
		t.Fatalf("unexpected config set result: %s", res.Serialize())
	}

	room, err := st.GetRoom(roomKey)
	if err != nil {
		t.Fatalf("GetRoom: %v", err)
	}
	if room.Name != "Renamed Room" || !room.AdminOnly || room.AllowLeave || room.PhotoKey != "rpk1" || room.PinMessage != "pinned" || room.UpdatedAt != "2026-02-03 04:05:06" {
		t.Fatalf("room not updated: %+v", room)
	}
	am, _ := st.GetRoomMember(roomKey, 1)
	bm, _ := st.GetRoomMember(roomKey, 2)
	if am.Role != "O" || !am.IsActive || bm.Role != "A" || !bm.IsActive {
		t.Fatalf("membership roles wrong: alice=%+v bob=%+v", am, bm)
	}

	// GET form shape as seen by an active member.
	bob.send(`<iq id='get1' type='get' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'/></iq>`)
	getRes := mucReadMatch(t, bob, "config get result", mucIQIDPred("get1"))
	if getRes.Get("type") != "result" || getRes.Get("from") != roomKey || getRes.Get("to") != "2@a/om" ||
		getRes.Get("dt") != "2026-02-03 04:05:06" || getRes.Get("adminonlychat") != "1" || getRes.Get("leaveroom") != "0" ||
		getRes.Get("pkey") != "rpk1" || getRes.Get("pinmsg") != "pinned" || getRes.Get("notify") != "1" {
		t.Fatalf("unexpected config get attrs: %s", getRes.Serialize())
	}
	gq := getRes.Child("query")
	if gq == nil || gq.Space != nsMucOwner || gq.Child("x") == nil || gq.Child("x").Get("type") != "form" {
		t.Fatalf("unexpected config get query: %s", getRes.Serialize())
	}
	if got := mucFieldValues(gq, "FORM_TYPE"); len(got) != 1 || got[0] != "http://jabber.org/protocol/muc#roomconfig" {
		t.Fatalf("GET FORM_TYPE = %v", got)
	}
	if got := mucFieldValues(gq, "muc#roomconfig_roomname"); len(got) != 1 || got[0] != "Renamed Room" {
		t.Fatalf("GET roomname = %v", got)
	}
	if got := mucFieldValues(gq, "muc#roomconfig_roomowners"); len(got) != 1 || got[0] != "1@a" {
		t.Fatalf("GET owners = %v", got)
	}
	if got := mucFieldValues(gq, "muc#roomconfig_roomadmins"); len(got) != 1 || got[0] != "2@a" {
		t.Fatalf("GET admins = %v", got)
	}
	if got := mucFieldValues(gq, "muc#roomconfig_roommembers"); len(got) != 0 {
		t.Fatalf("GET members = %v, want empty", got)
	}

	// Member (M) is rejected with auth/forbidden on SET.
	if _, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass"); err != nil {
		t.Fatalf("create carol: %v", err)
	}
	if err := st.EnsureRoomMember(roomKey, 3, "M"); err != nil {
		t.Fatalf("add carol: %v", err)
	}
	carol, _ := mucLoginReady(t, addr, "carol", "carol-pass", "om")
	carol.send(`<iq id='rc_m' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>` +
		`<field var='muc#roomconfig_roomname'><value>Hacked</value></field></x></query></iq>`)
	mErr := mucReadMatch(t, carol, "member set reject", mucIQIDPred("rc_m"))
	if mErr.Get("type") != "error" || mErr.Child("error") == nil || mErr.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(mErr, "forbidden") {
		t.Fatalf("unexpected member reject: %s", mErr.Serialize())
	}
	if r, _ := st.GetRoom(roomKey); r == nil || r.Name != "Renamed Room" {
		t.Fatalf("rejected SET changed room name: %+v", r)
	}

	// Unknown member value rejects with error and changes nothing.
	alice.send(`<iq id='rc_bad' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>` +
		`<field var='muc#roomconfig_roomname'><value>Bad Rename</value></field>` +
		`<field var='muc#roomconfig_roomowners'><value>1@a</value></field>` +
		`<field var='muc#roomconfig_roomadmins'><value>2@a</value></field>` +
		`<field var='muc#roomconfig_roommembers'><value>999@a</value></field>` +
		`</x></query></iq>`)
	badErr := mucReadMatch(t, alice, "bad user reject", mucIQIDPred("rc_bad"))
	if badErr.Get("type") != "error" || !(mucNodeHasDescendant(badErr, "bad-request") || mucNodeHasDescendant(badErr, "item-not-found")) {
		t.Fatalf("unexpected bad-user error: %s", badErr.Serialize())
	}
	if r, _ := st.GetRoom(roomKey); r == nil || r.Name != "Renamed Room" {
		t.Fatalf("invalid SET changed room: %+v", r)
	}
	if bm2, _ := st.GetRoomMember(roomKey, 2); bm2 == nil || !bm2.IsActive || bm2.Role != "A" {
		t.Fatalf("invalid SET altered bob: %+v", bm2)
	}

	// Empty owner list keeps the caller as O.
	alice.send(`<iq id='rc2' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>` +
		`<field var='muc#roomconfig_roomowners'></field>` +
		`<field var='muc#roomconfig_roomadmins'><value>2@a</value></field>` +
		`<field var='muc#roomconfig_roommembers'><value>3@a</value></field>` +
		`</x></query></iq>`)
	_ = mucReadMatch(t, alice, "empty owners result", mucIQIDPred("rc2"))
	am, _ = st.GetRoomMember(roomKey, 1)
	bm, _ = st.GetRoomMember(roomKey, 2)
	cm, _ := st.GetRoomMember(roomKey, 3)
	if am == nil || am.Role != "O" || !am.IsActive || bm == nil || bm.Role != "A" || !bm.IsActive || cm == nil || cm.Role != "M" || !cm.IsActive {
		t.Fatalf("empty owners did not keep caller O: alice=%+v bob=%+v carol=%+v", am, bm, cm)
	}

	// Full replacement removes omitted members and sends them removal notice.
	alice.send(`<iq id='rc3' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>` +
		`<field var='muc#roomconfig_roomowners'><value>1@a</value></field>` +
		`<field var='muc#roomconfig_roomadmins'></field>` +
		`<field var='muc#roomconfig_roommembers'></field>` +
		`</x></query></iq>`)
	_ = mucReadMatch(t, alice, "replace result", mucIQIDPred("rc3"))
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || bm.IsActive {
		t.Fatalf("bob still active after replacement: %+v", bm)
	}
	if cm, _ := st.GetRoomMember(roomKey, 3); cm == nil || cm.IsActive {
		t.Fatalf("carol still active after replacement: %+v", cm)
	}
	removedBob := mucReadMatch(t, bob, "bob removal notice", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && n.Get("from") == "room1@conference.a/Bob" && strings.EqualFold(n.Get("type"), "unavailable")
	})
	if removedBob.Get("to") != "2@a/om" {
		t.Fatalf("bob removal notice missing to: %s", removedBob.Serialize())
	}
}

func TestMucAdminKickLeaveAndDelete(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	if _, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass"); err != nil {
		t.Fatalf("create carol: %v", err)
	}
	alice.send(`<presence to='room1@conference.a/Alice' owner='1' chatroom='1' chatroomname='Mod Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "admin_create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if err := st.EnsureRoomMember(roomKey, 3, "A"); err != nil {
		t.Fatalf("add carol: %v", err)
	}
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	carol, _ := mucLoginReady(t, addr, "carol", "carol-pass", "om")

	// Member M cannot kick.
	bob.send(`<iq id='k1' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#admin'><item nick='Alice' role='none'><reason>Removed</reason></item></query></iq>`)
	k1 := mucReadMatch(t, bob, "member kick reject", mucIQIDPred("k1"))
	if k1.Get("type") != "error" || k1.Child("error") == nil || k1.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(k1, "forbidden") {
		t.Fatalf("unexpected member kick error: %s", k1.Serialize())
	}

	// Admin A cannot kick owner O.
	carol.send(`<iq id='k2' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#admin'><item nick='Alice' role='none'/></query></iq>`)
	k2 := mucReadMatch(t, carol, "admin kick owner reject", mucIQIDPred("k2"))
	if k2.Get("type") != "error" || k2.Child("error") == nil || k2.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(k2, "forbidden") {
		t.Fatalf("unexpected admin->owner kick error: %s", k2.Serialize())
	}

	// Cannot kick self via muc#admin; unknown target is item-not-found.
	carol.send(`<iq id='k3' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#admin'><item nick='Carol' role='none'/></query></iq>`)
	k3 := mucReadMatch(t, carol, "self kick reject", mucIQIDPred("k3"))
	if k3.Get("type") != "error" || !mucNodeHasDescendant(k3, "not-allowed") {
		t.Fatalf("unexpected self kick error: %s", k3.Serialize())
	}
	carol.send(`<iq id='k4' type='set' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#admin'><item nick='Nobody' role='none'/></query></iq>`)
	k4 := mucReadMatch(t, carol, "unknown kick target", mucIQIDPred("k4"))
	if k4.Get("type") != "error" || !mucNodeHasDescendant(k4, "item-not-found") {
		t.Fatalf("unexpected unknown-target error: %s", k4.Serialize())
	}

	// Bob joins and owner cannot leave as last active owner while others remain.
	bob.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, bob, "bob_join_admin")
	alice.send(`<presence to='room1@conference.a/Alice' type='unavailable'/>`)
	lastOwnerErr := mucReadMatch(t, alice, "last owner leave reject", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "error") && n.Get("from") == "room1@conference.a/Alice"
	})
	if !mucNodeHasDescendant(lastOwnerErr, "conflict") {
		t.Fatalf("unexpected last-owner leave error: %s", lastOwnerErr.Serialize())
	}
	if am, _ := st.GetRoomMember(roomKey, 1); am == nil || !am.IsActive || am.Role != "O" {
		t.Fatalf("last owner leave altered alice: %+v", am)
	}

	// Owner kicks member by display nick.
	alice.send(`<iq id='kick1' type='set' from='room1@conference.a/Alice' to='room1@conference.a'><query xmlns='http://jabber.org/protocol/muc#admin'><item nick='Bob' role='none'><reason>Removed</reason></item></query></iq>`)
	kickRes := mucReadMatch(t, alice, "kick result", mucIQIDPred("kick1"))
	if kickRes.Get("type") != "result" || kickRes.Get("from") != roomKey || kickRes.Get("to") != "1@a/om" {
		t.Fatalf("unexpected kick result: %s", kickRes.Serialize())
	}
	kickPres := mucReadMatch(t, bob, "kick unavailable", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "unavailable") && n.Get("from") == "room1@conference.a/Bob"
	})
	if kickPres.Get("to") != "2@a/om" {
		t.Fatalf("kick unavailable missing to=2@a/om: %s", kickPres.Serialize())
	}
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || bm.IsActive {
		t.Fatalf("bob membership still active after kick: %+v", bm)
	}

	// Self-leave with allow_leave=0 is rejected for M; allowed when allow_leave=1.
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("re-add bob: %v", err)
	}
	bob.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, bob, "bob_rejoin_leave")
	room, _ := st.GetRoom(roomKey)
	room.AllowLeave = false
	curMembers, _ := st.ListRoomMembers(roomKey)
	if err := st.SaveRoomConfig(*room, curMembers); err != nil {
		t.Fatalf("disable allow_leave: %v", err)
	}
	bob.send(`<presence to='room1@conference.a/Bob' type='unavailable'/>`)
	leaveErr := mucReadMatch(t, bob, "leave forbidden", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "error") && n.Get("from") == "room1@conference.a/Bob"
	})
	if leaveErr.Child("error") == nil || leaveErr.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(leaveErr, "forbidden") {
		t.Fatalf("unexpected leave forbidden error: %s", leaveErr.Serialize())
	}
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || !bm.IsActive {
		t.Fatalf("forbidden leave deactivated bob: %+v", bm)
	}

	room, _ = st.GetRoom(roomKey)
	room.AllowLeave = true
	if err := st.SaveRoomConfig(*room, curMembers); err != nil {
		t.Fatalf("enable allow_leave: %v", err)
	}
	// Drain Alice's pending kick/join presence before asserting the new leave broadcast.
	_ = mucPingSync(t, alice, "alice_before_allowed_leave")
	bob.send(`<presence to='room1@conference.a/Bob' type='unavailable'/>`)
	_ = mucPingSync(t, bob, "bob_after_allowed_leave")
	leavePres := mucReadMatch(t, alice, "bob self leave unavailable", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "unavailable") && n.Get("from") == "room1@conference.a/Bob"
	})
	if leavePres.Get("to") != "1@a/om" {
		t.Fatalf("bob leave unavailable missing to: %s", leavePres.Serialize())
	}
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || bm.IsActive {
		t.Fatalf("allowed leave left bob active: %+v", bm)
	}

	// Non-owner delete is rejected; owner delete deactivates room and notifies joined members.
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("re-add bob for delete: %v", err)
	}
	bob.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, bob, "bob_join_delete")
	bob.send(`<presence to='room1@conference.a' type='unavailable' chatroom='1'/>`)
	delErr := mucReadMatch(t, bob, "non-owner delete reject", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "error") && n.Get("from") == roomKey
	})
	if delErr.Child("error") == nil || delErr.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(delErr, "forbidden") {
		t.Fatalf("unexpected non-owner delete error: %s", delErr.Serialize())
	}
	if r, _ := st.GetRoom(roomKey); r == nil || !r.IsActive {
		t.Fatalf("rejected delete changed room active: %+v", r)
	}

	alice.send(`<presence to='room1@conference.a' type='unavailable' chatroom='1'/>`)
	delAlice := mucReadMatch(t, alice, "owner delete self presence", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "unavailable") && n.Get("from") == "room1@conference.a/Alice"
	})
	if delAlice.Get("to") != "1@a/om" {
		t.Fatalf("owner delete presence missing to: %s", delAlice.Serialize())
	}
	delBob := mucReadMatch(t, bob, "owner delete bob presence", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "unavailable") && n.Get("from") == "room1@conference.a/Bob"
	})
	if delBob.Get("to") != "2@a/om" {
		t.Fatalf("bob delete presence missing to: %s", delBob.Serialize())
	}
	if r, _ := st.GetRoom(roomKey); r == nil || r.IsActive {
		t.Fatalf("owner delete left room active: %+v", r)
	}
	if rooms, _ := st.ListRoomsForUser(1); len(rooms) != 0 {
		t.Fatalf("deleted room still listed for alice: %+v", rooms)
	}
	// Rejoining a deleted room without owner='1' is rejected.
	bob.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	rejoinErr := mucReadMatch(t, bob, "deleted room rejoin reject", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "error") && n.Get("from") == "room1@conference.a/Bob"
	})
	if !mucNodeHasDescendant(rejoinErr, "registration-required") {
		t.Fatalf("unexpected deleted-room join error: %s", rejoinErr.Serialize())
	}
}

func TestMucGroupchatFanoutEchoAdminOnlyReceiptsAndCommands(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	a1, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	a2, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om2")
	b1, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	b2, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om2")

	// Create room and join as owner; add Bob as member; Bob joins room.
	a1.send(`<presence to='room1@conference.a/Alice' owner='1' chatroom='1' chatroomname='Chat Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, a1, "fan_create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	b1.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, b1, "bob_join_fan")

	// Normal group message fans out with stamped from/fu/rname/chatroom and escapes body.
	a1.send(`<message id='gm1' to='room1@conference.a/Alice' type='groupchat' chatroom='1'><body>hello &amp; &lt;room&gt;</body></message>`)
	gotB := mucReadMatch(t, b1, "bob gm1", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "gm1"
	})
	if gotB.Get("from") != "room1@conference.a/Alice" || gotB.Get("to") != "2@a/om" || gotB.Get("fu") != "1" ||
		gotB.Get("rname") != "Chat Room" || gotB.Get("chatroom") != "1" || gotB.Get("type") != "groupchat" {
		t.Fatalf("unexpected bob group message: %s", gotB.Serialize())
	}
	if gotB.Child("body") == nil || gotB.Child("body").Text != "hello & <room>" || !strings.Contains(gotB.Serialize(), "hello &amp; &lt;room&gt;") {
		t.Fatalf("unexpected body/escaping: %s", gotB.Serialize())
	}
	// Own echo to another session of the sender.
	echo := mucReadMatch(t, a2, "alice other session echo", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "gm1"
	})
	if echo.Get("to") != "1@a/om2" || echo.Get("from") != "room1@conference.a/Alice" || echo.Child("body") == nil || echo.Child("body").Text != "hello & <room>" {
		t.Fatalf("unexpected alice own echo: %s", echo.Serialize())
	}
	// Sending connection itself receives no echo.
	a1Before := mucPingSync(t, a1, "a1_no_echo")
	if !mucNoMessageWithID(a1Before, "gm1") {
		t.Fatalf("sender connection received own room echo: %+v", a1Before)
	}

	// admin_only blocks M body messages but allows reactions/acks.
	room, _ := st.GetRoom(roomKey)
	room.AdminOnly = true
	members, _ := st.ListRoomMembers(roomKey)
	if err := st.SaveRoomConfig(*room, members); err != nil {
		t.Fatalf("enable admin_only: %v", err)
	}
	b1.send(`<message id='blocked' to='room1@conference.a/Bob' type='groupchat' chatroom='1'><body>should not send</body></message>`)
	blocked := mucReadMatch(t, b1, "admin_only reject", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "blocked"
	})
	if blocked.Get("type") != "error" || blocked.Get("from") != roomKey || blocked.Child("error") == nil ||
		blocked.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(blocked, "forbidden") {
		t.Fatalf("unexpected admin_only reject: %s", blocked.Serialize())
	}
	a1Before = mucPingSync(t, a1, "a1_no_blocked")
	if !mucNoMessageWithID(a1Before, "blocked") {
		t.Fatalf("admin_only blocked message leaked to occupant: %+v", a1Before)
	}

	b1.send(`<message id='react1' to='room1@conference.a/Bob' type='groupchat' chatroom='1' rm='👍'><x xmlns='jabber:x:event'><reacted/><id>gm1</id></x></message>`)
	react := mucReadMatch(t, a1, "react relay", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "react1"
	})
	if react.Get("from") != "room1@conference.a/Bob" || react.Get("to") != "1@a/om" || react.Get("rm") != "👍" || !mucNodeHasDescendant(react, "reacted") {
		t.Fatalf("unexpected reaction relay: %s", react.Serialize())
	}
	b1.send(`<message id='ack1' to='room1@conference.a/Bob' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><acknowledged/><id>gm1</id></x></message>`)
	ack := mucReadMatch(t, a1, "ack relay", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "ack1"
	})
	if ack.Get("from") != "room1@conference.a/Bob" || ack.Get("to") != "1@a/om" || !mucNodeHasDescendant(ack, "acknowledged") {
		t.Fatalf("unexpected ack relay: %s", ack.Serialize())
	}

	// Displayed receipt updates last_seen_at, echoes to the reader's own other
	// sessions, and pushes the receipt to the message author's sessions.
	b1.send(`<message id='disp1' to='room1@conference.a/Bob' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><displayed/><id>gm1</id></x></message>`)
	dispEcho := mucReadMatch(t, b2, "displayed own echo", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "disp1"
	})
	if dispEcho.Get("to") != "2@a/om2" || dispEcho.Get("from") != "room1@conference.a/Bob" || !mucNodeHasDescendant(dispEcho, "displayed") {
		t.Fatalf("unexpected displayed echo: %s", dispEcho.Serialize())
	}
	dispAuthor := mucReadMatch(t, a1, "displayed author relay", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "disp1"
	})
	if dispAuthor.Get("to") != "1@a/om" || dispAuthor.Get("from") != "room1@conference.a/Bob" || !mucNodeHasDescendant(dispAuthor, "displayed") {
		t.Fatalf("unexpected displayed author relay: %s", dispAuthor.Serialize())
	}
	dispAuthor2 := mucReadMatch(t, a2, "displayed author other session", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "disp1"
	})
	if dispAuthor2.Get("to") != "1@a/om2" || dispAuthor2.Get("from") != "room1@conference.a/Bob" || !mucNodeHasDescendant(dispAuthor2, "displayed") {
		t.Fatalf("unexpected displayed author echo: %s", dispAuthor2.Serialize())
	}
	readers, err := st.ListRoomReadersSince(1, "")
	if err != nil || len(readers) != 1 || readers[0].MsgID != "gm1" || readers[0].ReaderUID != 2 || readers[0].ReaderName != "Bob" {
		t.Fatalf("room_readers after displayed = %+v, %v", readers, err)
	}
	bm, err := st.GetRoomMember(roomKey, 2)
	if err != nil || bm.LastSeenAt == "" {
		t.Fatalf("displayed receipt did not update last_seen_at: %+v, %v", bm, err)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", bm.LastSeenAt); err != nil {
		t.Fatalf("last_seen_at = %q: %v", bm.LastSeenAt, err)
	}

	// cmd 126 Seen-by returns ids with last_seen_at >= dt; invalid dt yields empty body.
	dt := time.Now().UTC().Add(-time.Minute).Format("2006-01-02 15:04:05")
	a1.send(`<message id='seen1' to='room1@conference.a' type='custom' mt='5' cmd='126' dt='` + dt + `'/>`)
	seen1 := mucReadMatch(t, a1, "cmd126 reply", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "126" && n.Get("id") == "seen1"
	})
	if seen1.Get("from") != roomKey || seen1.Get("to") != "1@a/om" || seen1.Get("chatroom") != "1" || seen1.Get("mt") != "5" {
		t.Fatalf("unexpected cmd126 attrs: %s", seen1.Serialize())
	}
	if seen1.Child("body") == nil || !strings.Contains(";"+seen1.Child("body").Text+";", ";2;") {
		t.Fatalf("cmd126 body = %s, want user 2", seen1.Serialize())
	}
	a1.send(`<message id='seen2' to='room1@conference.a' type='custom' mt='5' cmd='126' dt='not-a-time'/>`)
	seen2 := mucReadMatch(t, a1, "cmd126 invalid reply", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "126" && n.Get("id") == "seen2"
	})
	if seen2.Child("body") != nil && seen2.Child("body").Text != "" {
		t.Fatalf("cmd126 invalid dt body = %s, want empty", seen2.Serialize())
	}

	// cmd 112 member list includes display names and roles.
	a1.send(`<message id='ml1' to='room1@conference.a' type='custom' mt='5' cmd='112'/>`)
	ml := mucReadMatch(t, a1, "cmd112 reply", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "112" && n.Get("from") == roomKey
	})
	if ml.Get("to") != "1@a/om" || ml.Get("chatroom") != "1" || ml.Get("mt") != "5" || ml.Child("body") == nil {
		t.Fatalf("unexpected cmd112 reply: %s", ml.Serialize())
	}
	body112 := ml.Child("body").Text
	if !strings.Contains(body112, "Alice") || !strings.Contains(body112, "|O") || !strings.Contains(body112, "Bob") || !strings.Contains(body112, "|M") {
		t.Fatalf("cmd112 body missing member/roles: %q", body112)
	}

	// cmd 86 toggles per-member notify and echoes to sender's other sessions.
	b1.send(`<message to='room1@conference.a/Bob' type='custom' mt='5' cmd='86'><body>0</body></message>`)
	n0 := mucReadMatch(t, b2, "cmd86 off echo", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "86" && n.Get("from") == roomKey
	})
	if n0.Get("to") != "2@a/om2" || n0.Get("mt") != "5" || n0.Child("body") == nil || n0.Child("body").Text != "0" {
		t.Fatalf("unexpected cmd86 off echo: %s", n0.Serialize())
	}
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || bm.Notify {
		t.Fatalf("cmd86 did not clear notify: %+v", bm)
	}
	b1.send(`<message to='room1@conference.a/Bob' type='custom' mt='5' cmd='86'><body>1</body></message>`)
	n1 := mucReadMatch(t, b2, "cmd86 on echo", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "86" && n.Get("from") == roomKey
	})
	if n1.Child("body") == nil || n1.Child("body").Text != "1" {
		t.Fatalf("unexpected cmd86 on echo: %s", n1.Serialize())
	}
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || !bm.Notify {
		t.Fatalf("cmd86 did not set notify: %+v", bm)
	}
}

func TestMucOfflineQueueAndReplay(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	alice.send(`<presence to='room1@conference.a/Alice' owner='1' chatroom='1' chatroomname='Offline Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "off_create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}

	// Typing-only stanza is not queued offline.
	alice.send(`<message to='room1@conference.a/Alice' type='groupchat' chatroom='1'/>`)
	_ = mucPingSync(t, alice, "off_typing")
	if off, err := st.ListOffline(2); err != nil || len(off) != 0 {
		t.Fatalf("typing queued offline: %+v, %v", off, err)
	}

	// Substantive group message queues for offline member with bare to.
	alice.send(`<message id='off1' to='room1@conference.a/Alice' type='groupchat' chatroom='1'><body>offline hello</body></message>`)
	_ = mucPingSync(t, alice, "off_msg")
	off, err := st.ListOffline(2)
	if err != nil || len(off) != 1 {
		t.Fatalf("ListOffline bob = %d, %v; want 1", len(off), err)
	}
	stored, err := xmlstream.Parse(off[0].Stanza)
	if err != nil {
		t.Fatalf("parse queued stanza: %v (%q)", err, off[0].Stanza)
	}
	if stored.Get("from") != "room1@conference.a/Alice" || stored.Get("to") != "2@a" || stored.Get("id") != "off1" ||
		stored.Get("fu") != "1" || stored.Get("rname") != "Offline Room" || stored.Get("chatroom") != "1" ||
		stored.Child("body") == nil || stored.Child("body").Text != "offline hello" {
		t.Fatalf("unexpected queued stanza: %s", off[0].Stanza)
	}

	// Empty receipt/ack/displayed stanzas are not queued.
	alice.send(`<message to='room1@conference.a/Alice' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><displayed/><id>off1</id></x></message>`)
	alice.send(`<message to='room1@conference.a/Alice' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><acknowledged/><id>off1</id></x></message>`)
	_ = mucPingSync(t, alice, "off_events")
	if off, err := st.ListOffline(2); err != nil || len(off) != 1 {
		t.Fatalf("receipt/ack queued offline: %+v, %v", off, err)
	}

	// Bob logs in + sends initial presence and receives replay with dt/delay.
	bob := dialClient(t, addr)
	if jid := bob.login("bob", "bob-pass", "om"); jid != "2@a/om" {
		t.Fatalf("bob jid = %q", jid)
	}
	bob.send(`<presence><priority>5</priority></presence>`)
	replayed := mucReadMatch(t, bob, "offline replay", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "off1"
	})
	if replayed.Get("from") != "room1@conference.a/Alice" || replayed.Get("to") != "2@a/om" ||
		replayed.Child("body") == nil || replayed.Child("body").Text != "offline hello" ||
		replayed.Get("dt") == "" || !mucNodeHasDescendant(replayed, "delay") {
		t.Fatalf("unexpected offline replay: %s", replayed.Serialize())
	}
	// Queue is drained and no typing stanza was replayed.
	after := mucPingSync(t, bob, "bob_after_offline")
	for _, n := range after {
		if strings.EqualFold(n.Local, "message") && n.Get("from") == "room1@conference.a/Alice" {
			t.Fatalf("unexpected extra replayed room stanza: %s", n.Serialize())
		}
	}
	if off, err := st.ListOffline(2); err != nil || len(off) != 0 {
		t.Fatalf("offline queue not drained: %+v, %v", off, err)
	}

	// cmd 44 on-demand room list for Bob (active member of one room).
	bob.send(`<message type='custom' mt='5' cmd='44' sessionid='s1'/>`)
	list := mucReadMatch(t, bob, "cmd44 list", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "44"
	})
	if list.Get("to") != "2@a/om" || list.Get("type") != "custom" || list.Get("mt") != "5" || list.Child("body") == nil {
		t.Fatalf("unexpected cmd44 message: %s", list.Serialize())
	}
	entries := strings.Split(list.Child("body").Text, ",")
	if len(entries) != 1 {
		t.Fatalf("cmd44 entries = %q, want 1", list.Child("body").Text)
	}
	fields := strings.Split(entries[0], "|")
	if len(fields) != 4 || fields[0] != roomKey || fields[1] == "" || fields[3] != "" {
		t.Fatalf("cmd44 entry fields = %v", fields)
	}

	// Roster response also pushes cmd 44 after cmd 46 when user has rooms.
	bob.send(`<iq id='roster_muc' type='get'><query xmlns='jabber:iq:roster'/></iq>`)
	_ = mucReadMatch(t, bob, "roster result", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "iq") && n.Get("id") == "roster_muc"
	})
	snap := mucReadMatch(t, bob, "cmd46 snapshot", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "46"
	})
	_ = snap
	loginList := mucReadMatch(t, bob, "cmd44 roster push", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "44"
	})
	if loginList.Child("body") == nil || !strings.Contains(loginList.Child("body").Text, roomKey) {
		t.Fatalf("roster cmd44 missing room: %s", loginList.Serialize())
	}
}

func TestMucInviteRelayAddCommandsAndPin(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	alice.send(`<presence to='room1@conference.a/Alice' owner='1' chatroom='1' chatroomname='Invite Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "inv_create")

	// cmd 113 adds target as active M member and relays an invite.
	alice.send(`<message type='custom' to='room1@conference.a' mt='5' cmd='113'><body>Bob||2@a</body></message>`)
	invite := mucReadMatch(t, bob, "cmd113 invite", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("type") == "normal" && n.Get("from") == roomKey
	})
	if invite.Get("to") != "2@a/om" {
		t.Fatalf("invite missing to: %s", invite.Serialize())
	}
	ix := invite.Child("x")
	if ix == nil || ix.Space != nsMucUser {
		t.Fatalf("invite missing muc#user x: %s", invite.Serialize())
	}
	inv := ix.Child("invite")
	if inv == nil || inv.Get("from") != "1@a" || inv.Child("reason") == nil {
		t.Fatalf("unexpected invite shape: %s", invite.Serialize())
	}
	if bm, _ := st.GetRoomMember(roomKey, 2); bm == nil || !bm.IsActive || bm.Role != "M" {
		t.Fatalf("cmd113 did not add bob as M: %+v", bm)
	}

	// Plain invite relay uses bound caller identity, not client-supplied invite from, and preserves reason.
	alice.send(`<message to='room1@conference.a'><x xmlns='http://jabber.org/protocol/muc#user'><invite to='2@a' from='1@a/spoof' dname='Bob'><reason>join us</reason></invite></x></message>`)
	invite2 := mucReadMatch(t, bob, "plain invite", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("type") == "normal" && n.Get("from") == roomKey
	})
	inv2 := invite2.Child("x").Child("invite")
	if inv2.Get("from") != "1@a" || inv2.Child("reason") == nil || inv2.Child("reason").Text != "join us" {
		t.Fatalf("unexpected plain invite shape: %s", invite2.Serialize())
	}
	if inv2.Get("to") != "" {
		t.Fatalf("relayed invite should strip invite to attr: %s", invite2.Serialize())
	}

	// cmd 80 adds offline member and queues the invite for offline delivery.
	if _, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass"); err != nil {
		t.Fatalf("create carol: %v", err)
	}
	alice.send(`<message type='custom' to='room1@conference.a' mt='5' cmd='80'><body>Carol||3@a</body></message>`)
	_ = mucPingSync(t, alice, "cmd80_sync")
	if cm, _ := st.GetRoomMember(roomKey, 3); cm == nil || !cm.IsActive || cm.Role != "M" {
		t.Fatalf("cmd80 did not add carol as M: %+v", cm)
	}
	off, err := st.ListOffline(3)
	if err != nil || len(off) != 1 {
		t.Fatalf("offline invite count = %d, %v; want 1", len(off), err)
	}
	queuedInvite, err := xmlstream.Parse(off[0].Stanza)
	if err != nil {
		t.Fatalf("parse queued invite: %v", err)
	}
	if queuedInvite.Get("type") != "normal" || queuedInvite.Get("from") != roomKey || queuedInvite.Get("to") != "3@a" {
		t.Fatalf("unexpected queued invite: %s", off[0].Stanza)
	}
	if qi := queuedInvite.Child("x"); qi == nil || qi.Child("invite") == nil || qi.Child("invite").Get("from") != "1@a" {
		t.Fatalf("queued invite shape wrong: %s", off[0].Stanza)
	}

	// cmd 142 persists pin, broadcasts to online members (not sending conn), then clears on unpin.
	alice.send(`<message id='pin1' to='room1@conference.a/Alice' type='custom' mt='5' cmd='142' chatroom='1'><body>{"message":"hello pin"}</body></message>`)
	pinMsg := mucReadMatch(t, bob, "pin broadcast", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "142" && n.Get("id") == "pin1"
	})
	if pinMsg.Get("from") != roomKey || pinMsg.Get("to") != "2@a/om" || pinMsg.Get("type") != "custom" ||
		pinMsg.Get("mt") != "5" || pinMsg.Get("chatroom") != "1" || pinMsg.Child("body") == nil || pinMsg.Child("body").Text != `{"message":"hello pin"}` {
		t.Fatalf("unexpected pin broadcast: %s", pinMsg.Serialize())
	}
	room, err := st.GetRoom(roomKey)
	if err != nil || room.PinMessage != `{"message":"hello pin"}` {
		t.Fatalf("pin not persisted: %+v, %v", room, err)
	}
	if _, err := time.Parse("2006-01-02 15:04:05", room.UpdatedAt); err != nil {
		t.Fatalf("pin updated_at = %q: %v", room.UpdatedAt, err)
	}
	// Sending connection must not receive own pin echo.
	aliceBefore := mucPingSync(t, alice, "alice_no_pin_echo")
	if !mucNoMessageWithID(aliceBefore, "pin1") {
		t.Fatalf("pin echoed to sending connection: %+v", aliceBefore)
	}

	alice.send(`<message id='pin2' to='room1@conference.a/Alice' type='custom' mt='5' cmd='142' chatroom='1'><body></body></message>`)
	pinMsg2 := mucReadMatch(t, bob, "unpin broadcast", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("cmd") == "142" && n.Get("id") == "pin2"
	})
	if pinMsg2.Child("body") != nil && pinMsg2.Child("body").Text != "" {
		t.Fatalf("unpin body not empty: %s", pinMsg2.Serialize())
	}
	if room, _ := st.GetRoom(roomKey); room == nil || room.PinMessage != "" {
		t.Fatalf("unpin did not clear pin_message: %+v", room)
	}

	// admin_only blocks M from pinning.
	room, _ = st.GetRoom(roomKey)
	room.AdminOnly = true
	members, _ := st.ListRoomMembers(roomKey)
	if err := st.SaveRoomConfig(*room, members); err != nil {
		t.Fatalf("enable admin_only: %v", err)
	}
	bob.send(`<message id='pin3' to='room1@conference.a/Bob' type='custom' mt='5' cmd='142' chatroom='1'><body>{"message":"nope"}</body></message>`)
	pinErr := mucReadMatch(t, bob, "pin forbidden", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "pin3"
	})
	if pinErr.Get("type") != "error" || pinErr.Child("error") == nil || pinErr.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(pinErr, "forbidden") {
		t.Fatalf("unexpected pin reject: %s", pinErr.Serialize())
	}
	if room, _ := st.GetRoom(roomKey); room == nil || room.PinMessage != "" {
		t.Fatalf("rejected pin persisted: %+v", room)
	}
}

func TestMucCleanupPresenceMultiSession(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "room1@conference.a"

	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	alice.send(`<presence to='room1@conference.a/Alice' owner='1' chatroom='1' chatroomname='Multi Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "multi_create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	b1, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	b2, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om2")
	b1.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, b1, "b1_join")
	b2.send(`<presence to='room1@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, b2, "b2_join")

	b1.close()
	collected := mucPingSync(t, alice, "after_b1_close")
	for _, n := range collected {
		if strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "unavailable") && n.Get("from") == "room1@conference.a/Bob" {
			t.Fatalf("premature room unavailable while another bob session is still joined: %s", n.Serialize())
		}
	}

	b2.close()
	gone := mucReadMatch(t, alice, "final bob session unavailable", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "presence") && strings.EqualFold(n.Get("type"), "unavailable") && n.Get("from") == "room1@conference.a/Bob"
	})
	if gone.Get("to") != "1@a/om" {
		t.Fatalf("final cleanup unavailable missing to: %s", gone.Serialize())
	}
}

func TestRoomSeenByMultiReaderLiveAndSync(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "seenroom@conference.a"
	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	carolID, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	carol, _ := mucLoginReady(t, addr, "carol", "carol-pass", "om")

	alice.send(`<presence to='seenroom@conference.a/Alice' owner='1' chatroom='1' chatroomname='Seen Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "seen_create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if err := st.EnsureRoomMember(roomKey, carolID, "M"); err != nil {
		t.Fatalf("add carol: %v", err)
	}
	bob.send(`<presence to='seenroom@conference.a/Bob' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, bob, "seen_bob_join")
	carol.send(`<presence to='seenroom@conference.a/Carol' chatroom='1'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, carol, "seen_carol_join")

	alice.send(`<message id='gmseen1' to='seenroom@conference.a/Alice' type='groupchat' chatroom='1'><body>hello team</body></message>`)
	for name, tc := range map[string]*testClient{"bob": bob, "carol": carol} {
		got := mucReadMatch(t, tc, name+" receives room message", func(n *xmlstream.Node) bool {
			return strings.EqualFold(n.Local, "message") && n.Get("id") == "gmseen1"
		})
		if got.Child("body") == nil || got.Child("body").Text != "hello team" {
			t.Fatalf("%s message body unexpected: %s", name, got.Serialize())
		}
	}

	bob.send(`<message id='disp_seen_bob' to='seenroom@conference.a/Bob' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><displayed/><id>gmseen1</id></x></message>`)
	gotBob := mucReadMatch(t, alice, "alice receives bob receipt", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "disp_seen_bob"
	})
	if gotBob.Get("from") != "seenroom@conference.a/Bob" || gotBob.Get("to") != "1@a/om" || !mucNodeHasDescendant(gotBob, "displayed") {
		t.Fatalf("bob receipt to author unexpected: %s", gotBob.Serialize())
	}
	carol.send(`<message id='disp_seen_carol' to='seenroom@conference.a/Carol' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><displayed/><id>gmseen1</id></x></message>`)
	gotCarol := mucReadMatch(t, alice, "alice receives carol receipt", func(n *xmlstream.Node) bool {
		return strings.EqualFold(n.Local, "message") && n.Get("id") == "disp_seen_carol"
	})
	if gotCarol.Get("from") != "seenroom@conference.a/Carol" || gotCarol.Get("to") != "1@a/om" || !mucNodeHasDescendant(gotCarol, "displayed") {
		t.Fatalf("carol receipt to author unexpected: %s", gotCarol.Serialize())
	}

	// Both readers persist independently (the old single-row read_receipts
	// primary key collapsed multi-reader seen-by).
	readers, err := st.ListRoomReadersSince(1, "")
	if err != nil || len(readers) != 2 {
		t.Fatalf("ListRoomReadersSince = %+v, %v", readers, err)
	}
	if readers[0].ReaderName != "Bob" || readers[1].ReaderName != "Carol" {
		t.Fatalf("room readers = %+v, want Bob, Carol", readers)
	}

	// cmd 89 room sync returns both readers as R entries.
	out := histSendDrain(t, alice, `<message type='custom' mt='5' cmd='89' mid='GA|gmseen1|1|seenroom@conference.a|2026-12-16 00:00:00' dt=''/>`)
	found := map[string]string{}
	for _, ent := range strings.Split(histBodyText(t, out), ",") {
		f := strings.Split(ent, "|")
		if len(f) == 7 && f[0] == "R" && f[1] == "gmseen1" {
			found[f[6]] = f[3]
		}
	}
	if found["Bob"] != "2" || found["Carol"] != "3" || len(found) != 2 {
		t.Fatalf("cmd89 room R entries = %+v body=%q", found, histBodyText(t, out))
	}

	// Fresh login receives the reader list inline in history sync.
	fresh := histLogin(t, addr, "alice", "alice-pass", "om2")
	out = histSendDrain(t, fresh, `<message type='custom' from='1@a/om2' mt='15' synclog='1' mday='1'/>`)
	if !strings.Contains(out, `id="gmseen1"`) || !strings.Contains(out, `readusers="Bob, Carol"`) {
		t.Fatalf("history sync missing readusers: %q", out)
	}
	// Non-author room members do not receive someone else's reader list.
	bobFresh := histLogin(t, addr, "bob", "bob-pass", "om2")
	out = histSendDrain(t, bobFresh, `<message type='custom' from='2@a/om2' mt='15' synclog='1' mday='1'/>`)
	if strings.Contains(out, `readusers=`) {
		t.Fatalf("reader list leaked to non-author: %q", out)
	}
}

func TestMucAdminCannotEscalateOrModifyOwners(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "escroom@conference.a"

	carolID, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	_, _ = mucLoginReady(t, addr, "carol", "carol-pass", "om")

	alice.send(`<presence to='escroom@conference.a/Alice' owner='1' chatroom='1' chatroomname='Esc Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "esc_create")
	if err := st.EnsureRoomMember(roomKey, 2, "A"); err != nil {
		t.Fatalf("add bob as admin: %v", err)
	}
	if err := st.EnsureRoomMember(roomKey, carolID, "M"); err != nil {
		t.Fatalf("add carol as member: %v", err)
	}

	assertForbidden := func(id, xml string) {
		t.Helper()
		bob.send(xml)
		resp := mucReadMatch(t, bob, "forbidden "+id, mucIQIDPred(id))
		if resp.Get("type") != "error" || resp.Child("error") == nil || resp.Child("error").Get("type") != "auth" || !mucNodeHasDescendant(resp, "forbidden") {
			t.Fatalf("%s: expected auth/forbidden, got %s", id, resp.Serialize())
		}
		am, _ := st.GetRoomMember(roomKey, 1)
		bm, _ := st.GetRoomMember(roomKey, 2)
		if am == nil || am.Role != "O" || !am.IsActive || bm == nil || bm.Role != "A" || !bm.IsActive {
			t.Fatalf("%s: roles altered! alice=%+v bob=%+v", id, am, bm)
		}
	}

	// 1. Admin attempts self-escalation via empty owners field.
	assertForbidden("esc_empty", `<iq id='esc_empty' type='set' to='escroom@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>`+
		`<field var='muc#roomconfig_roomowners'></field>`+
		`<field var='muc#roomconfig_roomadmins'><value>2@a</value></field>`+
		`<field var='muc#roomconfig_roommembers'><value>3@a</value></field>`+
		`</x></query></iq>`)

	// 2. Admin attempts adding self to owners.
	assertForbidden("esc_add_self", `<iq id='esc_add_self' type='set' to='escroom@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>`+
		`<field var='muc#roomconfig_roomowners'><value>1@a</value><value>2@a</value></field>`+
		`<field var='muc#roomconfig_roomadmins'></field>`+
		`<field var='muc#roomconfig_roommembers'><value>3@a</value></field>`+
		`</x></query></iq>`)

	// 3. Admin attempts replacing owner with self.
	assertForbidden("esc_replace_owner", `<iq id='esc_replace_owner' type='set' to='escroom@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>`+
		`<field var='muc#roomconfig_roomowners'><value>2@a</value></field>`+
		`<field var='muc#roomconfig_roommembers'><value>1@a</value></field>`+
		`</x></query></iq>`)

	// 4. Admin attempts demoting owner by listing owner in roomadmins/roommembers without roomowners field.
	assertForbidden("esc_demote_owner", `<iq id='esc_demote_owner' type='set' to='escroom@conference.a'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>`+
		`<field var='muc#roomconfig_roomadmins'><value>2@a</value></field>`+
		`<field var='muc#roomconfig_roommembers'><value>1@a</value><value>3@a</value></field>`+
		`</x></query></iq>`)

	// 5. Admin CAN still edit non-owner settings (room name + echoing unchanged owners).
	bob.send(`<iq id='esc_ok' type='set' to='escroom@conference.a' adminonlychat='1'><query xmlns='http://jabber.org/protocol/muc#owner'><x xmlns='jabber:x:data' type='submit'>` +
		`<field var='muc#roomconfig_roomname'><value>Admin Edited Room</value></field>` +
		`<field var='muc#roomconfig_roomowners'><value>1@a</value></field>` +
		`<field var='muc#roomconfig_roomadmins'><value>2@a</value></field>` +
		`<field var='muc#roomconfig_roommembers'><value>3@a</value></field>` +
		`</x></query></iq>`)
	okRes := mucReadMatch(t, bob, "admin valid edit", mucIQIDPred("esc_ok"))
	if okRes.Get("type") != "result" {
		t.Fatalf("admin valid edit failed: %s", okRes.Serialize())
	}
	room, _ := st.GetRoom(roomKey)
	if room == nil || room.Name != "Admin Edited Room" || !room.AdminOnly {
		t.Fatalf("admin valid edit did not persist: %+v", room)
	}
}

func TestMucUnauthorizedReplaceDroppedLiveAndOffline(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "reproom@conference.a"

	carolID, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")
	// Carol stays offline to verify unauthorized <replace> is not queued offline either.

	alice.send(`<presence to='reproom@conference.a/Alice' owner='1' chatroom='1' chatroomname='Rep Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "rep_create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}
	if err := st.EnsureRoomMember(roomKey, carolID, "M"); err != nil {
		t.Fatalf("add carol: %v", err)
	}

	alice.send(`<message id='rm_orig' to='reproom@conference.a/Alice' type='groupchat' chatroom='1'><body>original text</body></message>`)
	_ = mucReadMatch(t, bob, "bob sees rm_orig", mucMessageIDPred("rm_orig"))
	_ = mucPingSync(t, alice, "after_orig")
	if _, err := st.ClearOfflineMessages(carolID); err != nil {
		t.Fatalf("clear carol offline: %v", err)
	}

	// Member Bob attempts unauthorized edit and delete of Alice's message.
	bob.send(`<message id='rm_bad_edit' to='reproom@conference.a/Bob' type='groupchat' chatroom='1'><body>forged edit</body><replace xmlns='urn:xmpp:message-correct:0' id='rm_orig'/></message>`)
	bob.send(`<message id='rm_bad_del' to='reproom@conference.a/Bob' type='groupchat' chatroom='1'><body></body><replace xmlns='urn:xmpp:message-correct:0' id='rm_orig'/></message>`)
	_ = mucPingSync(t, bob, "after_bad_replace")

	aliceNodes := mucPingSync(t, alice, "check_alice_no_replace")
	if !mucNoMessageWithID(aliceNodes, "rm_bad_edit") || !mucNoMessageWithID(aliceNodes, "rm_bad_del") {
		t.Fatalf("unauthorized MUC replace was relayed live to Alice: %+v", aliceNodes)
	}
	if off, _ := st.ListOffline(carolID); len(off) != 0 {
		t.Fatalf("unauthorized MUC replace was queued offline for Carol: %+v", off)
	}
	row, _ := st.FindMessage("room", roomKey, "rm_orig")
	if row == nil || row.Body != "original text" || row.IsEdited || row.IsDeleted {
		t.Fatalf("unauthorized MUC replace modified DB row: %+v", row)
	}

	// Owner Alice CAN moderate/edit Bob's message (and broadcast works).
	bob.send(`<message id='rm_bob' to='reproom@conference.a/Bob' type='groupchat' chatroom='1'><body>bob msg</body></message>`)
	_ = mucReadMatch(t, alice, "alice sees rm_bob", mucMessageIDPred("rm_bob"))
	alice.send(`<message id='rm_owner_mod' to='reproom@conference.a/Alice' type='groupchat' chatroom='1'><body>moderated</body><replace xmlns='urn:xmpp:message-correct:0' id='rm_bob'/></message>`)
	gotMod := mucReadMatch(t, bob, "bob sees owner mod", mucMessageIDPred("rm_owner_mod"))
	if gotMod.Child("body") == nil || gotMod.Child("body").Text != "moderated" {
		t.Fatalf("owner moderation broadcast unexpected: %s", gotMod.Serialize())
	}
}

func TestMucMemberAddAuthAndEventOwnership(t *testing.T) {
	_, addr, st := startTestServer(t)
	const roomKey = "authroom@conference.a"

	carolID, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	daveID, err := st.CreateUser(store.User{Username: "dave", DisplayName: "Dave"}, "dave-pass")
	if err != nil {
		t.Fatalf("create dave: %v", err)
	}
	alice, _ := mucLoginReady(t, addr, "alice", "alice-pass", "om")
	bob, _ := mucLoginReady(t, addr, "bob", "bob-pass", "om")

	alice.send(`<presence to='authroom@conference.a/Alice' owner='1' chatroom='1' chatroomname='Auth Room'><x xmlns='http://jabber.org/protocol/muc'/></presence>`)
	_ = mucPingSync(t, alice, "create")
	if err := st.EnsureRoomMember(roomKey, 2, "M"); err != nil {
		t.Fatalf("add bob: %v", err)
	}

	// Plain member Bob cannot add Carol via cmd="113" or Dave via cmd="80".
	bob.send(fmt.Sprintf(`<message id='madd113' type='custom' to='%s' mt='5' cmd='113'><body>Carol||%d@a</body></message>`, roomKey, carolID))
	errNode := mucReadMatch(t, bob, "cmd113 forbidden", mucMessageIDPred("madd113"))
	if errNode.Get("type") != "error" || !strings.Contains(errNode.Serialize(), "forbidden") {
		t.Fatalf("expected forbidden error on member cmd113, got: %s", errNode.Serialize())
	}
	bob.send(fmt.Sprintf(`<message id='madd80' type='custom' to='%s' mt='5' cmd='80'><body>Dave||%d@a</body></message>`, roomKey, daveID))
	errNode2 := mucReadMatch(t, bob, "cmd80 forbidden", mucMessageIDPred("madd80"))
	if errNode2.Get("type") != "error" || !strings.Contains(errNode2.Serialize(), "forbidden") {
		t.Fatalf("expected forbidden error on member cmd80, got: %s", errNode2.Serialize())
	}
	if ok, _ := st.IsActiveRoomMember(roomKey, carolID); ok {
		t.Fatal("plain member cmd113 added carol to room")
	}
	if ok, _ := st.IsActiveRoomMember(roomKey, daveID); ok {
		t.Fatal("plain member cmd80 added dave to room")
	}

	// Alice sends a room message; Bob (non-author, non-admin) tries <acknowledge/> and nonexistent <voted/> -> must be dropped.
	alice.send(`<message id='rm_ack_orig' to='authroom@conference.a/Alice' type='groupchat' chatroom='1'><body>hello room</body></message>`)
	_ = mucReadMatch(t, bob, "bob sees rm_ack_orig", mucMessageIDPred("rm_ack_orig"))
	_ = mucPingSync(t, alice, "sync_orig")

	bob.send(`<message id='rm_bad_ack' to='authroom@conference.a/Bob' type='groupchat' chatroom='1'><x xmlns='jabber:x:event'><acknowledge/><id>rm_ack_orig</id></x></message>`)
	bob.send(`<message id='rm_bad_vote' to='authroom@conference.a/Bob' type='groupchat' chatroom='1' vm='2:yes'><x xmlns='jabber:x:event'><voted/><id>nonexistent_id</id></x></message>`)
	_ = mucPingSync(t, bob, "after_bad_events")

	aliceNodes := mucPingSync(t, alice, "check_alice_no_bad_events")
	if !mucNoMessageWithID(aliceNodes, "rm_bad_ack") || !mucNoMessageWithID(aliceNodes, "rm_bad_vote") {
		t.Fatalf("unauthorized room ack/vote was broadcast to alice: %v", aliceNodes)
	}
	row, _ := st.FindMessage("room", roomKey, "rm_ack_orig")
	if row == nil || row.AckRequired {
		t.Fatalf("non-author acknowledge mutated ack_required: %+v", row)
	}
}
