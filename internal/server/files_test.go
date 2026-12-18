package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/relay"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const testByteStreamsNS = "http://jabber.org/protocol/bytestreams"

func startFileTestServer(t *testing.T, mutate func(*config.Config)) (*Server, string, *store.Store) {
	t.Helper()
	srv, addr, st := startTestServerWithCfg(t, func(cfg *config.Config) {
		cfg.RelayListen = "127.0.0.1:0"
		cfg.RelayTLSListen = "127.0.0.1:0"
		if mutate != nil {
			mutate(cfg)
		}
	})
	ctx, cancel := context.WithCancel(context.Background())
	if err := srv.StartFileRelay(ctx); err != nil {
		t.Fatalf("StartFileRelay: %v", err)
	}
	t.Cleanup(cancel)
	if srv.FileRelay() == nil {
		t.Fatal("file relay not attached")
	}
	return srv, addr, st
}

func loginFileClient(t *testing.T, srv *Server, addr, user, pass, resource string, available bool) (*testClient, string) {
	t.Helper()
	tc := dialClient(t, addr)
	jid := tc.login(user, pass, resource)
	if available {
		tc.send(`<presence><priority>5</priority></presence>`)
	} else {
		tc.send(`<presence type='invisible'/>`)
	}
	// Wait for the server to finish processing the presence stanza (offline
	// replay + ready flag) without consuming anything from the client stream.
	uid := numericUserID(bareOf(jid))
	deadline := time.Now().Add(5 * time.Second)
	for {
		for _, rc := range srv.connsOfReady(uid) {
			if rc.snapshot().fullJID == jid {
				return tc, jid
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("connection %s never became ready", jid)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func testSHA1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func fileServerConnFor(t *testing.T, srv *Server, uid int64, fullJID string) *Conn {
	t.Helper()
	srv.mu.Lock()
	var list []*Conn
	for cn := range srv.conns[uid] {
		list = append(list, cn)
	}
	srv.mu.Unlock()
	for _, cn := range list {
		if cn.snapshot().fullJID == fullJID {
			return cn
		}
	}
	t.Fatalf("connection %s for user %d not found", fullJID, uid)
	return nil
}

// readFileEmptyIQResult reads a self-closing <iq .../> response by id.
func readFileEmptyIQResult(tc *testClient, id string) string {
	tc.t.Helper()
	head := tc.readUntil(`id="` + id + `"`)
	_ = tc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	var tail strings.Builder
	for {
		b, err := tc.br.ReadByte()
		if err != nil {
			tc.t.Fatalf("readFileEmptyIQResult(%q) tail failed after %q: %v", id, head, err)
		}
		tail.WriteByte(b)
		if b == '>' {
			break
		}
	}
	return head + tail.String()
}

func parseFileTestNode(t *testing.T, raw string) *xmlstream.Node {
	t.Helper()
	s := strings.TrimSpace(raw)
	if i := strings.IndexByte(s, '<'); i > 0 {
		s = s[i:]
	}
	n, err := xmlstream.Parse(s)
	if err != nil {
		t.Fatalf("parse stanza %q: %v", raw, err)
	}
	return n
}

// dispatchFileResultSI invokes handleSIQ on the real bound connection for
// tests that need deterministic result dispatch without racing the read loop.
func dispatchFileResultSI(t *testing.T, srv *Server, uid int64, fullJID, raw string) {
	t.Helper()
	node := parseFileTestNode(t, raw)
	cn := fileServerConnFor(t, srv, uid, fullJID)
	if !cn.handleSIQ(node, node.Child("si")) {
		t.Fatalf("handleSIQ returned false for %s", raw)
	}
}

func fileRelayTokenConn(t *testing.T, port int, token string) net.Conn {
	t.Helper()
	nc, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	_ = nc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := relay.ClientConnect(nc, token); err != nil {
		_ = nc.Close()
		t.Fatalf("relay ClientConnect(%q): %v", token, err)
	}
	return nc
}

// fileRelayUploadPhoto performs the full Phoenix uploadprofile/uploadroomprofile
// flow (SI offer, SI accept, bytestream IQ, relay upload) through real TCP
// clients and the relay.
func fileRelayUploadPhoto(t *testing.T, srv *Server, tc *testClient, selfJID, toJID, keyName string, data []byte, isRoom bool, sid string) string {
	t.Helper()
	var hash string
	if isRoom {
		hash = testSHA1Hex(sid)
	} else {
		hash = testSHA1Hex(sid + selfJID + toJID)
	}
	attr := "uploadprofile"
	if isRoom {
		attr = "uploadroomprofile"
	}
	offerID := "si_up_" + randomHex(4)
	offer := fmt.Sprintf(
		`<iq id='%s' type='set' to='%s' from='%s' hash='%s' dt='2026-01-01 00:00:00' silent='true' %s='1'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='%s' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='%s' orgname='%s' size='%d'><range/></file>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='form'>`+
			`<field var='stream-method' type='list-single'><option><value>http://jabber.org/protocol/bytestreams</value></option></field>`+
			`</x></feature></si></iq>`,
		offerID, toJID, selfJID, hash, attr, sid, keyName, keyName, len(data),
	)
	tc.send(offer)
	acc := tc.readUntil("</iq>")
	if !strings.Contains(acc, `type="result"`) || !strings.Contains(acc, `id="`+offerID+`"`) {
		t.Fatalf("photo SI accept unexpected: %q", acc)
	}
	bsID := "bs_up_" + randomHex(4)
	bs := fmt.Sprintf(
		`<iq id='%s' type='set' to='%s' from='%s' enc='0' offline='true'>`+
			`<query xmlns='http://jabber.org/protocol/bytestreams' sid='%s'>`+
			`<streamhost jid='streamer.a' host='127.0.0.1' port='%d'/></query></iq>`,
		bsID, toJID, selfJID, sid, srv.FileRelay().PlainPort(),
	)
	tc.send(bs)
	bsRes := readFileEmptyIQResult(tc, bsID)
	if !strings.Contains(bsRes, `type="result"`) || !strings.Contains(bsRes, `id="`+bsID+`"`) {
		t.Fatalf("photo bytestream result unexpected: %q", bsRes)
	}
	nc := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), hash)
	if _, err := nc.Write(data); err != nil {
		_ = nc.Close()
		t.Fatalf("write photo bytes: %v", err)
	}
	_ = nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, nc)
	_ = nc.Close()
	return hash
}

func TestFileDiscoAndStreamHostDiscovery(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, nil)
	plainPort := srv.FileRelay().PlainPort()
	tlsPort := srv.FileRelay().TLSPort()
	if plainPort <= 0 {
		t.Fatalf("plain relay port = %d", plainPort)
	}
	if tlsPort <= 0 {
		t.Fatalf("tls relay port = %d", tlsPort)
	}
	if plainPort == 15135 || tlsPort == 15122 {
		// Port 0 was requested; defaults would mean config ports leaked.
		t.Fatalf("relay ports were not ephemeral: plain=%d tls=%d", plainPort, tlsPort)
	}

	alice, _ := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)

	alice.send(`<iq type='get' id='di_1' to='a'><query xmlns='http://jabber.org/protocol/disco#items'/></iq>`)
	di := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="di_1"`, `from="a"`,
		`streamer.a`, `File Transfer Relay`,
		`conference.a`, `Chatroom Service`,
	} {
		if !strings.Contains(di, want) {
			t.Fatalf("disco#items missing %q: %q", want, di)
		}
	}

	alice.send(`<iq type='get' id='df_1' to='streamer.a'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>`)
	df := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="df_1"`, `from="streamer.a"`,
		`category="proxy"`, `type="bytestreams"`, `name="File Transfer Relay"`,
		`var="http://jabber.org/protocol/bytestreams"`,
	} {
		if !strings.Contains(df, want) {
			t.Fatalf("streamer disco#info missing %q: %q", want, df)
		}
	}

	alice.send(`<iq type='get' id='df_conf' to='conference.a'><query xmlns='http://jabber.org/protocol/disco#info'/></iq>`)
	dc := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="df_conf"`, `from="conference.a"`,
		`category="conference"`, `type="text"`, `name="Chatroom Service"`,
		`var="http://jabber.org/protocol/muc"`,
	} {
		if !strings.Contains(dc, want) {
			t.Fatalf("conference disco#info missing %q: %q", want, dc)
		}
	}

	alice.send(`<iq type='get' id='bsq_1' to='streamer.a'><query xmlns='http://jabber.org/protocol/bytestreams'/></iq>`)
	bs := alice.readUntil("</iq>")
	wantPlain := fmt.Sprintf(`<streamhost jid="streamer.a" host="127.0.0.1" port="%d"/>`, plainPort)
	wantTLS := fmt.Sprintf(`<streamhost jid="streamer.a" host="127.0.0.1" port="%d" ssl="1"/>`, tlsPort)
	if !strings.Contains(bs, wantPlain) || !strings.Contains(bs, wantTLS) {
		t.Fatalf("streamhost reply missing plain/TLS entries: %q", bs)
	}
	if strings.Index(bs, wantPlain) > strings.Index(bs, wantTLS) {
		t.Fatalf("plain streamhost should precede TLS streamhost: %q", bs)
	}
}

func TestStreamHostWithoutTLSListener(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, func(cfg *config.Config) { cfg.NoTLS = true })
	if srv.FileRelay().TLSPort() != 0 {
		t.Fatalf("TLSPort = %d, want 0 when NoTLS", srv.FileRelay().TLSPort())
	}
	alice, _ := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	alice.send(`<iq type='get' id='bsq_nt' to='streamer.a'><query xmlns='http://jabber.org/protocol/bytestreams'/></iq>`)
	bs := alice.readUntil("</iq>")
	if strings.Contains(bs, "ssl=") {
		t.Fatalf("unexpected TLS streamhost without TLS: %q", bs)
	}
	want := fmt.Sprintf(`<streamhost jid="streamer.a" host="127.0.0.1" port="%d"/>`, srv.FileRelay().PlainPort())
	if !strings.Contains(bs, want) || strings.Count(bs, "<streamhost ") != 1 {
		t.Fatalf("unexpected streamhost reply: %q", bs)
	}
}

func TestByteStreamIQRelayBetweenUsers(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, nil)
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, bobJID := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)
	if aliceJID != "1@a/om" || bobJID != "2@a/om" {
		t.Fatalf("unexpected jids alice=%s bob=%s", aliceJID, bobJID)
	}

	alice.send(fmt.Sprintf(
		`<iq type='set' id='bs_relay_1' to='%s' from='%s'>`+
			`<query xmlns='http://jabber.org/protocol/bytestreams' sid='ft_relay'>`+
			`<streamhost jid='streamer.a' host='127.0.0.1' port='1234'/></query></iq>`,
		bobJID, aliceJID,
	))
	got := bob.readUntil("</iq>")
	for _, want := range []string{
		`type="set"`, `id="bs_relay_1"`, `from="1@a/om"`, `to="2@a/om"`,
		`sid="ft_relay"`, `<streamhost jid="streamer.a" host="127.0.0.1" port="1234"/>`,
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("bob bytestream relay missing %q: %q", want, got)
		}
	}

	bob.send(fmt.Sprintf(
		`<iq type='result' id='bs_relay_1' to='%s' from='%s'>`+
			`<query xmlns='http://jabber.org/protocol/bytestreams' sid='ft_relay'>`+
			`<streamhost-used jid='streamer.a'/></query></iq>`,
		aliceJID, bobJID,
	))
	used := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="bs_relay_1"`, `from="2@a/om"`, `to="1@a/om"`,
		`sid="ft_relay"`, `<streamhost-used jid="streamer.a"/>`,
	} {
		if !strings.Contains(used, want) {
			t.Fatalf("alice streamhost-used relay missing %q: %q", want, used)
		}
	}

	alice.send(`<iq type='set' id='bs_bad_target' to='99@a'><query xmlns='http://jabber.org/protocol/bytestreams' sid='x'/></iq>`)
	errResp := alice.readUntil("</iq>")
	if !strings.Contains(errResp, `type="error"`) || !strings.Contains(errResp, `id="bs_bad_target"`) || !strings.Contains(errResp, "item-not-found") {
		t.Fatalf("unknown target error unexpected: %q", errResp)
	}
}

func TestSIOfferAcceptAndDeclineRelay(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, nil)
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, bobJID := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)
	hash := testSHA1Hex("si-dm-hash")

	offerFor := func(offerID string) string {
		return fmt.Sprintf(
			`<iq type='set' id='%s' to='%s' from='%s' hash='%s' messageid='m1' indx='1' dt='2026-01-01 00:00:00'>`+
				`<si xmlns='http://jabber.org/protocol/si' id='ft_abc' profile='http://jabber.org/protocol/si/profile/file-transfer' messageid='m1'>`+
				`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='doc.txt' orgname='doc.txt' size='5'><range/></file>`+
				`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='form'>`+
				`<field var='stream-method' type='list-single'><option><value>http://jabber.org/protocol/bytestreams</value></option></field>`+
				`</x></feature></si></iq>`,
			offerID, bobJID, aliceJID, hash,
		)
	}
	alice.send(offerFor("si_req_1"))
	offer := bob.readUntil("</iq>")
	for _, want := range []string{
		`type="set"`, `id="si_req_1"`, `from="1@a/om"`, `to="2@a/om"`,
		`hash="` + hash + `"`, `messageid="m1"`, `indx="1"`,
		`id="ft_abc"`, `name="doc.txt"`, `size="5"`,
	} {
		if !strings.Contains(offer, want) {
			t.Fatalf("relayed SI offer missing %q: %q", want, offer)
		}
	}

	accept := fmt.Sprintf(
		`<iq type='result' id='si_req_1' to='%s' from='%s' hash='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_abc'>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
			`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
			`</x></feature></si></iq>`,
		aliceJID, bobJID, hash,
	)
	// Dispatch the receiver accept to the real bound Conn.
	dispatchFileResultSI(t, srv, 2, bobJID, accept)
	res := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="si_req_1"`, `from="2@a/om"`, `to="1@a/om"`,
		`hash="` + hash + `"`, `id="ft_abc"`, `http://jabber.org/protocol/bytestreams`,
	} {
		if !strings.Contains(res, want) {
			t.Fatalf("relayed SI accept missing %q: %q", want, res)
		}
	}

	// Decline/error result routes back to the originating sender session.
	alice.send(offerFor("si_req_2"))
	_ = bob.readUntil("</iq>")
	decline := fmt.Sprintf(
		`<iq type='error' id='si_req_2' to='%s' from='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_abc'/>`+
			`<error type='cancel'><item-not-found xmlns='urn:ietf:params:xml:ns:xmpp-stanzas'/></error></iq>`,
		aliceJID, bobJID,
	)
	dispatchFileResultSI(t, srv, 2, bobJID, decline)
	decl := alice.readUntil("</iq>")
	if !strings.Contains(decl, `type="error"`) || !strings.Contains(decl, `id="si_req_2"`) || !strings.Contains(decl, `from="2@a/om"`) {
		t.Fatalf("relayed SI decline unexpected: %q", decl)
	}
}

func TestSIResultRelayedOverNetwork(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, nil)
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, bobJID := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)
	hash := testSHA1Hex("si-net-hash")
	alice.send(fmt.Sprintf(
		`<iq type='set' id='si_net_1' to='%s' from='%s' hash='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_net' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='n.txt' size='3'/></si></iq>`,
		bobJID, aliceJID, hash,
	))
	_ = bob.readUntil("</iq>")
	accept := fmt.Sprintf(
		`<iq type='result' id='si_net_1' to='%s' from='%s' hash='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_net'>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
			`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
			`</x></feature></si></iq>`,
		aliceJID, bobJID, hash,
	)
	bob.send(accept)
	res := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="si_net_1"`, `from="2@a/om"`, `to="1@a/om"`,
		`hash="` + hash + `"`, `id="ft_net"`, `http://jabber.org/protocol/bytestreams`,
	} {
		if !strings.Contains(res, want) {
			t.Fatalf("network SI result relay missing %q: %q", want, res)
		}
	}
}

func TestRoomSIFanoutMembershipAndResultRelay(t *testing.T) {
	srv, addr, st := startFileTestServer(t, nil)
	roomKey := "team@conference.a"
	if err := st.PutRoomRecord(store.Room{Key: roomKey, Name: "Team", CreatedBy: 1, IsActive: true, AllowLeave: true}); err != nil {
		t.Fatalf("PutRoomRecord: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: 1, Role: "O", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member alice: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: 2, Role: "M", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member bob: %v", err)
	}
	carolUser, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass")
	if err != nil {
		t.Fatalf("create carol: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: carolUser, Role: "M", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member carol: %v", err)
	}
	daveUser, err := st.CreateUser(store.User{Username: "dave", DisplayName: "Dave"}, "dave-pass")
	if err != nil {
		t.Fatalf("create dave: %v", err)
	}
	_ = daveUser

	alice, _ := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, _ := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)
	carol, _ := loginFileClient(t, srv, addr, "carol", "carol-pass", "om", false)
	dave, _ := loginFileClient(t, srv, addr, "dave", "dave-pass", "om", false)
	hash := testSHA1Hex("si-room-hash")
	data := []byte("room-fanout-data")

	alice.send(fmt.Sprintf(
		`<iq type='set' id='si_room_1' to='%s' from='1@a/om' hash='%s' chatroom='1' chatroomkey='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_room' profile='http://jabber.org/protocol/si/profile/file-transfer' chatroom='1' chatroomkey='%s'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='pic.jpg' size='%d'/>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='form'>`+
			`<field var='stream-method' type='list-single'><option><value>http://jabber.org/protocol/bytestreams</value></option></field>`+
			`</x></feature></si></iq>`,
		roomKey, hash, roomKey, roomKey, len(data),
	))
	// Sender gets an immediate accept; members get the offer.
	res := readFileEmptyIQResult(alice, "si_room_1")
	if !strings.Contains(res, `type="result"`) || !strings.Contains(res, `id="si_room_1"`) || !strings.Contains(res, `from="team@conference.a"`) {
		t.Fatalf("room SI immediate result unexpected: %q", res)
	}
	for name, tc := range map[string]*testClient{"bob": bob, "carol": carol} {
		wantTo := "2@a/om"
		if name == "carol" {
			wantTo = "3@a/om"
		}
		got := tc.readUntil("</iq>")
		for _, want := range []string{
			`type="set"`, `id="si_room_1"`, `from="team@conference.a/Alice"`, `to="` + wantTo + `"`,
			`hash="` + hash + `"`, `chatroom="1"`, `chatroomkey="team@conference.a"`,
			`id="ft_room"`, `name="pic.jpg"`,
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s room SI offer missing %q: %q", name, want, got)
			}
		}
	}

	// Both members accept; the server records acceptors and swallows accepts
	// without forwarding duplicates to the sender.
	for _, acc := range []struct {
		uid int64
		jid string
	}{{2, "2@a/om"}, {carolUser, "3@a/om"}} {
		accept := fmt.Sprintf(
			`<iq type='result' id='si_room_1' to='team@conference.a/Alice' from='%s' hash='%s' chatroom='1'>`+
				`<si xmlns='http://jabber.org/protocol/si' id='ft_room'>`+
				`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
				`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
				`</x></feature></si></iq>`,
			acc.jid, hash,
		)
		dispatchFileResultSI(t, srv, acc.uid, acc.jid, accept)
	}

	// Non-member cannot send room SI offers or bytestream IQs.
	dave.send(fmt.Sprintf(
		`<iq type='set' id='si_room_bad' to='%s' chatroom='1' chatroomkey='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_bad' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='x.bin' size='1'/></si></iq>`,
		roomKey, roomKey,
	))
	errResp := dave.readUntil("</iq>")
	if !strings.Contains(errResp, `type="error"`) || !strings.Contains(errResp, `id="si_room_bad"`) || !strings.Contains(errResp, "forbidden") {
		t.Fatalf("non-member room SI error unexpected: %q", errResp)
	}
	dave.send(fmt.Sprintf(`<iq type='set' id='bs_room_bad' to='%s'><query xmlns='http://jabber.org/protocol/bytestreams' sid='x'/></iq>`, roomKey))
	bsErr := dave.readUntil("</iq>")
	if !strings.Contains(bsErr, `type="error"`) || !strings.Contains(bsErr, `id="bs_room_bad"`) || !strings.Contains(bsErr, "forbidden") {
		t.Fatalf("non-member room bytestream error unexpected: %q", bsErr)
	}

	// Sender uploads once; the server buffers the blob and pushes a bytestream
	// offer to every accepting member.
	alice.send(fmt.Sprintf(
		`<iq type='set' id='bs_room_1' to='%s' chatroom='1' chatroomkey='%s'>`+
			`<query xmlns='http://jabber.org/protocol/bytestreams' sid='ft_room'>`+
			`<streamhost jid='streamer.a' host='127.0.0.1' port='%d'/></query></iq>`,
		roomKey, roomKey, srv.FileRelay().PlainPort(),
	))
	bsRes := readFileEmptyIQResult(alice, "bs_room_1")
	if !strings.Contains(bsRes, `type="result"`) || !strings.Contains(bsRes, `id="bs_room_1"`) {
		t.Fatalf("room upload bytestream result unexpected: %q", bsRes)
	}
	upConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), hash)
	if _, err := upConn.Write(data); err != nil {
		_ = upConn.Close()
		t.Fatalf("write room upload: %v", err)
	}
	_ = upConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, upConn)
	_ = upConn.Close()

	for _, acc := range []struct {
		name string
		jid  string
		tc   *testClient
	}{{"bob", "2@a/om", bob}, {"carol", "3@a/om", carol}} {
		bsGot := acc.tc.readUntil("</iq>")
		for _, want := range []string{
			`type="set"`, `from="streamer.a"`, `to="` + acc.jid + `"`,
			`sid="ft_room"`, `chatroom="1"`, `enc="0"`,
			`<streamhost jid="streamer.a"`, `port="` + strconv.Itoa(srv.FileRelay().PlainPort()) + `"`,
		} {
			if !strings.Contains(bsGot, want) {
				t.Fatalf("%s room bytestream offer missing %q: %q", acc.name, want, bsGot)
			}
		}
		dlConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), hash+"||"+acc.jid)
		got := make([]byte, len(data))
		if _, err := io.ReadFull(dlConn, got); err != nil {
			_ = dlConn.Close()
			t.Fatalf("%s read room file: %v", acc.name, err)
		}
		_ = dlConn.Close()
		if !bytes.Equal(got, data) {
			t.Fatalf("%s room file = %q, want %q", acc.name, got, data)
		}
	}
}

func TestOfflineFileStoredAndDelivered(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, nil)
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	data := []byte("offline-data")
	hash := testSHA1Hex("ft_off" + aliceJID + "2@a/om")

	alice.send(fmt.Sprintf(
		`<iq type='set' id='si_off_1' to='2@a/om' from='%s' hash='%s' messageid='m_off' dt='2026-01-01 00:00:00'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_off' profile='http://jabber.org/protocol/si/profile/file-transfer' messageid='m_off'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='secret.txt' orgname='secret.txt' size='%d'><range/></file>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='form'>`+
			`<field var='stream-method' type='list-single'><option><value>http://jabber.org/protocol/bytestreams</value></option></field>`+
			`</x></feature></si></iq>`,
		aliceJID, hash, len(data),
	))
	acc := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="result"`, `id="si_off_1"`, `to="1@a/om"`, `from="2@a"`,
		`offline="true"`, `hash="` + hash + `"`, `id="ft_off"`,
		`http://jabber.org/protocol/bytestreams`,
	} {
		if !strings.Contains(acc, want) {
			t.Fatalf("offline SI accept missing %q: %q", want, acc)
		}
	}

	alice.send(fmt.Sprintf(
		`<iq type='set' id='bs_off_1' to='2@a/om' from='%s' enc='0' offline='true'>`+
			`<query xmlns='http://jabber.org/protocol/bytestreams' sid='ft_off'>`+
			`<streamhost jid='streamer.a' host='127.0.0.1' port='%d'/></query></iq>`,
		aliceJID, srv.FileRelay().PlainPort(),
	))
	bsRes := readFileEmptyIQResult(alice, "bs_off_1")
	if !strings.Contains(bsRes, `type="result"`) || !strings.Contains(bsRes, `id="bs_off_1"`) {
		t.Fatalf("offline bytestream result unexpected: %q", bsRes)
	}

	// Upload the file bytes through the relay incoming handler.
	upConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), hash)
	if _, err := upConn.Write(data); err != nil {
		_ = upConn.Close()
		t.Fatalf("write offline upload: %v", err)
	}
	_ = upConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, upConn)
	_ = upConn.Close()

	filesDir := filepath.Join(srv.Config().ResolveDataDir(), "files")
	entries, err := os.ReadDir(filesDir)
	if err != nil {
		t.Fatalf("read files dir: %v", err)
	}
	if len(entries) != 1 || !strings.HasSuffix(entries[0].Name(), ".bin") || entries[0].Name() == "secret.txt" {
		t.Fatalf("offline storage entries unexpected: %v", entries)
	}
	storedPath := filepath.Join(filesDir, entries[0].Name())
	stored, err := os.ReadFile(storedPath)
	if err != nil || !bytes.Equal(stored, data) {
		t.Fatalf("stored offline file mismatch err=%v data=%q", err, stored)
	}

	// Bob logs in later and receives the queued offline SI offer on presence.
	bob, _ := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)
	offerXML := bob.readUntil("</iq>")
	for _, want := range []string{
		`type="set"`, `from="1@a"`, `offline="true"`, `hash="` + hash + `"`,
		`id="ft_off"`, `name="secret.txt"`, `size="12"`,
	} {
		if !strings.Contains(offerXML, want) {
			t.Fatalf("offline offer missing %q: %q", want, offerXML)
		}
	}
	offerNode := parseFileTestNode(t, offerXML)
	offerID := offerNode.Get("id")
	sidNode := offerNode.Child("si")
	if offerID == "" || sidNode == nil {
		t.Fatalf("offline offer missing id/si: %q", offerXML)
	}
	sid := sidNode.Get("id")

	accept := fmt.Sprintf(
		`<iq id='%s' to='1@a' type='result' offline='true'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='%s'>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
			`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
			`</x></feature></si></iq>`,
		offerID, sid,
	)
	dispatchFileResultSI(t, srv, 2, "2@a/om", accept)

	bsXML := bob.readUntil("</iq>")
	bsNode := parseFileTestNode(t, bsXML)
	for _, want := range []string{`type="set"`, `from="streamer.a"`, `to="2@a/om"`, `sid="` + sid + `"`} {
		if !strings.Contains(bsXML, want) {
			t.Fatalf("offline bytestream offer missing %q: %q", want, bsXML)
		}
	}
	q := bsNode.Child("query")
	if q == nil || q.Child("streamhost") == nil {
		t.Fatalf("offline bytestream offer missing streamhost: %q", bsXML)
	}
	sh := q.Child("streamhost")
	if sh.Get("port") != strconv.Itoa(srv.FileRelay().PlainPort()) || sh.Get("host") != "127.0.0.1" {
		t.Fatalf("offline streamhost unexpected: host=%q port=%q", sh.Get("host"), sh.Get("port"))
	}

	dlConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), hash+"||2@a")
	got := make([]byte, len(data))
	if _, err := io.ReadFull(dlConn, got); err != nil {
		_ = dlConn.Close()
		t.Fatalf("read offline file: %v", err)
	}
	_ = dlConn.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("downloaded offline file = %q, want %q", got, data)
	}

	// Stored offline file is cleaned up after the server-side send completes.
	deadline := time.Now().Add(3 * time.Second)
	for {
		if _, err := os.Stat(storedPath); os.IsNotExist(err) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("stored offline file %s was not removed", storedPath)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func offlineSIOfferXML(offerID, aliceJID, hash, sid, name string, size int) string {
	return fmt.Sprintf(
		`<iq type='set' id='%s' to='2@a/om' from='%s' hash='%s' messageid='m_%s' dt='2026-01-01 00:00:00'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='%s' profile='http://jabber.org/protocol/si/profile/file-transfer' messageid='m_%s'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='%s' orgname='%s' size='%d'><range/></file>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='form'>`+
			`<field var='stream-method' type='list-single'><option><value>http://jabber.org/protocol/bytestreams</value></option></field>`+
			`</x></feature></si></iq>`,
		offerID, aliceJID, hash, sid, sid, sid, name, name, size,
	)
}

// sendOfflineUpload runs the full offline SI offer -> accept -> bytestream ->
// relay upload flow and waits for the server to store and queue the offer.
func sendOfflineUpload(t *testing.T, srv *Server, alice *testClient, aliceJID, sid, hash, name string, data []byte) {
	t.Helper()
	alice.send(offlineSIOfferXML("si_"+sid, aliceJID, hash, sid, name, len(data)))
	acc := alice.readUntil("</iq>")
	if !strings.Contains(acc, `type="result"`) || !strings.Contains(acc, `offline="true"`) {
		t.Fatalf("offline SI accept unexpected: %q", acc)
	}
	bsID := "bs_" + sid
	alice.send(fmt.Sprintf(
		`<iq type='set' id='%s' to='2@a/om' from='%s' enc='0' offline='true'>`+
			`<query xmlns='http://jabber.org/protocol/bytestreams' sid='%s'>`+
			`<streamhost jid='streamer.a' host='127.0.0.1' port='%d'/></query></iq>`,
		bsID, aliceJID, sid, srv.FileRelay().PlainPort(),
	))
	bsRes := readFileEmptyIQResult(alice, bsID)
	if !strings.Contains(bsRes, `type="result"`) {
		t.Fatalf("offline bytestream result unexpected: %q", bsRes)
	}
	upConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), hash)
	if _, err := upConn.Write(data); err != nil {
		_ = upConn.Close()
		t.Fatalf("write offline upload: %v", err)
	}
	_ = upConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.Copy(io.Discard, upConn)
	_ = upConn.Close()
}

func startRawTestServer(t *testing.T, dir string, st *store.Store) (*Server, string, context.CancelFunc) {
	t.Helper()
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	cfg.RelayListen = "127.0.0.1:0"
	cfg.RelayTLSListen = "127.0.0.1:0"
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(cfg, st, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	if err := srv.StartFileRelay(ctx); err != nil {
		cancel()
		t.Fatalf("StartFileRelay: %v", err)
	}
	return srv, ln.Addr().String(), cancel
}

func TestOfflineFilePersistsAcrossRestartAndSweepsOrphans(t *testing.T) {
	dir := t.TempDir()
	dbPath := filepath.Join(dir, "test.db")
	st, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	for _, u := range []string{"alice", "bob"} {
		display := strings.ToUpper(u[:1]) + u[1:]
		if _, err := st.CreateUser(store.User{Username: u, DisplayName: display}, u+"-pass"); err != nil {
			t.Fatalf("create %s: %v", u, err)
		}
	}

	srv1, addr1, cancel1 := startRawTestServer(t, dir, st)
	alice, aliceJID := loginFileClient(t, srv1, addr1, "alice", "alice-pass", "om", false)
	data := []byte("persisted-offline-data")
	hash := testSHA1Hex("ft_persist" + aliceJID + "2@a/om")
	sendOfflineUpload(t, srv1, alice, aliceJID, "ft_persist", hash, "persist.txt", data)

	rows, err := st.ListOfflineFiles()
	if err != nil || len(rows) != 1 {
		t.Fatalf("ListOfflineFiles = %d rows, err=%v", len(rows), err)
	}
	storedPath := rows[0].Path
	if _, err := os.Stat(storedPath); err != nil {
		t.Fatalf("stored offline file missing: %v", err)
	}

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	if err := srv1.Shutdown(shutCtx); err != nil {
		t.Fatalf("shutdown server 1: %v", err)
	}
	shutCancel()
	cancel1()
	if _, err := os.Stat(storedPath); err != nil {
		t.Fatalf("clean shutdown removed stored offline file: %v", err)
	}
	orphan := filepath.Join(filepath.Dir(storedPath), "orphan.bin")
	if err := os.WriteFile(orphan, []byte("orphan"), 0o600); err != nil {
		t.Fatalf("write orphan: %v", err)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("close store 1: %v", err)
	}

	st2, err := store.Open(dbPath)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	srv2, addr2, cancel2 := startRawTestServer(t, dir, st2)
	t.Cleanup(func() {
		cancel2()
		ctx, c := context.WithTimeout(context.Background(), 3*time.Second)
		defer c()
		_ = srv2.Shutdown(ctx)
		_ = st2.Close()
	})
	if _, err := os.Stat(orphan); !os.IsNotExist(err) {
		t.Fatalf("orphan file not swept on startup: err=%v", err)
	}
	if _, err := os.Stat(storedPath); err != nil {
		t.Fatalf("persisted file missing after restart: %v", err)
	}

	bob, _ := loginFileClient(t, srv2, addr2, "bob", "bob-pass", "om", false)
	offerXML := bob.readUntil("</iq>")
	for _, want := range []string{`type="set"`, `offline="true"`, `hash="` + hash + `"`, `id="ft_persist"`, `name="persist.txt"`} {
		if !strings.Contains(offerXML, want) {
			t.Fatalf("offline offer after restart missing %q: %q", want, offerXML)
		}
	}
	offerNode := parseFileTestNode(t, offerXML)
	offerID := offerNode.Get("id")
	sidNode := offerNode.Child("si")
	if offerID == "" || sidNode == nil {
		t.Fatalf("offline offer missing id/si: %q", offerXML)
	}
	accept := fmt.Sprintf(
		`<iq id='%s' to='1@a' type='result' offline='true'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='%s'>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
			`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
			`</x></feature></si></iq>`,
		offerID, sidNode.Get("id"),
	)
	dispatchFileResultSI(t, srv2, 2, "2@a/om", accept)
	_ = bob.readUntil("</iq>") // bytestream offer

	dlConn := fileRelayTokenConn(t, srv2.FileRelay().PlainPort(), hash+"||2@a")
	got := make([]byte, len(data))
	if _, err := io.ReadFull(dlConn, got); err != nil {
		_ = dlConn.Close()
		t.Fatalf("read offline file after restart: %v", err)
	}
	_ = dlConn.Close()
	if !bytes.Equal(got, data) {
		t.Fatalf("downloaded offline file = %q, want %q", got, data)
	}

	deadline := time.Now().Add(3 * time.Second)
	for {
		left, _ := st2.ListOfflineFiles()
		_, statErr := os.Stat(storedPath)
		if len(left) == 0 && os.IsNotExist(statErr) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("offline record/file not cleaned after delivery: rows=%d statErr=%v", len(left), statErr)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestOfflineFilePerUserQuota(t *testing.T) {
	oldQuota := offlineUserStorageQuota
	offlineUserStorageQuota = 16
	defer func() { offlineUserStorageQuota = oldQuota }()

	srv, addr, st := startFileTestServer(t, nil)
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	data := []byte("0123456789ab") // 12 bytes
	hash := testSHA1Hex("ft_quota" + aliceJID + "2@a/om")
	sendOfflineUpload(t, srv, alice, aliceJID, "ft_quota", hash, "q.txt", data)
	if total, err := st.OfflineFileBytesForUser(2); err != nil || total != int64(len(data)) {
		t.Fatalf("OfflineFileBytesForUser = %d, err=%v", total, err)
	}

	// 12 + 8 exceeds the 16-byte per-user cap.
	alice.send(offlineSIOfferXML("si_quota_big", aliceJID, testSHA1Hex("hash-big"), "ft_big", "big.txt", 8))
	errXML := alice.readUntil("</iq>")
	for _, want := range []string{`type="error"`, `id="si_quota_big"`, `not-allowed`} {
		if !strings.Contains(errXML, want) {
			t.Fatalf("quota error missing %q: %q", want, errXML)
		}
	}
	// 12 + 4 fits exactly.
	alice.send(offlineSIOfferXML("si_quota_fit", aliceJID, testSHA1Hex("hash-fit"), "ft_fit", "fit.txt", 4))
	acc := alice.readUntil("</iq>")
	if !strings.Contains(acc, `type="result"`) || !strings.Contains(acc, `id="si_quota_fit"`) {
		t.Fatalf("fit offer unexpected: %q", acc)
	}
}

func TestProfilePhotoUploadValidationAndCmd102(t *testing.T) {
	srv, addr, st := startFileTestServer(t, func(cfg *config.Config) {
		cfg.MaxPhotoBytes = 1024
	})
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, _ := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", true)
	dataDir := srv.Config().ResolveDataDir()

	// Oversize photo offer rejected before any bytes transfer.
	alice.send(fmt.Sprintf(
		`<iq id='si_big' type='set' to='%s' from='%s' hash='%s' silent='true' uploadprofile='1'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='pf_big' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='big.jpg' size='2000'/></si></iq>`,
		aliceJID, aliceJID, testSHA1Hex("big"),
	))
	bigResp := alice.readUntil("</iq>")
	if !strings.Contains(bigResp, `type="error"`) || !strings.Contains(bigResp, `id="si_big"`) || !strings.Contains(bigResp, "not-allowed") {
		t.Fatalf("oversize photo response unexpected: %q", bigResp)
	}

	// Path traversal filename rejected.
	alice.send(fmt.Sprintf(
		`<iq id='si_trav' type='set' to='%s' from='%s' hash='%s' silent='true' uploadprofile='1'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='pf_trav' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='../evil.jpg' size='4'/></si></iq>`,
		aliceJID, aliceJID, testSHA1Hex("trav"),
	))
	travResp := alice.readUntil("</iq>")
	if !strings.Contains(travResp, `type="error"`) || !strings.Contains(travResp, `id="si_trav"`) || !strings.Contains(travResp, "not-acceptable") {
		t.Fatalf("traversal photo response unexpected: %q", travResp)
	}
	for _, bad := range []string{
		filepath.Join(dataDir, "evil.jpg"),
		filepath.Join(dataDir, "photos", "evil.jpg"),
		filepath.Join(dataDir, "photos", "users", "evil.jpg"),
	} {
		if _, err := os.Stat(bad); !os.IsNotExist(err) {
			t.Fatalf("traversal upload created unexpected path %s", bad)
		}
	}

	// Valid JPEG upload.
	jpeg := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, bytes.Repeat([]byte{0x42}, 48)...)
	fileRelayUploadPhoto(t, srv, alice, aliceJID, aliceJID, "U1test.jpg", jpeg, false, "pf_valid")

	upd := bob.readUntil("</presence>")
	for _, want := range []string{
		`profile="1"`, `from="1@a/om"`, `vcard-temp:x:update`, `<photo>U1test</photo>`,
	} {
		if !strings.Contains(upd, want) {
			t.Fatalf("profile update presence missing %q: %q", want, upd)
		}
	}
	user, err := st.GetActiveUserByID(1)
	if err != nil || user.PhotoKey != "U1test" {
		t.Fatalf("user PhotoKey = %q err=%v, want U1test", user.PhotoKey, err)
	}
	stored, err := os.ReadFile(filepath.Join(dataDir, "photos", "users", "1.jpg"))
	if err != nil || !bytes.Equal(stored, jpeg) {
		t.Fatalf("stored user photo mismatch err=%v len=%d", err, len(stored))
	}

	// Non-image bytes are rejected and do not overwrite the existing photo.
	fileRelayUploadPhoto(t, srv, alice, aliceJID, aliceJID, "U1bad.jpg", []byte("NOTIMAGE"), false, "pf_badimg")
	user, _ = st.GetActiveUserByID(1)
	if user.PhotoKey != "U1test" {
		t.Fatalf("non-image upload changed PhotoKey to %q", user.PhotoKey)
	}
	stored, _ = os.ReadFile(filepath.Join(dataDir, "photos", "users", "1.jpg"))
	if !bytes.Equal(stored, jpeg) {
		t.Fatal("non-image upload overwrote stored photo")
	}

	// cmd 102 requests a photo ZIP served as a silent SI downloadprofile offer.
	alice.send(`<message type='custom' mt='5' cmd='102'><body>1,2</body></message>`)
	offerXML := alice.readUntil("</iq>")
	for _, want := range []string{
		`type="set"`, `downloadprofile="1"`, `silent="1"`,
		`from="streamer.a"`, `to="1@a/om"`, `name="profilephotos.zip"`,
		`http://jabber.org/protocol/si`,
	} {
		if !strings.Contains(offerXML, want) {
			t.Fatalf("cmd102 SI offer missing %q: %q", want, offerXML)
		}
	}
	offer := parseFileTestNode(t, offerXML)
	offerID := offer.Get("id")
	offerHash := offer.Get("hash")
	offerSID := offer.Get("sid")
	siNode := offer.Child("si")
	fileNode := siNode.Child("file")
	zipSize, err := strconv.ParseInt(fileNode.Get("size"), 10, 64)
	if offerID == "" || offerHash == "" || offerSID == "" || siNode.Get("id") == "" || err != nil || zipSize <= 0 {
		t.Fatalf("cmd102 offer shape invalid: %q", offerXML)
	}

	accept := fmt.Sprintf(
		`<iq id='%s' to='streamer.a' type='result' offline='true'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='%s'>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
			`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
			`</x></feature></si></iq>`,
		offerID, siNode.Get("id"),
	)
	dispatchFileResultSI(t, srv, 1, aliceJID, accept)

	bsXML := alice.readUntil("</iq>")
	bsNode := parseFileTestNode(t, bsXML)
	q := bsNode.Child("query")
	if q == nil || q.Get("sid") != siNode.Get("id") || q.Child("streamhost") == nil {
		t.Fatalf("cmd102 bytestream offer missing query/streamhost: %q", bsXML)
	}
	sh := q.Child("streamhost")
	if sh.Get("port") != strconv.Itoa(srv.FileRelay().PlainPort()) || sh.Get("host") != "127.0.0.1" {
		t.Fatalf("cmd102 streamhost unexpected host=%q port=%q", sh.Get("host"), sh.Get("port"))
	}

	dlConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), offerHash+"||1@a")
	defer dlConn.Close()
	zipBytes := make([]byte, zipSize)
	if _, err := io.ReadFull(dlConn, zipBytes); err != nil {
		t.Fatalf("read photo zip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), zipSize)
	if err != nil {
		t.Fatalf("open photo zip: %v", err)
	}
	if len(zr.File) != 1 {
		t.Fatalf("photo zip entries = %d, want 1", len(zr.File))
	}
	if zr.File[0].Name != "1_U1test.jpg" {
		t.Fatalf("photo zip entry = %q, want 1_U1test.jpg", zr.File[0].Name)
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatalf("open zip entry: %v", err)
	}
	entryData, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(entryData, jpeg) {
		t.Fatalf("photo zip entry content mismatch (%d bytes)", len(entryData))
	}
}

func TestRoomPhotoUploadCmd114AndCmd115(t *testing.T) {
	srv, addr, st := startFileTestServer(t, func(cfg *config.Config) {
		cfg.MaxPhotoBytes = 4096
	})
	roomKey := "team@conference.a"
	if err := st.PutRoomRecord(store.Room{Key: roomKey, Name: "Team", CreatedBy: 1, IsActive: true, AllowLeave: true}); err != nil {
		t.Fatalf("PutRoomRecord: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: 1, Role: "O", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member alice: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: 2, Role: "M", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member bob: %v", err)
	}
	if _, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass"); err != nil {
		t.Fatalf("create carol: %v", err)
	}
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, bobJID := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)
	carol, _ := loginFileClient(t, srv, addr, "carol", "carol-pass", "om", false)
	dataDir := srv.Config().ResolveDataDir()

	jpeg := append([]byte{0xFF, 0xD8, 0xFF, 0xE0}, bytes.Repeat([]byte{0x24}, 40)...)
	keyName := "C1test.jpg"
	fileRelayUploadPhoto(t, srv, alice, aliceJID, roomKey, keyName, jpeg, true, "rp_room1")

	msg := bob.readUntil("</message>")
	for _, want := range []string{
		`type="custom"`, `from="team@conference.a"`, `to="2@a/om"`,
		`mt="3"`, `cmd="114"`, `<body>C1test.jpg</body>`,
	} {
		if !strings.Contains(msg, want) {
			t.Fatalf("cmd114 broadcast missing %q: %q", want, msg)
		}
	}
	room, err := st.GetRoom(roomKey)
	if err != nil || room.PhotoKey != keyName {
		t.Fatalf("room PhotoKey = %q err=%v, want %s", room.PhotoKey, err, keyName)
	}
	sum := sha256.Sum256([]byte(roomKey))
	photoPath := filepath.Join(dataDir, "photos", "rooms", hex.EncodeToString(sum[:])+".jpg")
	stored, err := os.ReadFile(photoPath)
	if err != nil || !bytes.Equal(stored, jpeg) {
		t.Fatalf("stored room photo mismatch err=%v len=%d", err, len(stored))
	}

	// Non-member upload is rejected.
	carol.send(fmt.Sprintf(
		`<iq id='si_room_upload_bad' type='set' to='%s' from='3@a/om' hash='%s' silent='true' uploadroomprofile='1'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='rp_bad' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='C3.jpg' size='4'/></si></iq>`,
		roomKey, testSHA1Hex("rp_bad"),
	))
	carolErr := carol.readUntil("</iq>")
	if !strings.Contains(carolErr, `type="error"`) || !strings.Contains(carolErr, `id="si_room_upload_bad"`) || !strings.Contains(carolErr, "forbidden") {
		t.Fatalf("non-member room photo upload error unexpected: %q", carolErr)
	}

	// cmd 115 room photo ZIP request from a member.
	bob.send(fmt.Sprintf(`<message type='custom' mt='5' cmd='115'><body>%s</body></message>`, roomKey))
	offerXML := bob.readUntil("</iq>")
	for _, want := range []string{
		`type="set"`, `downloadroomprofile="1"`, `silent="1"`,
		`from="streamer.a"`, `to="2@a/om"`, `name="roomphotos.zip"`,
	} {
		if !strings.Contains(offerXML, want) {
			t.Fatalf("cmd115 SI offer missing %q: %q", want, offerXML)
		}
	}
	offer := parseFileTestNode(t, offerXML)
	offerID := offer.Get("id")
	offerHash := offer.Get("hash")
	siNode := offer.Child("si")
	fileNode := siNode.Child("file")
	zipSize, err := strconv.ParseInt(fileNode.Get("size"), 10, 64)
	if offerID == "" || offerHash == "" || siNode == nil || err != nil || zipSize <= 0 {
		t.Fatalf("cmd115 offer shape invalid: %q", offerXML)
	}
	accept := fmt.Sprintf(
		`<iq id='%s' to='streamer.a' type='result' offline='true'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='%s'>`+
			`<feature xmlns='http://jabber.org/protocol/feature-neg'><x xmlns='jabber:x:data' type='submit'>`+
			`<field var='stream-method'><value>http://jabber.org/protocol/bytestreams</value></field>`+
			`</x></feature></si></iq>`,
		offerID, siNode.Get("id"),
	)
	dispatchFileResultSI(t, srv, 2, bobJID, accept)
	bsXML := bob.readUntil("</iq>")
	bsNode := parseFileTestNode(t, bsXML)
	q := bsNode.Child("query")
	if q == nil || q.Child("streamhost") == nil || q.Get("sid") != siNode.Get("id") {
		t.Fatalf("cmd115 bytestream offer invalid: %q", bsXML)
	}
	dlConn := fileRelayTokenConn(t, srv.FileRelay().PlainPort(), offerHash+"||2@a")
	defer dlConn.Close()
	zipBytes := make([]byte, zipSize)
	if _, err := io.ReadFull(dlConn, zipBytes); err != nil {
		t.Fatalf("read room photo zip: %v", err)
	}
	zr, err := zip.NewReader(bytes.NewReader(zipBytes), zipSize)
	if err != nil {
		t.Fatalf("open room photo zip: %v", err)
	}
	wantEntry := roomKey + "@D@" + keyName
	if len(zr.File) != 1 || zr.File[0].Name != wantEntry {
		var names []string
		for _, f := range zr.File {
			names = append(names, f.Name)
		}
		t.Fatalf("room zip entries = %v, want [%s]", names, wantEntry)
	}
	rc, err := zr.File[0].Open()
	if err != nil {
		t.Fatalf("open room zip entry: %v", err)
	}
	entryData, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(entryData, jpeg) {
		t.Fatalf("room zip entry content mismatch (%d bytes)", len(entryData))
	}
}

func TestRelayRejectsUnregisteredHash(t *testing.T) {
	srv, addr, _ := startFileTestServer(t, nil)
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, bobJID := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)

	raw, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.FileRelay().PlainPort())), 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))
	if err := relay.ClientConnect(raw, testSHA1Hex("not-registered")); err == nil {
		_ = raw.Close()
		t.Fatal("relay accepted unregistered hash")
	}
	_ = raw.Close()

	hash := testSHA1Hex("registered-dm-hash")
	alice.send(fmt.Sprintf(
		`<iq type='set' id='si_reg' to='%s' from='%s' hash='%s' messageid='m1'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='ft_reg' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='a.bin' size='4'/></si></iq>`,
		bobJID, aliceJID, hash,
	))
	_ = bob.readUntil("</iq>")
	reg, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(srv.FileRelay().PlainPort())), 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	defer reg.Close()
	_ = reg.SetDeadline(time.Now().Add(3 * time.Second))
	if err := relay.ClientConnect(reg, hash); err != nil {
		t.Fatalf("registered hash rejected: %v", err)
	}
}

func TestRoomPhotoUploadAndFileOfferAdminOnlyAndScopedKeys(t *testing.T) {
	srv, addr, st := startFileTestServer(t, func(cfg *config.Config) {
		cfg.MaxPhotoBytes = 4096
	})
	roomKey := "restricted@conference.a"
	if err := st.PutRoomRecord(store.Room{Key: roomKey, Name: "Restricted", AdminOnly: true, CreatedBy: 1, IsActive: true, AllowLeave: true}); err != nil {
		t.Fatalf("PutRoomRecord: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: 1, Role: "O", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member alice: %v", err)
	}
	if err := st.PutRoomMemberRecord(store.RoomMember{RoomKey: roomKey, UserID: 2, Role: "M", IsActive: true, Notify: true}); err != nil {
		t.Fatalf("member bob: %v", err)
	}
	alice, aliceJID := loginFileClient(t, srv, addr, "alice", "alice-pass", "om", false)
	bob, bobJID := loginFileClient(t, srv, addr, "bob", "bob-pass", "om", false)

	// 1. Plain member Bob cannot upload a room photo.
	bob.send(fmt.Sprintf(
		`<iq id='rp_member_forbid' type='set' to='%s' from='%s' hash='%s' silent='true' uploadroomprofile='1'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='rp_m1' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='C2.jpg' size='16'/></si></iq>`,
		roomKey, bobJID, testSHA1Hex("rp_m1"),
	))
	bobResp := bob.readUntil("</iq>")
	if !strings.Contains(bobResp, `type="error"`) || !strings.Contains(bobResp, "forbidden") {
		t.Fatalf("expected forbidden for member room photo upload, got: %q", bobResp)
	}

	// 2. Plain member Bob cannot send a file offer into an AdminOnly room.
	bob.send(fmt.Sprintf(
		`<iq id='si_room_forbid' type='set' to='%s' from='%s' hash='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='rf_m1' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='doc.txt' size='10'/></si></iq>`,
		roomKey, bobJID, testSHA1Hex("rf_m1"),
	))
	bobFileErr := bob.readUntil("</iq>")
	if !strings.Contains(bobFileErr, `type="error"`) || !strings.Contains(bobFileErr, "forbidden") {
		t.Fatalf("expected forbidden for member file offer in AdminOnly room, got: %q", bobFileErr)
	}

	// 3. Owner Alice CAN send a file offer in the AdminOnly room.
	alice.send(fmt.Sprintf(
		`<iq id='si_room_ok' type='set' to='%s' from='%s' hash='%s'>`+
			`<si xmlns='http://jabber.org/protocol/si' id='rf_a1' profile='http://jabber.org/protocol/si/profile/file-transfer'>`+
			`<file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='doc.txt' size='10'/></si></iq>`,
		roomKey, aliceJID, testSHA1Hex("rf_a1"),
	))
	aliceAck := alice.readUntil("/>")
	if !strings.Contains(aliceAck, `type="result"`) || !strings.Contains(aliceAck, `id="si_room_ok"`) {
		t.Fatalf("owner room file offer rejected: %q", aliceAck)
	}
	_ = bob.readUntil("</iq>")

	// 4. Scoped pendingRelay and roomTransfer keys: two different senders using
	// identical offerID / sid do NOT overwrite each other.
	fst := srv.filesState()
	fst.addRelay(&pendingRelay{offerID: "shared_id", senderUID: 1, targetUID: 2, senderFull: aliceJID, createdAt: time.Now()})
	fst.addRelay(&pendingRelay{offerID: "shared_id", senderUID: 2, targetUID: 1, senderFull: bobJID, createdAt: time.Now()})
	prForBob := fst.relayForAccept("shared_id", 2, 1, "")
	prForAlice := fst.relayForAccept("shared_id", 1, 2, "")
	if prForBob == nil || prForBob.senderUID != 1 || prForAlice == nil || prForAlice.senderUID != 2 {
		t.Fatalf("scoped pendingRelay collision: prForBob=%+v prForAlice=%+v", prForBob, prForAlice)
	}

	rt1 := &roomTransfer{sid: "dup_sid", senderUID: 1, roomKey: roomKey}
	rt2 := &roomTransfer{sid: "dup_sid", senderUID: 2, roomKey: roomKey}
	fst.addRoomTransfer(rt1)
	fst.addRoomTransfer(rt2)
	if fst.roomTransferBySID(1, "dup_sid") != rt1 || fst.roomTransferBySID(2, "dup_sid") != rt2 {
		t.Fatal("roomTransfer map collided across distinct senderUIDs")
	}
}

func TestOrphanPhotoZipCleanupQuotasAndStateEviction(t *testing.T) {
	oldRoomQuota := roomSpoolQuota
	roomSpoolQuota = 32
	t.Cleanup(func() { roomSpoolQuota = oldRoomQuota })

	srv, _, _ := startFileTestServer(t, nil)
	dataDir := srv.Config().ResolveDataDir()

	// Create a crash-orphaned tmp/photos-*.zip file and verify loadOfflineFileOffers sweeps it.
	tmpDir := filepath.Join(dataDir, "tmp")
	if err := os.MkdirAll(tmpDir, 0o700); err != nil {
		t.Fatalf("MkdirAll tmp: %v", err)
	}
	orphanZip := filepath.Join(tmpDir, "photos-crash-orphan.zip")
	if err := os.WriteFile(orphanZip, []byte("stale zip"), 0o600); err != nil {
		t.Fatalf("write orphan zip: %v", err)
	}
	srv.loadOfflineFileOffers()
	if _, err := os.Stat(orphanZip); !os.IsNotExist(err) {
		t.Fatalf("expected crash-orphaned photo zip deleted on startup, stat err=%v", err)
	}

	// Streaming room spool quota rejects reservations exceeding roomSpoolQuota before writing.
	rt1 := &roomTransfer{sid: "s1", senderUID: 1, size: 24}
	rt2 := &roomTransfer{sid: "s2", senderUID: 2, size: 16}
	fst := srv.filesState()
	if !fst.tryReserveRoomSpool(rt1, 24) {
		t.Fatal("first room spool reservation within quota failed")
	}
	if fst.tryReserveRoomSpool(rt2, 16) {
		t.Fatal("second room spool reservation exceeded quota but was allowed")
	}
	fst.releaseRoomSpool(rt1)
	if !fst.tryReserveRoomSpool(rt2, 16) {
		t.Fatal("room spool reservation after release failed")
	}

	// Shutdown removes the server entry from serverFileStates.
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(ctx)
	if _, exists := serverFileStates.Load(srv); exists {
		t.Fatal("serverFileStates entry leaked after Server.Shutdown")
	}
}
