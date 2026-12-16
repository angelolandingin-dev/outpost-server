package server

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

type testClient struct {
	t  *testing.T
	nc net.Conn
	br *bufio.Reader
}

func (tc *testClient) send(s string) {
	tc.t.Helper()
	if _, err := io.WriteString(tc.nc, s); err != nil {
		tc.t.Fatalf("send: %v", err)
	}
}

// readUntil reads bytes one at a time until the accumulated buffer contains
// substr and returns the buffer. Timeouts fail the test.
func (tc *testClient) readUntil(substr string) string {
	tc.t.Helper()
	_ = tc.nc.SetReadDeadline(time.Now().Add(5 * time.Second))
	var sb strings.Builder
	for {
		b, err := tc.br.ReadByte()
		if err != nil {
			tc.t.Fatalf("readUntil(%q) failed after %q: %v", substr, sb.String(), err)
		}
		sb.WriteByte(b)
		if strings.Contains(sb.String(), substr) {
			return sb.String()
		}
	}
}

func (tc *testClient) close() {
	_ = tc.nc.Close()
}

func startTestServer(t *testing.T) (*Server, string, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	t.Cleanup(func() { _ = st.Close() })
	if _, err := st.CreateUser(store.User{Username: "alice", DisplayName: "Alice", GroupName: "Dev", Title: "Engineer"}, "alice-pass"); err != nil {
		t.Fatalf("create alice: %v", err)
	}
	if _, err := st.CreateUser(store.User{Username: "bob", DisplayName: "Bob", GroupName: "Ops"}, "bob-pass"); err != nil {
		t.Fatalf("create bob: %v", err)
	}
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(cfg, st, nil)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.Serve(ctx, ln) }()
	return srv, ln.Addr().String(), st
}

func dialClient(t *testing.T, addr string) *testClient {
	t.Helper()
	nc, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	tc := &testClient{t: t, nc: nc, br: bufio.NewReader(nc)}
	t.Cleanup(tc.close)
	return tc
}

// login performs stream open, SASL PLAIN, stream restart, bind and session.
func (tc *testClient) login(user, pass, resource string) string {
	tc.t.Helper()
	tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	feat := tc.readUntil("</stream:features>")
	if !strings.Contains(feat, "PLAIN") {
		tc.t.Fatalf("pre-auth features missing PLAIN: %q", feat)
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	tc.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	succ := tc.readUntil("</success>")
	if !strings.Contains(succ, "Detail=") {
		tc.t.Fatalf("success missing Detail attribute: %q", succ)
	}
	tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	feat = tc.readUntil("</stream:features>")
	if !strings.Contains(feat, "bind") || !strings.Contains(feat, "session") {
		tc.t.Fatalf("post-auth features missing bind/session: %q", feat)
	}
	tc.send(`<iq type='set' id='bind_1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>` + resource + `</resource></bind></iq>`)
	bind := tc.readUntil("</iq>")
	if !strings.Contains(bind, "sid=") {
		tc.t.Fatalf("bind result missing sid: %q", bind)
	}
	start := strings.Index(bind, "<jid>")
	end := strings.Index(bind, "</jid>")
	if start < 0 || end < 0 {
		tc.t.Fatalf("bind result missing jid: %q", bind)
	}
	jid := bind[start+5 : end]
	tc.send(`<iq type='set' id='sess_1'><session xmlns='urn:ietf:params:xml:ns:xmpp-session'/></iq>`)
	sess := tc.readUntil(`id="sess_1"`)
	if !strings.Contains(sess, `type="result"`) {
		tc.t.Fatalf("unexpected session result: %q", sess)
	}
	// Consume the remainder of the (self-closing) session result.
	_ = tc.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := tc.br.ReadString('>'); err != nil {
		tc.t.Fatalf("session result tail: %v", err)
	}
	return jid
}

func TestLoginRosterPresenceAndMessages(t *testing.T) {
	_, addr, _ := startTestServer(t)

	alice := dialClient(t, addr)
	aliceJID := alice.login("alice", "alice-pass", "om")
	if aliceJID != "1@a/om" {
		t.Fatalf("alice jid = %q, want 1@a/om", aliceJID)
	}
	alice.send(`<iq id='roster_1' type='get' minify='1' syncpersonalmessage='1'><query xmlns='jabber:iq:roster'/></iq>`)
	roster := alice.readUntil("</iq>")
	if !strings.Contains(roster, `jid="2@a"`) || !strings.Contains(roster, `name="Bob"`) {
		t.Fatalf("roster result missing bob: %q", roster)
	}
	if !strings.Contains(roster, "jabber:iq:roster") {
		t.Fatalf("roster result missing query namespace: %q", roster)
	}
	snap := alice.readUntil("</message>")
	if !strings.Contains(snap, `cmd="46"`) || !strings.Contains(snap, "1@a/om^") {
		t.Fatalf("cmd46 snapshot missing self record: %q", snap)
	}
	alice.send(`<presence><priority>5</priority></presence>`)

	// Bob connects, sees Alice in his snapshot, and broadcasts presence to Alice.
	bob := dialClient(t, addr)
	bobJID := bob.login("bob", "bob-pass", "om")
	if bobJID != "2@a/om" {
		t.Fatalf("bob jid = %q", bobJID)
	}
	bob.send(`<iq id='roster_2' type='get'><query xmlns='jabber:iq:roster'/></iq>`)
	_ = bob.readUntil("</iq>")
	bobSnap := bob.readUntil("</message>")
	if !strings.Contains(bobSnap, "1@a/om^") {
		t.Fatalf("bob snapshot missing online alice: %q", bobSnap)
	}
	bob.send(`<presence><priority>5</priority></presence>`)
	alicePresence := alice.readUntil("</presence>")
	if !strings.Contains(alicePresence, "2@a/om") {
		t.Fatalf("alice did not receive bob presence: %q", alicePresence)
	}

	// Alice -> Bob live message.
	alice.send(`<message to='2@a' type='chat' id='m1'><body>hello bob</body></message>`)
	got := bob.readUntil("</message>")
	if !strings.Contains(got, "<body>hello bob</body>") || !strings.Contains(got, `from="1@a/om"`) {
		t.Fatalf("bob did not receive relayed message: %q", got)
	}

	// Ping IQ.
	alice.send(`<iq type='get' id='ping_1' to='a'><ping xmlns='urn:xmpp:ping'/></iq>`)
	pong := alice.readUntil(`id="ping_1"`)
	if !strings.Contains(pong, `type="result"`) {
		t.Fatalf("unexpected ping result: %q", pong)
	}
	_ = alice.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := alice.br.ReadString('>'); err != nil {
		t.Fatalf("ping result tail: %v", err)
	}

	// Bob disconnects; Alice gets unavailable presence.
	bob.close()
	unavail := alice.readUntil(`type="unavailable"`)
	if !strings.Contains(unavail, "2@a/om") {
		t.Fatalf("alice did not receive bob unavailable: %q", unavail)
	}
	_ = alice.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := alice.br.ReadString('>'); err != nil {
		t.Fatalf("unavailable presence tail: %v", err)
	}

	// Offline message to Bob.
	alice.send(`<message to='2@a' type='chat' id='m2'><body>stored for bob</body></message>`)
	time.Sleep(100 * time.Millisecond)

	bob2 := dialClient(t, addr)
	bob2.login("bob", "bob-pass", "om")
	bob2.send(`<presence><priority>5</priority></presence>`)
	off := bob2.readUntil("</message>")
	if !strings.Contains(off, "<body>stored for bob</body>") || !strings.Contains(off, `from="1@a/om"`) {
		t.Fatalf("bob did not receive offline message: %q", off)
	}
}

func TestAuthFailure(t *testing.T) {
	_, addr, _ := startTestServer(t)
	tc := dialClient(t, addr)
	tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	tc.readUntil("</stream:features>")
	cred := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00wrong"))
	tc.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	fail := tc.readUntil("</failure>")
	if !strings.Contains(fail, "not-authorized") {
		t.Fatalf("expected not-authorized, got %q", fail)
	}
}

func TestMultiSessionEcho(t *testing.T) {
	_, addr, _ := startTestServer(t)
	a1 := dialClient(t, addr)
	a1.login("alice", "alice-pass", "om")
	a1.send(`<presence><priority>5</priority></presence>`)
	a2 := dialClient(t, addr)
	a2.login("alice", "alice-pass", "om-phoenix")
	a2.send(`<presence><priority>5</priority></presence>`)
	time.Sleep(150 * time.Millisecond)

	a1.send(fmt.Sprintf(`<message to='2@a' type='chat' id='m3'><body>echo test</body></message>`))
	got := a2.readUntil("</message>")
	if !strings.Contains(got, "<body>echo test</body>") {
		t.Fatalf("second session did not receive own-account echo: %q", got)
	}
}
