package server

import (
	"bufio"
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"os"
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

func (tc *testClient) readUntil(substr string) string {
	tc.t.Helper()
	return tc.readUntilTimeout(substr, 5*time.Second)
}

func (tc *testClient) readUntilTimeout(substr string, d time.Duration) string {
	tc.t.Helper()
	_ = tc.nc.SetReadDeadline(time.Now().Add(d))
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

func (tc *testClient) expectClosed() {
	tc.t.Helper()
	_ = tc.nc.SetReadDeadline(time.Now().Add(3 * time.Second))
	buf := make([]byte, 256)
	for {
		_, err := tc.br.Read(buf)
		if err != nil {
			return
		}
	}
}

func (tc *testClient) close() {
	_ = tc.nc.Close()
}

func startTestServerWithCfg(t *testing.T, mutate func(*config.Config)) (*Server, string, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "test.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if _, err := st.CreateUser(store.User{
		Username:        "alice",
		DisplayName:     "Alice",
		GroupName:       "Dev",
		Gender:          "F",
		Email:           "alice@example.com",
		Phone:           "555-0100",
		Title:           "Engineer",
		PhotoKey:        "pk-alice",
		PersonalMessage: "ready to code",
	}, "alice-pass"); err != nil {
		t.Fatalf("create alice: %v", err)
	}
	if _, err := st.CreateUser(store.User{
		Username:    "bob",
		DisplayName: "Bob",
		GroupName:   "Ops",
		Email:       "bob@example.com",
		Phone:       "555-0101",
		Gender:      "M",
	}, "bob-pass"); err != nil {
		t.Fatalf("create bob: %v", err)
	}
	cfg := config.Default()
	cfg.Listen = "127.0.0.1:0"
	cfg.DataDir = dir
	if mutate != nil {
		mutate(&cfg)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := New(cfg, st, nil)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { _ = srv.Serve(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
		_ = st.Close()
	})
	return srv, ln.Addr().String(), st
}

func startTestServer(t *testing.T) (*Server, string, *store.Store) {
	t.Helper()
	return startTestServerWithCfg(t, nil)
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

// loginWithDetail performs stream open, SASL PLAIN, stream restart, bind and session.
func (tc *testClient) loginWithDetail(user, pass, resource string) (jid, detail string) {
	tc.t.Helper()
	tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	feat := tc.readUntil("</stream:features>")
	if !strings.Contains(feat, "PLAIN") {
		tc.t.Fatalf("pre-auth features missing PLAIN: %q", feat)
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	tc.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	succ := tc.readUntil("</success>")
	detailAttr := extractAttrValue(succ, `Detail="`)
	if detailAttr == "" {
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
	jid = bind[start+5 : end]
	tc.send(`<iq type='set' id='sess_1'><session xmlns='urn:ietf:params:xml:ns:xmpp-session'/></iq>`)
	sess := tc.readUntil(`id="sess_1"`)
	if !strings.Contains(sess, `type="result"`) {
		tc.t.Fatalf("unexpected session result: %q", sess)
	}
	_ = tc.nc.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := tc.br.ReadString('>'); err != nil {
		tc.t.Fatalf("session result tail: %v", err)
	}
	return jid, detailAttr
}

func (tc *testClient) login(user, pass, resource string) string {
	tc.t.Helper()
	jid, _ := tc.loginWithDetail(user, pass, resource)
	return jid
}

func extractAttrValue(xmlStr, prefix string) string {
	idx := strings.Index(xmlStr, prefix)
	if idx < 0 {
		return ""
	}
	rest := xmlStr[idx+len(prefix):]
	end := strings.IndexByte(rest, '"')
	if end < 0 {
		return ""
	}
	return rest[:end]
}

func TestLoginRosterPresenceAndMessages(t *testing.T) {
	_, addr, st := startTestServer(t)

	// Create an inactive user that must NOT appear in roster.
	inactiveID, err := st.CreateUser(store.User{Username: "ghost", DisplayName: "Ghost"}, "ghost-pass")
	if err != nil {
		t.Fatalf("create ghost: %v", err)
	}
	if err := st.SetUserActive(inactiveID, false); err != nil {
		t.Fatalf("deactivate ghost: %v", err)
	}

	alice := dialClient(t, addr)
	aliceJID, detail := alice.loginWithDetail("alice", "alice-pass", "om")
	if aliceJID != "1@a/om" {
		t.Fatalf("alice jid = %q, want 1@a/om", aliceJID)
	}
	fields := strings.Split(detail, "^")
	if len(fields) != 65 {
		t.Fatalf("Detail fields = %d, want 65: %q", len(fields), detail)
	}
	if fields[3] != "alice" || fields[4] != "Alice" || fields[26] != "3.0.16.0" || fields[47] != "1" || fields[50] != "Engineer" || fields[55] != "1" || fields[64] != "pk-alice" {
		t.Fatalf("unexpected Detail field values: f3=%q f4=%q f26=%q f47=%q f50=%q f55=%q f64=%q",
			fields[3], fields[4], fields[26], fields[47], fields[50], fields[55], fields[64])
	}

	alice.send(`<iq id='roster_1' type='get' minify='1' syncpersonalmessage='1'><query xmlns='jabber:iq:roster'/></iq>`)
	roster := alice.readUntil("</iq>")
	if !strings.Contains(roster, `fullrefresh="1"`) || !strings.Contains(roster, `userupdateddate="`) {
		t.Fatalf("roster missing fullrefresh/dates: %q", roster)
	}
	if !strings.Contains(roster, `jid="2@a/om"`) || !strings.Contains(roster, `name="Bob"`) || !strings.Contains(roster, `<group>Ops</group>`) {
		t.Fatalf("roster result missing bob shape: %q", roster)
	}
	if strings.Contains(roster, "Ghost") {
		t.Fatalf("inactive user leaked into roster: %q", roster)
	}
	snap := alice.readUntil("</message>")
	if !strings.Contains(snap, `cmd="46"`) || !strings.Contains(snap, "1@a/om^") {
		t.Fatalf("cmd46 snapshot missing self record: %q", snap)
	}
	if strings.Contains(snap, "|</body>") {
		t.Fatalf("cmd46 snapshot must not have trailing pipe: %q", snap)
	}

	// Initial presence without <status> falls back to DB PersonalMessage ("ready to code").
	alice.send(`<presence><priority>5</priority></presence>`)

	bob := dialClient(t, addr)
	bobJID := bob.login("bob", "bob-pass", "om")
	if bobJID != "2@a/om" {
		t.Fatalf("bob jid = %q", bobJID)
	}
	bob.send(`<iq id='roster_2' type='get'><query xmlns='jabber:iq:roster'/></iq>`)
	_ = bob.readUntil("</iq>")
	bobSnap := bob.readUntil("</message>")
	if !strings.Contains(bobSnap, "1@a/om^^ready to code^pk-alice") {
		t.Fatalf("bob snapshot missing alice with DB personal message and photo key: %q", bobSnap)
	}
	bob.send(`<presence><priority>5</priority></presence>`)
	alicePresence := alice.readUntil("</presence>")
	if !strings.Contains(alicePresence, "2@a/om") {
		t.Fatalf("alice did not receive bob presence: %q", alicePresence)
	}

	// Alice -> Bob live message + <serverdelivered/> receipt back to Alice.
	alice.send(`<message to='2@a' type='chat' id='m1'><body>hello bob</body></message>`)
	rcpt := alice.readUntil("</message>")
	if !strings.Contains(rcpt, "<serverdelivered/>") || !strings.Contains(rcpt, "<id>m1</id>") || !strings.Contains(rcpt, `from="2@a"`) {
		t.Fatalf("alice did not receive serverdelivered receipt: %q", rcpt)
	}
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

	// Ephemeral typing + delivery receipt while Bob is offline must NOT be queued;
	// real chat message IS queued (we sync deterministically via serverdelivered + ping).
	alice.send(`<message to='2@a' type='chat'/>`)
	alice.send(`<message to='2@a' type='chat'><x xmlns='jabber:x:event'><delivered/><id>m1</id></x></message>`)
	alice.send(`<message to='2@a' type='chat' id='m2'><body>stored for bob</body></message>`)
	rcpt2 := alice.readUntil("</message>")
	if !strings.Contains(rcpt2, "<id>m2</id>") {
		t.Fatalf("missing serverdelivered for m2: %q", rcpt2)
	}
	// Ping after m2 guarantees handleMessage finished queueing m2 before bob2 connects.
	alice.send(`<iq type='get' id='sync_1'><ping xmlns='urn:xmpp:ping'/></iq>`)
	_ = alice.readUntil(`id="sync_1"`)
	_, _ = alice.br.ReadString('>')

	bob2 := dialClient(t, addr)
	bob2.login("bob", "bob-pass", "om")
	bob2.send(`<presence><priority>5</priority></presence>`)
	off := bob2.readUntil("</message>")
	if !strings.Contains(off, "<body>stored for bob</body>") || !strings.Contains(off, `dt="`) || !strings.Contains(off, `urn:xmpp:delay`) {
		t.Fatalf("bob did not receive stamped offline message: %q", off)
	}
	// Verify queue was durably drained after delivery.
	bob2.send(`<iq type='get' id='sync_2'><ping xmlns='urn:xmpp:ping'/></iq>`)
	_ = bob2.readUntil(`id="sync_2"`)
	_, _ = bob2.br.ReadString('>')
	rem, err := st.ListOffline(2)
	if err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 remaining offline messages after replay, got %d (err=%v)", len(rem), err)
	}
}

func TestSTARTTLSUpgradeAndTLSPolicy(t *testing.T) {
	srv, addr, _ := startTestServerWithCfg(t, func(cfg *config.Config) {
		cfg.RequireTLS = true
	})

	// Auto-generated cert and key should exist in DataDir.
	if _, err := os.Stat(filepath.Join(srv.Config().ResolveDataDir(), "tls.crt")); err != nil {
		t.Fatalf("tls.crt not created: %v", err)
	}
	if _, err := os.Stat(filepath.Join(srv.Config().ResolveDataDir(), "tls.key")); err != nil {
		t.Fatalf("tls.key not created: %v", err)
	}

	// Plaintext auth must be rejected when RequireTLS=true and mechanisms hidden pre-TLS.
	plain := dialClient(t, addr)
	plain.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	feat := plain.readUntil("</stream:features>")
	if !strings.Contains(feat, "urn:ietf:params:xml:ns:xmpp-tls") {
		t.Fatalf("features missing starttls: %q", feat)
	}
	if strings.Contains(feat, "PLAIN") {
		t.Fatalf("mechanisms must be hidden before STARTTLS when RequireTLS=true: %q", feat)
	}
	cred := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00alice-pass"))
	plain.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	fail := plain.readUntil("</failure>")
	if !strings.Contains(fail, "TLS") {
		t.Fatalf("expected TLS failure, got %q", fail)
	}
	plain.expectClosed()

	// Full STARTTLS upgrade flow succeeds.
	tc := dialClient(t, addr)
	tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = tc.readUntil("</stream:features>")
	tc.send(`<starttls xmlns='urn:ietf:params:xml:ns:xmpp-tls'/>`)
	proceed := tc.readUntil("/>")
	if !strings.Contains(proceed, "<proceed") || !strings.Contains(proceed, nsTLS) {
		t.Fatalf("expected proceed, got %q", proceed)
	}
	tlsConn := tls.Client(tc.nc, &tls.Config{InsecureSkipVerify: true})
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("TLS handshake failed: %v", err)
	}
	tc.nc = tlsConn
	tc.br = bufio.NewReader(tlsConn)

	jid := tc.login("alice", "alice-pass", "om")
	if jid != "1@a/om" {
		t.Fatalf("post-STARTTLS jid = %q, want 1@a/om", jid)
	}
}

func TestBinaryTLSClientHelloRejectedOnPlaintextPort(t *testing.T) {
	_, addr, _ := startTestServer(t)
	tc := dialClient(t, addr)
	_, _ = tc.nc.Write([]byte{0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05})
	tc.expectClosed()
}

func TestSASLPlainExtraNULFieldsAndAttemptLimit(t *testing.T) {
	_, addr, _ := startTestServer(t)

	// Extra NUL-delimited fields (\0\0deviceID) must not corrupt password verification.
	tc := dialClient(t, addr)
	tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = tc.readUntil("</stream:features>")
	cred := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00alice-pass\x00\x00dev-xyz"))
	tc.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	succ := tc.readUntil("</success>")
	detail := extractAttrValue(succ, `Detail="`)
	fields := strings.Split(detail, "^")
	if len(fields) != 65 || fields[48] != "dev-xyz" {
		t.Fatalf("expected 65 fields with deviceID dev-xyz, got len=%d f48=%q", len(fields), fields[48])
	}

	// 5 failed auth attempts disconnect the client.
	bad := dialClient(t, addr)
	bad.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = bad.readUntil("</stream:features>")
	badCred := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00wrong"))
	for i := 0; i < maxAuthAttempts; i++ {
		bad.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + badCred + `</auth>`)
		fail := bad.readUntil("</failure>")
		if !strings.Contains(fail, "not-authorized") {
			t.Fatalf("attempt %d: expected not-authorized, got %q", i+1, fail)
		}
	}
	bad.expectClosed()
}

func TestDuplicateResourceConflictRebindAndRemoteLogout(t *testing.T) {
	_, addr, _ := startTestServer(t)

	a1 := dialClient(t, addr)
	a1.login("alice", "alice-pass", "om")

	// Re-bind on already-bound connection is rejected with not-allowed.
	a1.send(`<iq type='set' id='rebind_1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>om2</resource></bind></iq>`)
	rebind := a1.readUntil("</iq>")
	if !strings.Contains(rebind, `type="error"`) || !strings.Contains(rebind, "not-allowed") {
		t.Fatalf("expected not-allowed on rebind, got %q", rebind)
	}

	// Second connection binding same resource "om" gets <conflict/>.
	a2 := dialClient(t, addr)
	a2.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = a2.readUntil("</stream:features>")
	cred := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00alice-pass"))
	a2.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	_ = a2.readUntil("</success>")
	a2.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = a2.readUntil("</stream:features>")
	a2.send(`<iq type='set' id='bind_conflict'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>om</resource></bind></iq>`)
	conf := a2.readUntil("</iq>")
	if !strings.Contains(conf, `type="error"`) || !strings.Contains(conf, "<conflict") {
		t.Fatalf("expected conflict error, got %q", conf)
	}

	// Case-sensitive resource "OM" is allowed.
	a2.send(`<iq type='set' id='bind_upper'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>OM</resource></bind></iq>`)
	upper := a2.readUntil("</iq>")
	if !strings.Contains(upper, "<jid>1@a/OM</jid>") {
		t.Fatalf("expected 1@a/OM bind, got %q", upper)
	}

	// remotelogout="1" evicts older sessions and binds "om".
	a3 := dialClient(t, addr)
	a3.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = a3.readUntil("</stream:features>")
	a3.send(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>` + cred + `</auth>`)
	_ = a3.readUntil("</success>")
	a3.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = a3.readUntil("</stream:features>")
	a3.send(`<iq type='set' id='bind_evict' remotelogout='1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>om</resource></bind></iq>`)
	evictRes := a3.readUntil("</iq>")
	if !strings.Contains(evictRes, "<jid>1@a/om</jid>") {
		t.Fatalf("expected remotelogout bind result, got %q", evictRes)
	}
	a1.expectClosed()
	a2.expectClosed()
}

func TestDelimiterInjectionAndDuplicateAttrSpoofing(t *testing.T) {
	_, addr, st := startTestServer(t)
	if _, err := st.CreateUser(store.User{
		Username:        "carol",
		DisplayName:     "Ca^rol|X",
		GroupName:       "G^1|2",
		Email:           "c^a|b@example.com",
		Title:           "Lead^Eng|Sr",
		PersonalMessage: "hi^there|all",
	}, "carol-pass"); err != nil {
		t.Fatalf("create carol: %v", err)
	}

	carol := dialClient(t, addr)
	_, detail := carol.loginWithDetail("carol", "carol-pass", "om")
	fields := strings.Split(detail, "^")
	if len(fields) != 65 {
		t.Fatalf("injected delimiters broke Detail field count: got %d (%q)", len(fields), detail)
	}
	if strings.Contains(detail, "|") {
		t.Fatalf("unescaped pipe in Detail: %q", detail)
	}

	// Send invalid <show> containing delimiters; must be normalized to "".
	carol.send(`<presence><show>away^bad|show</show></presence>`)
	carol.send(`<iq id='r1' type='get'><query xmlns='jabber:iq:roster'/></iq>`)
	_ = carol.readUntil("</iq>")
	snap := carol.readUntil("</message>")
	bodyStart := strings.Index(snap, "<body>") + 6
	bodyEnd := strings.Index(snap, "</body>")
	rec := snap[bodyStart:bodyEnd]
	parts := strings.Split(rec, "^")
	if len(parts) != 4 || parts[1] != "" {
		t.Fatalf("cmd46 record corrupted: %q (parts=%v)", rec, parts)
	}

	// Duplicate attribute spoofing disconnects the sender.
	carol.send(`<message from='2@a' FROM='1@a' to='2@a' type='chat'><body>spoof</body></message>`)
	carol.expectClosed()
}

func TestInvisiblePresenceAndMultiSessionDisconnect(t *testing.T) {
	_, addr, _ := startTestServer(t)

	alice := dialClient(t, addr)
	alice.login("alice", "alice-pass", "om")
	alice.send(`<presence><priority>5</priority></presence>`)

	// Bob connects with two sessions; session 1 goes invisible.
	b1 := dialClient(t, addr)
	b1.login("bob", "bob-pass", "om")
	b2 := dialClient(t, addr)
	b2.login("bob", "bob-pass", "om-phoenix")
	b1.send(`<presence type='invisible'/>`)

	// b2 receives invisible echo from b1.
	echo := b2.readUntil(`type="invisible"`)
	if !strings.Contains(echo, `from="2@a/om"`) {
		t.Fatalf("b2 did not receive invisible echo: %q", echo)
	}
	_, _ = b2.br.ReadString('>')

	// Alice requests roster snapshot: invisible Bob must NOT appear online.
	alice.send(`<iq id='r_inv' type='get'><query xmlns='jabber:iq:roster'/></iq>`)
	_ = alice.readUntil("</iq>")
	snap := alice.readUntil("</message>")
	if strings.Contains(snap, "2@a/") {
		t.Fatalf("invisible bob appeared in cmd46 snapshot: %q", snap)
	}

	// Alice can still send a live DM to invisible Bob.
	alice.send(`<message to='2@a' type='chat' id='inv_m1'><body>ping invisible</body></message>`)
	_ = alice.readUntil("</message>") // serverdelivered
	got := b1.readUntil("</message>")
	if !strings.Contains(got, "<body>ping invisible</body>") {
		t.Fatalf("invisible bob did not receive live DM: %q", got)
	}

	// Now both Bob sessions go available; closing b1 must NOT broadcast unavailable to Alice.
	b1.send(`<presence><priority>5</priority></presence>`)
	_ = alice.readUntil("</presence>")
	b2.send(`<presence><priority>5</priority></presence>`)
	_ = alice.readUntil("</presence>")

	b1.close()
	// Verify via ping that Alice has NOT received unavailable while b2 is still online.
	alice.send(`<iq type='get' id='still_up'><ping xmlns='urn:xmpp:ping'/></iq>`)
	pong := alice.readUntil(`id="still_up"`)
	if strings.Contains(pong, `type="unavailable"`) {
		t.Fatalf("alice received premature unavailable while b2 still online: %q", pong)
	}
	_, _ = alice.br.ReadString('>')

	// Closing b2 (final session) DOES broadcast unavailable to Alice.
	b2.close()
	unavail := alice.readUntil(`type="unavailable"`)
	if !strings.Contains(unavail, "2@a/om-phoenix") {
		t.Fatalf("expected unavailable from final bob session, got %q", unavail)
	}
}

func TestMultiSessionEchoPreservesToAndEventSessionID(t *testing.T) {
	_, addr, _ := startTestServer(t)

	a1 := dialClient(t, addr)
	a1.login("alice", "alice-pass", "om")
	a1.send(`<presence><priority>5</priority></presence>`)

	a2 := dialClient(t, addr)
	a2.login("alice", "alice-pass", "om-phoenix")
	a2.send(`<presence><priority>5</priority></presence>`)
	// Deterministic sync: a1 receives a2's presence echo.
	_ = a1.readUntil("</presence>")

	// DM echo must preserve original recipient to="2@a".
	a1.send(`<message to='2@a' type='chat' id='m3'><body>echo test</body></message>`)
	_ = a1.readUntil("</message>") // serverdelivered
	got := a2.readUntil("</message>")
	if !strings.Contains(got, "<body>echo test</body>") || !strings.Contains(got, `to="2@a"`) {
		t.Fatalf("second session echo did not preserve original to=2@a: %q", got)
	}

	// Displayed/reacted event echoes with sessionid and original to="2@a".
	a1.send(`<message to='2@a' type='chat'><x xmlns='jabber:x:event'><displayed/><id>m3</id></x></message>`)
	evEcho := a2.readUntil("</message>")
	if !strings.Contains(evEcho, "<displayed/>") || !strings.Contains(evEcho, `sessionid="`) || !strings.Contains(evEcho, `to="2@a"`) {
		t.Fatalf("displayed echo missing sessionid or original to: %q", evEcho)
	}

	// Wrong-domain message must not be routed or echoed.
	a1.send(`<message to='2@evil' type='chat' id='bad_dom'><body>drop me</body></message>`)
	a1.send(`<iq type='get' id='dom_sync'><ping xmlns='urn:xmpp:ping'/></iq>`)
	syncResp := a1.readUntil(`id="dom_sync"`)
	if strings.Contains(syncResp, "bad_dom") {
		t.Fatalf("wrong-domain message got serverdelivered receipt: %q", syncResp)
	}
}

func TestVCardExclusionFilterPhotoAndUnhandledIQ(t *testing.T) {
	srv, addr, _ := startTestServer(t)

	alice := dialClient(t, addr)
	alice.login("alice", "alice-pass", "om")
	alice.send(`<presence><priority>5</priority></presence>`)

	bob := dialClient(t, addr)
	bob.login("bob", "bob-pass", "om")
	bob.send(`<presence><priority>5</priority></presence>`)
	_ = alice.readUntil("</presence>")

	// vCard GET with <filter> excluding EMAIL and MOBILE_PHONE.
	bob.send(`<iq type='get' id='vc_1' to='1@a'><vCard xmlns='vcard-temp'><filter xmlns='vcard-temp-filter'><EMAIL/><MOBILE_PHONE/></filter></vCard></iq>`)
	vc := bob.readUntil("</iq>")
	if strings.Contains(vc, "<EMAIL>") || strings.Contains(vc, "<MOBILE_PHONE>") {
		t.Fatalf("excluded fields returned in vCard: %q", vc)
	}
	if !strings.Contains(vc, "<NICKNAME>Alice</NICKNAME>") ||
		!strings.Contains(vc, "<GENDER>F</GENDER>") ||
		!strings.Contains(vc, "<USERNAME>alice</USERNAME>") ||
		!strings.Contains(vc, "<USERSTATUS>Online</USERSTATUS>") ||
		!strings.Contains(vc, "<PHOTOKEY>pk-alice</PHOTOKEY>") {
		t.Fatalf("vCard missing expected fields: %q", vc)
	}

	// vCard SET with <PHOTO> persists PHOTO/PHOTOKEY and broadcasts profile update to Bob.
	alice.send(`<iq type='set' id='vc_set'><vCard xmlns='vcard-temp'><PHOTO>aGVsbG8=</PHOTO></vCard></iq>`)
	setRes := alice.readUntil(`id="vc_set"`)
	if !strings.Contains(setRes, `type="result"`) {
		t.Fatalf("vCard set failed: %q", setRes)
	}
	_, _ = alice.br.ReadString('>')

	profUpd := bob.readUntil("</presence>")
	if !strings.Contains(profUpd, `profile="1"`) || !strings.Contains(profUpd, "vcard-temp:x:update") || !strings.Contains(profUpd, "<photo>") {
		t.Fatalf("bob did not receive profile photo update broadcast: %q", profUpd)
	}

	// Subsequent vCard GET returns persisted <PHOTO>.
	bob.send(`<iq type='get' id='vc_2' to='1@a'><vCard xmlns='vcard-temp'/></iq>`)
	vc2 := bob.readUntil("</iq>")
	if !strings.Contains(vc2, "<PHOTO>aGVsbG8=</PHOTO>") {
		t.Fatalf("vCard missing persisted PHOTO: %q", vc2)
	}

	// Oversized vCard <PHOTO> exceeding MaxPhotoBytes must be rejected with not-allowed.
	srv.cfg.MaxPhotoBytes = 8
	oversized := base64.StdEncoding.EncodeToString(make([]byte, 32))
	alice.send(fmt.Sprintf(`<iq type='set' id='vc_big'><vCard xmlns='vcard-temp'><PHOTO>%s</PHOTO></vCard></iq>`, oversized))
	bigErr := alice.readUntil("</iq>")
	if !strings.Contains(bigErr, `id="vc_big"`) || !strings.Contains(bigErr, `type="error"`) || !strings.Contains(bigErr, "not-allowed") {
		t.Fatalf("oversized vCard PHOTO was not rejected: %q", bigErr)
	}

	// Unhandled IQs (<si>, muc#admin, unknown) must return service-unavailable error.
	for _, iq := range []string{
		`<iq type='set' id='u_si' to='2@a'><si xmlns='http://jabber.org/protocol/si' id='s1'/></iq>`,
		`<iq type='set' id='u_admin' to='r@conference.a'><query xmlns='http://jabber.org/protocol/muc#admin'/></iq>`,
		`<iq type='get' id='u_unk'><query xmlns='urn:unknown:test'/></iq>`,
	} {
		alice.send(iq)
		errResp := alice.readUntil("</iq>")
		if !strings.Contains(errResp, `type="error"`) || !strings.Contains(errResp, "service-unavailable") {
			t.Fatalf("expected service-unavailable for %s, got %q", iq, errResp)
		}
	}
}

func TestSlowReaderDroppedWithoutStallingPeer(t *testing.T) {
	srv, addr, st := startTestServer(t)
	srv.writeTimeout = 500 * time.Millisecond

	alice := dialClient(t, addr)
	alice.login("alice", "alice-pass", "om")
	alice.send(`<presence><priority>5</priority></presence>`)

	// Bob logs in and becomes ready, then stops reading completely.
	bob := dialClient(t, addr)
	bob.login("bob", "bob-pass", "om")
	bob.send(`<presence><priority>5</priority></presence>`)
	_ = alice.readUntil("</presence>")
	if tc, ok := bob.nc.(*net.TCPConn); ok {
		_ = tc.SetReadBuffer(4096)
	}

	// Send large messages exceeding Bob's TCP buffer (including Linux loopback) + 256-slot outbound queue.
	payload := strings.Repeat("Z", 32768)
	for i := 0; i < 450; i++ {
		alice.send(fmt.Sprintf(`<message to='2@a' type='chat' id='flood_%d'><body>%s</body></message>`, i, payload))
	}
	// Alice's connection must remain responsive and answer ping promptly.
	alice.send(`<iq type='get' id='after_flood'><ping xmlns='urn:xmpp:ping'/></iq>`)
	pong := alice.readUntilTimeout(`id="after_flood"`, 30*time.Second)
	if !strings.Contains(pong, `type="result"`) {
		t.Fatalf("alice stalled or failed after slow-reader flood: %q", pong)
	}

	// At least some messages after Bob's drop should have fallen back to offline store.
	off, err := st.ListOffline(2)
	if err != nil {
		t.Fatalf("ListOffline: %v", err)
	}
	if len(off) == 0 {
		t.Fatalf("expected undelivered messages to fall back to offline store after slow reader drop")
	}
}

func TestGracefulShutdownClosesActiveConns(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "shut.db"))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	defer st.Close()
	if _, err := st.CreateUser(store.User{Username: "alice"}, "alice-pass"); err != nil {
		t.Fatalf("create alice: %v", err)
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
	defer cancel()
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ctx, ln) }()

	tc := dialClient(t, ln.Addr().String())
	tc.login("alice", "alice-pass", "om")

	shutCtx, shutCancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer shutCancel()
	if err := srv.Shutdown(shutCtx); err != nil {
		t.Fatalf("Shutdown: %v", err)
	}
	tc.expectClosed()
	if err := <-serveDone; err != nil {
		t.Fatalf("Serve returned error after Shutdown: %v", err)
	}
}

func TestConnectionCapsGlobalAndPerIP(t *testing.T) {
	srv, addr, _ := startTestServer(t)
	srv.mu.Lock()
	srv.maxConns = 4
	srv.maxConnsPerIP = 2
	srv.mu.Unlock()

	c1 := dialClient(t, addr)
	c1.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = c1.readUntil("</stream:features>")

	c2 := dialClient(t, addr)
	c2.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = c2.readUntil("</stream:features>")

	// 3rd connection from same loopback IP exceeds per-IP cap (2) and is closed.
	c3 := dialClient(t, addr)
	c3.expectClosed()

	// Closing one active connection frees a per-IP slot.
	c1.close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		srv.mu.Lock()
		n := len(srv.allActive)
		srv.mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	c4 := dialClient(t, addr)
	c4.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	_ = c4.readUntil("</stream:features>")

	// Now test global cap (set to 2 while per-IP is generous).
	srv.mu.Lock()
	srv.maxConns = 2
	srv.maxConnsPerIP = 10
	srv.mu.Unlock()

	c5 := dialClient(t, addr)
	c5.expectClosed()
}

func TestPreAuthAndIdleReadDeadlines(t *testing.T) {
	// Unauthenticated peer is disconnected after preAuthTimeout.
	srv1, addr1, _ := startTestServer(t)
	srv1.mu.Lock()
	srv1.preAuthTimeout = 150 * time.Millisecond
	srv1.mu.Unlock()
	unauthed := dialClient(t, addr1)
	unauthed.expectClosed()

	// Authenticated peer stays alive while sending traffic, then closes when idle.
	srv2, addr2, _ := startTestServer(t)
	srv2.mu.Lock()
	srv2.preAuthTimeout = 5 * time.Second
	srv2.idleTimeout = 200 * time.Millisecond
	srv2.mu.Unlock()
	tc := dialClient(t, addr2)
	tc.login("alice", "alice-pass", "om")
	for i := 0; i < 3; i++ {
		time.Sleep(80 * time.Millisecond)
		tc.send(fmt.Sprintf(`<iq type='get' id='keep_%d'><ping xmlns='urn:xmpp:ping'/></iq>`, i))
		_ = tc.readUntil(fmt.Sprintf(`id="keep_%d"`, i))
		_, _ = tc.br.ReadString('>')
	}
	// Stop sending traffic; idle timeout closes the connection.
	tc.expectClosed()
}

func TestXMPPAuthRateLimiter(t *testing.T) {
	srv, addr, _ := startTestServer(t)
	srv.mu.Lock()
	srv.authLimiter = newAuthRateLimiter(3, 2, time.Minute, 64)
	srv.mu.Unlock()

	badAlice := base64.StdEncoding.EncodeToString([]byte("\x00alice\x00wrong"))
	badBob := base64.StdEncoding.EncodeToString([]byte("\x00bob\x00wrong"))

	tryAuth := func(payload string) string {
		tc := dialClient(t, addr)
		tc.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
		_ = tc.readUntil("</stream:features>")
		tc.send(fmt.Sprintf(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>`, payload))
		return tc.readUntil("</failure>")
	}

	// First 2 failures for alice -> not-authorized (hits account limit = 2).
	for i := 0; i < 2; i++ {
		if resp := tryAuth(badAlice); !strings.Contains(resp, "not-authorized") {
			t.Fatalf("alice attempt %d = %q, want not-authorized", i+1, resp)
		}
	}
	// 3rd attempt for alice -> temporary-auth-failure (rate-limited before PBKDF2).
	if resp := tryAuth(badAlice); !strings.Contains(resp, "temporary-auth-failure") {
		t.Fatalf("alice 3rd attempt = %q, want temporary-auth-failure", resp)
	}

	// 1 failure for bob pushes IP failures to 3 (hits per-IP limit = 3).
	if resp := tryAuth(badBob); !strings.Contains(resp, "not-authorized") {
		t.Fatalf("bob 1st attempt = %q, want not-authorized", resp)
	}
	// Next attempt from same IP for any user is rate-limited at IP level.
	if resp := tryAuth(badBob); !strings.Contains(resp, "temporary-auth-failure") {
		t.Fatalf("bob 2nd attempt (IP capped) = %q, want temporary-auth-failure", resp)
	}
}
