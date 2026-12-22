package server

import (
	"encoding/base64"
	"fmt"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

func parsePhase2IQ(raw, id string) (*xmlstream.Node, error) {
	r := xmlstream.NewReader(strings.NewReader(raw))
	for {
		tok, err := r.Next()
		if err != nil {
			return nil, err
		}
		if tok.Kind == xmlstream.KindStanza && tok.Stanza != nil && tok.Stanza.Local == "iq" && tok.Stanza.Get("id") == id {
			return tok.Stanza, nil
		}
	}
}

func TestPhase2MultiReactionsPerUser(t *testing.T) {
	_, addr, st := startTestServer(t)
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	histPresence(t, alice)
	histPresence(t, bob)
	histDrain(t, alice)
	histDrain(t, bob)

	histSendDrain(t, alice, `<message to='2@a' type='chat' id='mr1'><body>multi react me</body></message>`)
	histDrain(t, bob)

	// Bob adds two distinct emojis to the same message.
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm='👍'><x xmlns='jabber:x:event'><reacted/><id>mr1</id></x></message>`)
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm='🔥'><x xmlns='jabber:x:event'><reacted/><id>mr1</id></x></message>`)
	histSendDrain(t, alice, `<message to='2@a' from='1@a/om' type='chat' rm='🎉'><x xmlns='jabber:x:event'><reacted/><id>mr1</id></x></message>`)

	row, err := st.FindMessage("dm", "1:2", "mr1")
	if err != nil || row == nil {
		t.Fatalf("FindMessage mr1: %v", err)
	}
	want := `[{"user":"Bob","uid":2,"emoji":"👍"},{"user":"Bob","uid":2,"emoji":"🔥"},{"user":"Alice","uid":1,"emoji":"🎉"}]`
	if row.ReactionsJSON != want {
		t.Fatalf("ReactionsJSON after multi-add = %q, want %q", row.ReactionsJSON, want)
	}

	// Bob toggles off only 👍; 🔥 and Alice's 🎉 remain.
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm='👍'><x xmlns='jabber:x:event'><reacted/><id>mr1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "mr1")
	want = `[{"user":"Bob","uid":2,"emoji":"🔥"},{"user":"Alice","uid":1,"emoji":"🎉"}]`
	if row.ReactionsJSON != want {
		t.Fatalf("ReactionsJSON after single toggle-off = %q, want %q", row.ReactionsJSON, want)
	}

	// Bob adds ❤️ then sends empty rm='' to clear all of Bob's reactions.
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm='❤'><x xmlns='jabber:x:event'><reacted/><id>mr1</id></x></message>`)
	histSendDrain(t, bob, `<message to='1@a' from='2@a/om' type='chat' rm=''><x xmlns='jabber:x:event'><reacted/><id>mr1</id></x></message>`)
	row, _ = st.FindMessage("dm", "1:2", "mr1")
	want = `[{"user":"Alice","uid":1,"emoji":"🎉"}]`
	if row.ReactionsJSON != want {
		t.Fatalf("ReactionsJSON after explicit clear = %q, want %q", row.ReactionsJSON, want)
	}
}

func TestPhase2SearchIQAndIsolation(t *testing.T) {
	_, addr, st := startTestServer(t)
	if _, err := st.CreateUser(store.User{Username: "carol", DisplayName: "Carol"}, "carol-pass"); err != nil {
		t.Fatalf("CreateUser carol: %v", err)
	}

	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	bob := histLogin(t, addr, "bob", "bob-pass", "om")
	carol := histLogin(t, addr, "carol", "carol-pass", "om")
	histPresence(t, alice)
	histPresence(t, bob)
	histPresence(t, carol)
	histDrain(t, alice)
	histDrain(t, bob)
	histDrain(t, carol)

	// Alice <-> Bob DM with special XML characters and link.
	histSendDrain(t, alice, `<message to='2@a' type='chat' id='s1'><body>Q4 &lt;plan&gt; &amp; https://example.org/q4</body></message>`)
	// Bob -> Alice file message.
	histSendDrain(t, bob, `<message to='1@a' type='chat' id='s2' file='1' filename='report.pdf'><body>Attached Q4 report</body></message>`)
	// Bob <-> Carol private DM (Alice MUST NOT see this).
	histSendDrain(t, bob, `<message to='3@a' type='chat' id='s3'><body>Q4 secret for carol only</body></message>`)
	histDrain(t, alice)
	histDrain(t, bob)
	histDrain(t, carol)

	// Alice searches for "Q4": sees s1 and s2, NOT s3.
	out := histSendDrain(t, alice, `<iq type='get' id='srch1'><query xmlns='outpost:search' q='Q4'/></iq>`)
	if !strings.Contains(out, `type="result"`) || !strings.Contains(out, `id="srch1"`) {
		t.Fatalf("expected result IQ, got %q", out)
	}
	if !strings.Contains(out, `mid="s1"`) || !strings.Contains(out, `mid="s2"`) {
		t.Fatalf("expected s1 and s2 in search result, got %q", out)
	}
	if strings.Contains(out, `mid="s3"`) || strings.Contains(out, "secret for carol") {
		t.Fatalf("isolation breach: alice saw bob<->carol DM: %q", out)
	}
	if !strings.Contains(out, `file_name="report.pdf"`) || !strings.Contains(out, `is_file="1"`) {
		t.Fatalf("expected file_name and is_file attributes, got %q", out)
	}

	// Verify XML parses cleanly with escaped body.
	node, err := parsePhase2IQ(out, "srch1")
	if err != nil {
		t.Fatalf("parsePhase2IQ search result: %v\nraw=%s", err, out)
	}
	q := node.Child("query")
	if q == nil || len(q.Children) != 2 {
		t.Fatalf("expected 2 items in query, got %+v", q)
	}

	// Filter has_link=1 returns only s1.
	linkOut := histSendDrain(t, alice, `<iq type='get' id='srch2'><query xmlns='outpost:search' q='Q4' has_link='1'/></iq>`)
	if !strings.Contains(linkOut, `mid="s1"`) || strings.Contains(linkOut, `mid="s2"`) {
		t.Fatalf("has_link filter unexpected: %q", linkOut)
	}

	// Filter has_file=1 returns only s2.
	fileOut := histSendDrain(t, alice, `<iq type='get' id='srch3'><query xmlns='outpost:search' has_file='1'/></iq>`)
	if !strings.Contains(fileOut, `mid="s2"`) || strings.Contains(fileOut, `mid="s1"`) {
		t.Fatalf("has_file filter unexpected: %q", fileOut)
	}
}

func TestPhase2UnfurlSSRFAndOpenGraph(t *testing.T) {
	// 1. Direct IP classification tests.
	blockedIPs := []string{
		"127.0.0.1",
		"127.255.255.254",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"100.127.255.254",
		"0.0.0.0",
		"224.0.0.1",
		"255.255.255.255",
		"::1",
		"::",
		"fc00::1",
		"fd12:3456::1",
		"fe80::1",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"::ffff:169.254.169.254",
	}
	for _, raw := range blockedIPs {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("net.ParseIP(%q) = nil", raw)
		}
		if isPublicIP(ip) {
			t.Errorf("isPublicIP(%q) = true; want false (blocked)", raw)
		}
	}

	allowedIPs := []string{
		"93.184.216.34",
		"8.8.8.8",
		"1.1.1.1",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, raw := range allowedIPs {
		ip := net.ParseIP(raw)
		if ip == nil {
			t.Fatalf("net.ParseIP(%q) = nil", raw)
		}
		if !isPublicIP(ip) {
			t.Errorf("isPublicIP(%q) = false; want true (public)", raw)
		}
	}

	// 2. XMPP unfurl IQ rejects blocked IPs and non-http(s) schemes.
	_, addr, _ := startTestServer(t)
	alice := histLogin(t, addr, "alice", "alice-pass", "om")
	histPresence(t, alice)
	histDrain(t, alice)

	badURLs := []string{
		"http://127.0.0.1/admin",
		"http://10.0.0.1/internal",
		"http://169.254.169.254/latest/meta-data/",
		"http://192.168.1.1/",
		"http://100.64.0.1/",
		"http://[::1]/",
		"file:///etc/passwd",
		"ftp://example.com/file",
		"javascript:alert(1)",
		"https://user:pass@example.com/",
	}
	for i, u := range badURLs {
		id := fmt.Sprintf("unf%d", i)
		out := histSendDrain(t, alice, fmt.Sprintf(`<iq type='get' id='%s'><query xmlns='outpost:unfurl' url='%s'/></iq>`, id, xmlstream.EscapeAttr(u)))
		if !strings.Contains(out, `type="error"`) {
			t.Errorf("unfurl(%q) did not return error IQ: %q", u, out)
		}
	}

	// 3. OpenGraph HTML parser unit tests (without bypassing SSRF).
	sampleHTML := []byte(`<!doctype html>
<html>
<head>
  <title>Fallback &amp; Title</title>
  <meta name="description" content="Fallback desc">
  <meta property="og:title" content="  Outpost &amp; Friends &mdash; Docs  ">
  <meta content="Fast &lt;secure&gt; messaging" property="og:description">
  <meta property="og:image" content="/assets/preview.png">
  <meta property="og:site_name" content="Outpost">
</head>
<body>hello</body>
</html>`)
	got := extractOpenGraph(sampleHTML, "https://example.com/docs/intro")
	if got.Title != "Outpost & Friends — Docs" {
		t.Errorf("og:title = %q", got.Title)
	}
	if got.Description != "Fast <secure> messaging" {
		t.Errorf("og:description = %q", got.Description)
	}
	if got.Image != "https://example.com/assets/preview.png" {
		t.Errorf("og:image = %q", got.Image)
	}
	if got.Site != "Outpost" {
		t.Errorf("og:site_name = %q", got.Site)
	}

	// Fallback to <title> and <meta name="description">, and reject javascript: image.
	fallbackHTML := []byte(`<html><head>
		<title>  Plain   Page  </title>
		<meta name="description" content="Plain description">
		<meta property="og:image" content="javascript:alert(1)">
	</head></html>`)
	got2 := extractOpenGraph(fallbackHTML, "https://example.com/")
	if got2.Title != "Plain Page" || got2.Description != "Plain description" || got2.Image != "" {
		t.Errorf("fallback parse = %+v", got2)
	}

	// 4. Unfurl cache TTL, eviction, and concurrent access (-race).
	cache := newUnfurlCache(50*time.Millisecond, 2)
	cache.set("a", unfurlResult{URL: "a", Title: "A"})
	cache.set("b", unfurlResult{URL: "b", Title: "B"})
	if r, ok := cache.get("a"); !ok || r.Title != "A" {
		t.Fatalf("cache get a = %+v, %v", r, ok)
	}
	// Adding c evicts b (oldest accessed).
	cache.set("c", unfurlResult{URL: "c", Title: "C"})
	if _, ok := cache.get("b"); ok {
		t.Fatalf("expected b to be evicted")
	}
	time.Sleep(60 * time.Millisecond)
	if _, ok := cache.get("a"); ok {
		t.Fatalf("expected a to expire")
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			k := fmt.Sprintf("k%d", id%3)
			cache.set(k, unfurlResult{URL: k, Title: k})
			_, _ = cache.get(k)
		}(i)
	}
	wg.Wait()
}

func TestPhase2PasswordChangeAndSessions(t *testing.T) {
	_, addr, _ := startTestServer(t)

	alice1 := histLogin(t, addr, "alice", "alice-pass", "desktop")
	alice2 := histLogin(t, addr, "alice", "alice-pass", "laptop")
	bob := histLogin(t, addr, "bob", "bob-pass", "phone")
	histPresence(t, alice1)
	histPresence(t, alice2)
	histPresence(t, bob)
	histDrain(t, alice1)
	histDrain(t, alice2)
	histDrain(t, bob)

	// 1. Password change: wrong current rejected.
	out := histSendDrain(t, alice1, `<iq type='set' id='pw1'><query xmlns='outpost:password' current='wrong-pass' next='new-secure-pass'/></iq>`)
	if !strings.Contains(out, `type="error"`) || !strings.Contains(out, "not-authorized") {
		t.Fatalf("wrong current password should fail with not-authorized: %q", out)
	}

	// 2. Password change: short new password (< 8 chars) rejected.
	out = histSendDrain(t, alice1, `<iq type='set' id='pw2'><query xmlns='outpost:password' current='alice-pass' next='short7!'/></iq>`)
	if !strings.Contains(out, `type="error"`) || !strings.Contains(out, "not-acceptable") {
		t.Fatalf("short new password should fail with not-acceptable: %q", out)
	}

	// 3. Password change: valid change succeeds.
	out = histSendDrain(t, alice1, `<iq type='set' id='pw3'><query xmlns='outpost:password' current='alice-pass' next='new-secure-pass'/></iq>`)
	if !strings.Contains(out, `type="result"`) || !strings.Contains(out, `ok="1"`) {
		t.Fatalf("valid password change failed: %q", out)
	}

	// New login with new password works; old password is rejected.
	alice3 := histLogin(t, addr, "alice", "new-secure-pass", "tablet")
	histPresence(t, alice3)
	histDrain(t, alice3)

	oldClient := dialClient(t, addr)
	oldClient.send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	oldClient.readUntil("</stream:features>")
	oldClient.send(fmt.Sprintf(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>`, base64.StdEncoding.EncodeToString([]byte("\x00alice\x00alice-pass"))))
	failResp := oldClient.readUntil("</failure>")
	if !strings.Contains(failResp, "not-authorized") {
		t.Fatalf("old password login should fail, got %q", failResp)
	}

	// 4. List own active sessions (alice1 sees desktop, laptop, tablet — NOT bob).
	sessOut := histSendDrain(t, alice1, `<iq type='get' id='sess1'><query xmlns='outpost:sessions'/></iq>`)
	sessNode, err := parsePhase2IQ(sessOut, "sess1")
	if err != nil {
		t.Fatalf("parsePhase2IQ sessions: %v\nraw=%s", err, sessOut)
	}
	sq := sessNode.Child("query")
	if sq == nil || len(sq.Children) != 3 {
		t.Fatalf("expected 3 alice sessions, got %+v", sq)
	}
	var currentCount int
	var laptopSessionID string
	for _, ch := range sq.Children {
		if ch.Get("resource") == "phone" {
			t.Fatalf("bob's session leaked into alice's session list: %q", sessOut)
		}
		if ch.Get("current") == "1" {
			currentCount++
			if ch.Get("resource") != "desktop" {
				t.Fatalf("expected desktop to be current=1, got %q", ch.Get("resource"))
			}
		}
		if ch.Get("resource") == "laptop" {
			laptopSessionID = ch.Get("id")
		}
		if ch.Get("connected_at") == "" {
			t.Errorf("missing connected_at on session %+v", ch)
		}
	}
	if currentCount != 1 || laptopSessionID == "" {
		t.Fatalf("currentCount=%d laptopSessionID=%q in %q", currentCount, laptopSessionID, sessOut)
	}

	// 5. Bob lists his sessions to grab his session ID, then Alice tries to revoke Bob's session (must fail!).
	bobSessOut := histSendDrain(t, bob, `<iq type='get' id='bsess1'><query xmlns='outpost:sessions'/></iq>`)
	bobNode, err := parsePhase2IQ(bobSessOut, "bsess1")
	if err != nil {
		t.Fatalf("parsePhase2IQ bob sessions: %v", err)
	}
	bobQ := bobNode.Child("query")
	if bobQ == nil || len(bobQ.Children) != 1 {
		t.Fatalf("expected 1 bob session, got %+v", bobQ)
	}
	bobSessionID := bobQ.Children[0].Get("id")

	revOther := histSendDrain(t, alice1, fmt.Sprintf(`<iq type='set' id='rev1'><query xmlns='outpost:sessions' action='revoke' session_id='%s'/></iq>`, bobSessionID))
	if !strings.Contains(revOther, `type="error"`) {
		t.Fatalf("revoking another user's session should fail: %q", revOther)
	}
	// Verify Bob is still alive.
	_ = histDrain(t, bob)

	// 6. Alice revokes her own laptop session (must succeed and close alice2).
	revOwn := histSendDrain(t, alice1, fmt.Sprintf(`<iq type='set' id='rev2'><query xmlns='outpost:sessions' action='revoke' session_id='%s'/></iq>`, laptopSessionID))
	if !strings.Contains(revOwn, `type="result"`) || !strings.Contains(revOwn, `revoked="1"`) {
		t.Fatalf("revoking own session failed: %q", revOwn)
	}

	// Wait briefly for cleanup and confirm Alice now has 2 sessions.
	deadline := time.Now().Add(2 * time.Second)
	for {
		checkOut := histSendDrain(t, alice1, `<iq type='get' id='sess2'><query xmlns='outpost:sessions'/></iq>`)
		n, err := parsePhase2IQ(checkOut, "sess2")
		if err == nil && n.Child("query") != nil && len(n.Child("query").Children) == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected 2 remaining sessions after revoke, last=%q", checkOut)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
