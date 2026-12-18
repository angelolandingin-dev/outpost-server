package relay

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func testHash(seed string) string {
	sum := sha1.Sum([]byte(seed))
	return hex.EncodeToString(sum[:])
}

func startRelay(t *testing.T, mutate func(*Config)) *Service {
	t.Helper()
	cfg := Config{
		Listen:          "127.0.0.1:0",
		TLSListen:       "",
		MaxFileBytes:    1 << 20,
		PairTTL:         2 * time.Second,
		IdleTimeout:     5 * time.Second,
		TransferTimeout: 10 * time.Second,
	}
	if mutate != nil {
		mutate(&cfg)
	}
	svc, err := New(cfg)
	if err != nil {
		t.Fatalf("relay.New: %v", err)
	}
	t.Cleanup(svc.Close)
	if svc.PlainPort() == 0 {
		t.Fatal("PlainPort is zero")
	}
	return svc
}

func dialSocks(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial relay: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	gr := make([]byte, 2)
	if _, err := io.ReadFull(c, gr); err != nil {
		t.Fatalf("read greeting reply: %v", err)
	}
	if gr[0] != 0x05 || gr[1] != 0x00 {
		t.Fatalf("unexpected greeting reply: %v", gr)
	}
	return c
}

func dialSocksTLS(t *testing.T, addr string) net.Conn {
	t.Helper()
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 3 * time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial tls relay: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write tls greeting: %v", err)
	}
	gr := make([]byte, 2)
	if _, err := io.ReadFull(c, gr); err != nil {
		t.Fatalf("read tls greeting reply: %v", err)
	}
	if gr[0] != 0x05 || gr[1] != 0x00 {
		t.Fatalf("unexpected tls greeting reply: %v", gr)
	}
	return c
}

func sendConnect(t *testing.T, c net.Conn, token string) {
	t.Helper()
	if len(token) > 255 {
		t.Fatalf("token too long: %d", len(token))
	}
	req := make([]byte, 0, 7+len(token))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(token)))
	req = append(req, []byte(token)...)
	req = append(req, 0x00, 0x00)
	if _, err := c.Write(req); err != nil {
		t.Fatalf("write connect: %v", err)
	}
}

func readSocksReply(c net.Conn) (byte, error) {
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return 0xff, err
	}
	if hdr[0] != 0x05 {
		return 0xff, fmt.Errorf("bad version %d", hdr[0])
	}
	var rest int
	switch hdr[3] {
	case 0x01:
		rest = 6
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return hdr[1], err
		}
		rest = int(lb[0]) + 2
	case 0x04:
		rest = 18
	default:
		return hdr[1], fmt.Errorf("bad atyp %d", hdr[3])
	}
	drain := make([]byte, rest)
	if _, err := io.ReadFull(c, drain); err != nil {
		return hdr[1], err
	}
	return hdr[1], nil
}

func pairConns(t *testing.T, c1, c2 net.Conn, hash, meta string) {
	t.Helper()
	sendConnect(t, c1, hash)
	sendConnect(t, c2, hash+meta)
	rep1, err := readSocksReply(c1)
	if err != nil || rep1 != 0 {
		t.Fatalf("sender reply rep=%d err=%v", rep1, err)
	}
	rep2, err := readSocksReply(c2)
	if err != nil || rep2 != 0 {
		t.Fatalf("receiver reply rep=%d err=%v", rep2, err)
	}
	_ = c1.SetDeadline(time.Now().Add(5 * time.Second))
	_ = c2.SetDeadline(time.Now().Add(5 * time.Second))
}

func TestPairingByteIntegrity(t *testing.T) {
	svc := startRelay(t, nil)
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	hash := testHash("file-1")

	c1 := dialSocks(t, addr)
	sendConnect(t, c1, hash)
	// Ensure the first connection is registered as pending before the second arrives.
	time.Sleep(20 * time.Millisecond)
	c2 := dialSocks(t, addr)
	sendConnect(t, c2, hash+"||2@a||Bob||1@a/om||filename.bin||0000||0||0||msg")

	rep1, err := readSocksReply(c1)
	if err != nil || rep1 != 0 {
		t.Fatalf("sender reply rep=%d err=%v", rep1, err)
	}
	rep2, err := readSocksReply(c2)
	if err != nil || rep2 != 0 {
		t.Fatalf("receiver reply rep=%d err=%v", rep2, err)
	}

	payload := make([]byte, 200*1024)
	for i := range payload {
		payload[i] = byte(i * 31 / 7)
	}
	writeErr := make(chan error, 1)
	go func() {
		_, err := c1.Write(payload)
		writeErr <- err
	}()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c2, got); err != nil {
		t.Fatalf("read payload: %v", err)
	}
	if err := <-writeErr; err != nil {
		t.Fatalf("write payload: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch (got %d bytes)", len(got))
	}

	// Reverse direction to validate bidirectional splice.
	if _, err := c2.Write([]byte("ack")); err != nil {
		t.Fatalf("write ack: %v", err)
	}
	ack := make([]byte, 3)
	if _, err := io.ReadFull(c1, ack); err != nil {
		t.Fatalf("read ack: %v", err)
	}
	if string(ack) != "ack" {
		t.Fatalf("ack = %q", ack)
	}

	// Closing either side tears down both.
	_ = c1.Close()
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c2.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected receiver conn to close after peer closed")
	}
}

func TestPairingTTLExpiry(t *testing.T) {
	svc := startRelay(t, func(cfg *Config) { cfg.PairTTL = 120 * time.Millisecond })
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	c1 := dialSocks(t, addr)
	sendConnect(t, c1, testHash("lonely"))
	rep, err := readSocksReply(c1)
	if err != nil || rep != 0 {
		t.Fatalf("first connection should get an immediate SOCKS success reply: rep=%d err=%v", rep, err)
	}
	// With no partner the pending connection is closed when the TTL elapses.
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c1.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected pending conn to be closed after pairing TTL")
	}
}

func TestInvalidRoutingTokensAndMethods(t *testing.T) {
	svc := startRelay(t, nil)
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	badTokens := []string{
		"nothex",
		strings.Repeat("A", 40),
		strings.Repeat("g", 40),
		strings.Repeat("0", 39),
		strings.Repeat("0", 41),
	}
	for _, tok := range badTokens {
		c := dialSocks(t, addr)
		sendConnect(t, c, tok)
		rep, err := readSocksReply(c)
		if err != nil {
			t.Fatalf("token %q: read reply: %v", tok, err)
		}
		if rep == 0 {
			t.Fatalf("token %q: expected failure reply", tok)
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Read(make([]byte, 1)); err == nil {
			t.Fatalf("token %q: expected close after failure", tok)
		}
	}

	// No no-auth method: expect 05 FF.
	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatalf("write greeting: %v", err)
	}
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c, resp); err != nil {
		t.Fatalf("read method reply: %v", err)
	}
	if resp[0] != 0x05 || resp[1] != 0xff {
		t.Fatalf("method reply = %v, want 05 ff", resp)
	}
}

func TestPairByteCap(t *testing.T) {
	svc := startRelay(t, func(cfg *Config) { cfg.MaxFileBytes = 10 })
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	c1 := dialSocks(t, addr)
	c2 := dialSocks(t, addr)
	pairConns(t, c1, c2, testHash("cap"), "||meta")

	payload := []byte("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ")
	go func() { _, _ = c1.Write(payload) }()
	_ = c2.SetReadDeadline(time.Now().Add(3 * time.Second))
	got, err := io.ReadAll(c2)
	if err != nil {
		// A deadline error is only acceptable if we already drained the cap.
		t.Logf("read all: %v", err)
	}
	if len(got) != 10 {
		t.Fatalf("received %d bytes, want cap 10 (%q)", len(got), got)
	}
	if !bytes.Equal(got, payload[:10]) {
		t.Fatalf("received %q, want prefix %q", got, payload[:10])
	}
}

func TestHandleIncomingUpload(t *testing.T) {
	svc := startRelay(t, nil)
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	hash := testHash("upload-profile")

	if svc.HandleIncoming("bad", func(net.Conn) {}) {
		t.Fatal("HandleIncoming accepted invalid hash")
	}
	if svc.HandleIncoming(hash, nil) {
		t.Fatal("HandleIncoming accepted nil handler")
	}
	got := make(chan []byte, 1)
	if !svc.HandleIncoming(hash, func(nc net.Conn) {
		buf := make([]byte, 5)
		if _, err := io.ReadFull(nc, buf); err == nil {
			got <- buf
		}
	}) {
		t.Fatal("HandleIncoming returned false")
	}
	if svc.HandleIncoming(hash, func(net.Conn) {}) {
		t.Fatal("duplicate HandleIncoming accepted")
	}

	c := dialSocks(t, addr)
	sendConnect(t, c, hash)
	rep, err := readSocksReply(c)
	if err != nil || rep != 0 {
		t.Fatalf("handler conn reply rep=%d err=%v", rep, err)
	}
	if _, err := c.Write([]byte("hello")); err != nil {
		t.Fatalf("write upload bytes: %v", err)
	}
	select {
	case data := <-got:
		if string(data) != "hello" {
			t.Fatalf("handler got %q", data)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("incoming handler was not invoked")
	}
	// Handler returns -> relay closes the connection.
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected connection close after handler returned")
	}
	// One-shot: the handler can be re-registered now.
	if !svc.HandleIncoming(hash, func(net.Conn) {}) {
		t.Fatal("handler was not removed after firing")
	}
}

func TestCloseUnblocksPendingAndActive(t *testing.T) {
	svc := startRelay(t, nil)
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	c1 := dialSocks(t, addr)
	sendConnect(t, c1, testHash("close-pending"))
	if rep, err := readSocksReply(c1); err != nil || rep != 0 {
		t.Fatalf("pending conn should get immediate success reply: rep=%d err=%v", rep, err)
	}
	time.Sleep(20 * time.Millisecond)
	svc.Close()
	_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(c1, make([]byte, 1)); err == nil {
		t.Fatal("pending conn still open after Close")
	}
	// Listener is closed.
	if c, err := net.DialTimeout("tcp", addr, 500*time.Millisecond); err == nil {
		_ = c.Close()
		t.Fatal("relay still accepting after Close")
	}
}

func makeTestTLSConfig(t *testing.T) *tls.Config {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "relay-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	cert := tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
}

func TestTLSListenerAndCrossListenerPairing(t *testing.T) {
	svc := startRelay(t, func(cfg *Config) {
		cfg.TLSListen = "127.0.0.1:0"
		cfg.TLSConfig = makeTestTLSConfig(t)
	})
	if svc.TLSPort() == 0 {
		t.Fatal("TLSPort is zero with TLS configured")
	}
	tlsAddr := fmt.Sprintf("127.0.0.1:%d", svc.TLSPort())
	plainAddr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	hash := testHash("tls-cross")

	c1 := dialSocksTLS(t, tlsAddr)
	c2 := dialSocks(t, plainAddr)
	pairConns(t, c1, c2, hash, "||r")
	if _, err := c1.Write([]byte("over-tls")); err != nil {
		t.Fatalf("tls write: %v", err)
	}
	buf := make([]byte, len("over-tls"))
	if _, err := io.ReadFull(c2, buf); err != nil {
		t.Fatalf("plain read: %v", err)
	}
	if string(buf) != "over-tls" {
		t.Fatalf("got %q", buf)
	}
}

func TestNoTLSConfigSkipsTLSListener(t *testing.T) {
	svc := startRelay(t, nil)
	if svc.TLSPort() != 0 {
		t.Fatalf("TLSPort = %d, want 0 when TLSConfig is nil", svc.TLSPort())
	}
}

func TestRawTokenPlainPairing(t *testing.T) {
	svc := startRelay(t, nil)
	plainAddr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	hash := testHash("raw-plain")
	longToken := hash + "||" + strings.Repeat("meta", 70)
	if len(longToken) <= 255 {
		t.Fatalf("test token length %d, want >255", len(longToken))
	}

	raw, err := net.DialTimeout("tcp", plainAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial raw: %v", err)
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := raw.Write([]byte(longToken)); err != nil {
		t.Fatalf("write raw token: %v", err)
	}

	sender := dialSocks(t, plainAddr)
	sendConnect(t, sender, hash)
	if rep, err := readSocksReply(sender); err != nil || rep != 0 {
		t.Fatalf("socks sender reply rep=%d err=%v", rep, err)
	}
	_ = sender.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := sender.Write([]byte("from-socks")); err != nil {
		t.Fatalf("socks write: %v", err)
	}
	buf := make([]byte, len("from-socks"))
	if _, err := io.ReadFull(raw, buf); err != nil {
		t.Fatalf("raw read: %v", err)
	}
	if string(buf) != "from-socks" {
		t.Fatalf("raw received %q (stray SOCKS reply bytes?)", buf)
	}
	if _, err := raw.Write([]byte("from-raw")); err != nil {
		t.Fatalf("raw write: %v", err)
	}
	buf2 := make([]byte, len("from-raw"))
	if _, err := io.ReadFull(sender, buf2); err != nil {
		t.Fatalf("socks read: %v", err)
	}
	if string(buf2) != "from-raw" {
		t.Fatalf("socks received %q", buf2)
	}
}

func TestRawTokenStartTLSPairing(t *testing.T) {
	svc := startRelay(t, func(cfg *Config) {
		cfg.TLSListen = "127.0.0.1:0"
		cfg.TLSConfig = makeTestTLSConfig(t)
	})
	tlsAddr := fmt.Sprintf("127.0.0.1:%d", svc.TLSPort())
	plainAddr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	hash := testHash("raw-tls")
	longToken := hash + "||" + strings.Repeat("z", 300)

	raw, err := net.DialTimeout("tcp", tlsAddr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial raw tls: %v", err)
	}
	_ = raw.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := raw.Write([]byte(longToken)); err != nil {
		_ = raw.Close()
		t.Fatalf("write raw token: %v", err)
	}
	var banner []byte
	one := make([]byte, 1)
	for len(banner) < 16 {
		n, err := raw.Read(one)
		if err != nil {
			_ = raw.Close()
			t.Fatalf("read banner after %q: %v", banner, err)
		}
		banner = append(banner, one[:n]...)
		if strings.HasSuffix(string(banner), "\n") {
			break
		}
	}
	if !strings.HasPrefix(string(banner), "OK") {
		_ = raw.Close()
		t.Fatalf("unexpected STARTTLS banner %q", banner)
	}
	tlsConn := tls.Client(raw, &tls.Config{InsecureSkipVerify: true})
	defer tlsConn.Close()
	if err := tlsConn.Handshake(); err != nil {
		t.Fatalf("starttls handshake: %v", err)
	}
	_ = tlsConn.SetDeadline(time.Now().Add(5 * time.Second))

	sender := dialSocks(t, plainAddr)
	sendConnect(t, sender, hash)
	if rep, err := readSocksReply(sender); err != nil || rep != 0 {
		t.Fatalf("socks sender reply rep=%d err=%v", rep, err)
	}
	_ = sender.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := sender.Write([]byte("from-socks")); err != nil {
		t.Fatalf("socks write: %v", err)
	}
	buf := make([]byte, len("from-socks"))
	if _, err := io.ReadFull(tlsConn, buf); err != nil {
		t.Fatalf("tls read: %v", err)
	}
	if string(buf) != "from-socks" {
		t.Fatalf("tls received %q (stray SOCKS reply bytes?)", buf)
	}
	if _, err := tlsConn.Write([]byte("from-tls")); err != nil {
		t.Fatalf("tls write: %v", err)
	}
	buf2 := make([]byte, len("from-tls"))
	if _, err := io.ReadFull(sender, buf2); err != nil {
		t.Fatalf("socks read: %v", err)
	}
	if string(buf2) != "from-tls" {
		t.Fatalf("socks received %q", buf2)
	}
}

func TestRequireRegisteredHash(t *testing.T) {
	svc := startRelay(t, func(cfg *Config) {
		cfg.RequireRegisteredHash = true
	})
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())
	hash := testHash("registered-only")

	c, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if err := ClientConnect(c, hash); err == nil {
		t.Fatal("unregistered hash was accepted")
	}

	if !svc.RegisterHash(hash, time.Minute, 1024) {
		t.Fatal("RegisterHash rejected valid hash")
	}
	c1 := dialSocks(t, addr)
	c2 := dialSocks(t, addr)
	pairConns(t, c1, c2, hash, "||meta")
	if _, err := c1.Write([]byte("ok")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "ok" {
		t.Fatalf("read = %q err=%v", buf, err)
	}
}

type blockingWriteConn struct {
	net.Conn
	writeStarted chan struct{}
	unblock      chan struct{}
	once         sync.Once
}

func (b *blockingWriteConn) Write(p []byte) (int, error) {
	// Block on the SOCKS5 CONNECT reply (10 bytes starting with 0x05, 0x00, 0x00).
	if len(p) == 10 && p[0] == 0x05 && p[1] == 0x00 && p[2] == 0x00 {
		b.once.Do(func() { close(b.writeStarted) })
		<-b.unblock
	}
	return b.Conn.Write(p)
}

func TestRelayMutexReleasedBeforeBlockingWrite(t *testing.T) {
	svc := startRelay(t, nil)
	addr := fmt.Sprintf("127.0.0.1:%d", svc.PlainPort())

	// Create a synthetic connection whose SOCKS5 success write blocks indefinitely.
	clientSide, serverSide := net.Pipe()
	defer clientSide.Close()
	bw := &blockingWriteConn{
		Conn:         serverSide,
		writeStarted: make(chan struct{}),
		unblock:      make(chan struct{}),
	}
	defer close(bw.unblock)

	done := make(chan struct{})
	go func() {
		defer close(done)
		svc.serveConn(bw, false)
	}()

	// Send SOCKS5 greeting + CONNECT on clientSide without waiting for reply.
	hashBlocked := testHash("blocked-peer")
	go func() {
		_, _ = clientSide.Write([]byte{0x05, 0x01, 0x00})
		var greet [2]byte
		_, _ = io.ReadFull(clientSide, greet[:])
		req := []byte{0x05, 0x01, 0x00, 0x03, byte(len(hashBlocked))}
		req = append(req, []byte(hashBlocked)...)
		req = append(req, 0, 0)
		_, _ = clientSide.Write(req)
	}()

	select {
	case <-bw.writeStarted:
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for blocked SOCKS5 success write")
	}

	// While bw is blocked inside writeFull(socksSuccess), another independent pair
	// must pair and transfer immediately without waiting on bw!
	otherHash := testHash("unblocked-pair")
	c1 := dialSocks(t, addr)
	c2 := dialSocks(t, addr)
	pairConns(t, c1, c2, otherHash, "")
	if _, err := c1.Write([]byte("fast")); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(c2, buf); err != nil || string(buf) != "fast" {
		t.Fatalf("concurrent pair read = %q err=%v", buf, err)
	}
	_ = clientSide.Close()
}

func TestRegisterHashPrunesExpiredEntries(t *testing.T) {
	svc := startRelay(t, func(cfg *Config) {
		cfg.RequireRegisteredHash = true
	})
	for i := 0; i < 10; i++ {
		h := testHash(fmt.Sprintf("exp-%d", i))
		if !svc.RegisterHash(h, 20*time.Millisecond, 1024) {
			t.Fatalf("RegisterHash %d failed", i)
		}
	}
	time.Sleep(50 * time.Millisecond)

	fresh := testHash("fresh-entry")
	if !svc.RegisterHash(fresh, time.Minute, 1024) {
		t.Fatal("RegisterHash fresh failed")
	}
	svc.mu.Lock()
	count := len(svc.registered)
	svc.mu.Unlock()
	if count != 1 {
		t.Fatalf("registered map size after pruning = %d, want 1", count)
	}
}

func TestRelaySetTLSConfigHotSwap(t *testing.T) {
	tc1 := makeTestTLSConfig(t)
	tc2 := makeTestTLSConfig(t)
	svc := startRelay(t, func(cfg *Config) {
		cfg.TLSListen = "127.0.0.1:0"
		cfg.TLSConfig = tc1
	})
	svc.SetTLSConfig(tc2)

	conn, err := tls.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", svc.TLSPort()), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("tls.Dial: %v", err)
	}
	defer conn.Close()
	state := conn.ConnectionState()
	if len(state.PeerCertificates) == 0 {
		t.Fatal("no peer certificate presented")
	}
	if !bytes.Equal(state.PeerCertificates[0].Raw, tc2.Certificates[0].Certificate[0]) {
		t.Fatal("relay did not serve hot-swapped TLS certificate")
	}
}
