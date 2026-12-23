// Package server implements Outpost Server's XMPP-style connection handling.
package server

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/relay"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const (
	nsClient      = "jabber:client"
	nsStream      = "http://etherx.jabber.org/streams"
	nsTLS         = "urn:ietf:params:xml:ns:xmpp-tls"
	nsSASL        = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsBind        = "urn:ietf:params:xml:ns:xmpp-bind"
	nsSession     = "urn:ietf:params:xml:ns:xmpp-session"
	nsRoster      = "jabber:iq:roster"
	nsPing        = "urn:xmpp:ping"
	nsDiscoInfo   = "http://jabber.org/protocol/disco#info"
	nsVersion     = "jabber:iq:version"
	nsVCard       = "vcard-temp"
	nsVCardUpdate = "vcard-temp:x:update"
	nsXEvent      = "jabber:x:event"
	nsDelay       = "urn:xmpp:delay"
	nsStanzas     = "urn:ietf:params:xml:ns:xmpp-stanzas"
	nsMuc         = "http://jabber.org/protocol/muc"
	nsMucUser     = "http://jabber.org/protocol/muc#user"
	nsMucOwner    = "http://jabber.org/protocol/muc#owner"
	nsMucAdmin    = "http://jabber.org/protocol/muc#admin"
	nsDiscoItems  = "http://jabber.org/protocol/disco#items"
	nsSI              = "http://jabber.org/protocol/si"
	nsByteStreams     = "http://jabber.org/protocol/bytestreams"
	nsOutpostSearch    = "outpost:search"
	nsOutpostUnfurl    = "outpost:unfurl"
	nsOutpostPassword  = "outpost:password"
	nsOutpostSessions  = "outpost:sessions"
	nsOutpostFileFetch = "outpost:file-fetch"
)

const (
	sendQueueCap                 = 256
	defaultWriteTimeout          = 10 * time.Second
	tlsHandshakeTimeout          = 15 * time.Second
	maxAuthAttempts              = 5
	defaultMaxConns              = 2048
	defaultMaxConnsPerIP         = 128
	defaultPreAuthTimeout        = 30 * time.Second
	defaultIdleTimeout           = 15 * time.Minute
	defaultAuthRateMaxPerIP      = 20
	defaultAuthRateMaxPerAccount = 10
	defaultAuthRateWindow        = 5 * time.Minute
	defaultAuthRateMaxEntries    = 4096
)

var (
	ErrConnClosed    = errors.New("connection closed")
	ErrSendQueueFull = errors.New("outbound send queue full")
)

type Server struct {
	cfg            config.Config
	st             *store.Store
	Log            *log.Logger
	writeTimeout   time.Duration
	maxConns       int
	maxConnsPerIP  int
	preAuthTimeout time.Duration
	idleTimeout    time.Duration
	authLimiter    *authRateLimiter
	unfurlCache    *unfurlCache
	startedAt      time.Time

	tlsMu     sync.RWMutex
	tlsConfig *tls.Config

	// File relay service (Phase 5C), started by StartFileRelay.
	relayMu   sync.RWMutex
	fileRelay *relay.Service

	// offlineMu serializes offline-queue insertion with a connection's
	// offline-drain -> ready transition so messages are never reordered or stranded.
	offlineMu sync.Mutex

	mu        sync.Mutex
	conns     map[int64]map[*Conn]struct{}
	allActive map[*Conn]struct{}
	connsByIP map[string]int
	listeners map[net.Listener]struct{}
	closing   bool

	wg sync.WaitGroup
}

func New(cfg config.Config, st *store.Store, logger *log.Logger) *Server {
	var tc *tls.Config
	if !cfg.NoTLS {
		if loaded, err := LoadOrGenerateTLSConfig(cfg); err == nil {
			tc = loaded
		} else if logger != nil {
			logger.Printf("warning: TLS init failed: %v", err)
		}
	}
	return newServerWithTLS(cfg, st, logger, tc)
}

func newServerWithTLS(cfg config.Config, st *store.Store, logger *log.Logger, tc *tls.Config) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{
		cfg:            cfg,
		st:             st,
		Log:            logger,
		tlsConfig:      tc,
		writeTimeout:   defaultWriteTimeout,
		maxConns:       defaultMaxConns,
		maxConnsPerIP:  defaultMaxConnsPerIP,
		preAuthTimeout: defaultPreAuthTimeout,
		idleTimeout:    defaultIdleTimeout,
		authLimiter:    newAuthRateLimiter(defaultAuthRateMaxPerIP, defaultAuthRateMaxPerAccount, defaultAuthRateWindow, defaultAuthRateMaxEntries),
		unfurlCache:    newUnfurlCache(unfurlCacheTTL, unfurlCacheMaxEntries),
		startedAt:      time.Now().UTC(),
		conns:          make(map[int64]map[*Conn]struct{}),
		allActive:      make(map[*Conn]struct{}),
		connsByIP:      make(map[string]int),
		listeners:      make(map[net.Listener]struct{}),
	}
}

func (s *Server) Config() config.Config { return s.cfg }
func (s *Server) Store() *store.Store   { return s.st }
func (s *Server) StartedAt() time.Time  { return s.startedAt }
func (s *Server) Uptime() time.Duration { return time.Since(s.startedAt) }

func (s *Server) SetTLSConfig(tc *tls.Config) {
	s.tlsMu.Lock()
	s.tlsConfig = tc
	s.tlsMu.Unlock()
	if r := s.FileRelay(); r != nil {
		r.SetTLSConfig(tc)
	}
}

func (s *Server) getTLSConfig() *tls.Config {
	s.tlsMu.RLock()
	defer s.tlsMu.RUnlock()
	return s.tlsConfig
}

func (s *Server) hasTLS() bool {
	return s.getTLSConfig() != nil
}

// SetFileRelay publishes the running relay service for handlers.
func (s *Server) SetFileRelay(r *relay.Service) {
	s.relayMu.Lock()
	s.fileRelay = r
	s.relayMu.Unlock()
}

// FileRelay returns the currently running relay service (nil when disabled).
func (s *Server) FileRelay() *relay.Service {
	s.relayMu.RLock()
	defer s.relayMu.RUnlock()
	return s.fileRelay
}

// tlsRequired reports whether STARTTLS must be negotiated before SASL PLAIN.
func (s *Server) tlsRequired() bool {
	if s.cfg.RequireTLS {
		return true
	}
	if !config.IsLoopbackAddr(s.cfg.Listen) && !s.cfg.AllowInsecureRemote {
		return true
	}
	return false
}

// Serve accepts connections until ctx is cancelled, Shutdown is called, or the listener fails.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = ln.Close()
		return nil
	}
	s.listeners[ln] = struct{}{}
	s.mu.Unlock()

	defer func() {
		s.mu.Lock()
		delete(s.listeners, ln)
		s.mu.Unlock()
		_ = ln.Close()
	}()

	stopWatch := make(chan struct{})
	defer close(stopWatch)
	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
		case <-stopWatch:
		}
	}()

	for {
		nc, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closing := s.closing
			s.mu.Unlock()
			if ctx.Err() != nil || closing {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		s.wg.Add(1)
		go func(conn net.Conn) {
			defer s.wg.Done()
			s.handleConn(conn)
		}(nc)
	}
}

// Shutdown closes all listeners and active client connections and waits for
// all connection handlers to finish or for ctx to expire.
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closing = true
	lns := make([]net.Listener, 0, len(s.listeners))
	for ln := range s.listeners {
		lns = append(lns, ln)
	}
	active := make([]*Conn, 0, len(s.allActive))
	for c := range s.allActive {
		active = append(active, c)
	}
	s.mu.Unlock()

	for _, ln := range lns {
		_ = ln.Close()
	}
	if r := s.FileRelay(); r != nil {
		r.Close()
	}
	s.cleanupFilesState()
	for _, c := range active {
		c.Close()
	}

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// HandleConn owns a single client TCP connection for its full lifetime.
func (s *Server) HandleConn(nc net.Conn) {
	s.wg.Add(1)
	defer s.wg.Done()
	s.handleConn(nc)
}

func peerHost(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if host, _, err := net.SplitHostPort(addr); err == nil && host != "" {
		return host
	}
	return addr
}

func (s *Server) handleConn(nc net.Conn) {
	peerAddr := ""
	if nc != nil && nc.RemoteAddr() != nil {
		peerAddr = nc.RemoteAddr().String()
	}
	peerIP := peerHost(peerAddr)

	s.mu.Lock()
	if s.closing {
		s.mu.Unlock()
		_ = nc.Close()
		return
	}
	if s.maxConns > 0 && len(s.allActive) >= s.maxConns {
		maxC := s.maxConns
		s.mu.Unlock()
		s.Log.Printf("warning: rejecting connection from %s: global max connections (%d) reached", peerAddr, maxC)
		_ = nc.Close()
		return
	}
	if peerIP != "" && s.maxConnsPerIP > 0 && s.connsByIP[peerIP] >= s.maxConnsPerIP {
		maxIP := s.maxConnsPerIP
		s.mu.Unlock()
		s.Log.Printf("warning: rejecting connection from %s: per-IP max connections (%d) reached", peerAddr, maxIP)
		_ = nc.Close()
		return
	}
	sendCh := make(chan string, sendQueueCap)
	writeDone := make(chan struct{})
	c := &Conn{
		srv:         s,
		nc:          nc,
		br:          bufio.NewReaderSize(nc, 32*1024),
		sendCh:      sendCh,
		writeDone:   writeDone,
		sessionID:   randomHex(8),
		streamID:    randomHex(4),
		connectedAt: time.Now().UTC(),
		peerAddr:    peerAddr,
		peerIP:      peerIP,
		joinedRooms: make(map[string]string),
	}
	s.allActive[c] = struct{}{}
	if peerIP != "" {
		s.connsByIP[peerIP]++
	}
	s.mu.Unlock()

	go c.writeLoop(nc, sendCh, writeDone)

	defer c.cleanup()
	defer func() {
		if r := recover(); r != nil {
			s.Log.Printf("panic in conn %s: %v", c, r)
		}
	}()

	c.readLoop()
}

type Conn struct {
	srv       *Server
	sessionID string

	// br is accessed exclusively by readLoop.
	br *bufio.Reader

	// stateMu protects all mutable connection/session fields below.
	stateMu       sync.Mutex
	nc            net.Conn
	connectedAt   time.Time
	peerAddr      string
	peerIP        string
	sendCh        chan string
	sendClosed    bool
	writeDone     chan struct{}
	streamID      string
	tlsStarted    bool
	authenticated bool
	authFailures  int
	authUser      *store.User
	deviceID      string
	bound         bool
	ready         bool
	user          *store.User
	resource      string
	fullJID       string
	bareJID       string
	available     bool
	invisible     bool
	offlineSent   bool
	show          string
	status        string
	priority      string
	closed        bool
	cleaned       bool
	// joinedRooms maps lowercase bare room JID -> occupant nick for rooms this
	// connection has joined (protected by stateMu; Phase 5A).
	joinedRooms map[string]string
}

type connSnapshot struct {
	sessionID     string
	tlsStarted    bool
	authenticated bool
	bound         bool
	ready         bool
	user          store.User
	hasUser       bool
	resource      string
	fullJID       string
	bareJID       string
	available     bool
	invisible     bool
	show          string
	status        string
	priority      string
	closed        bool
}

func (c *Conn) snapshot() connSnapshot {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.snapshotLocked()
}

func (c *Conn) snapshotLocked() connSnapshot {
	snap := connSnapshot{
		sessionID:     c.sessionID,
		tlsStarted:    c.tlsStarted,
		authenticated: c.authenticated,
		bound:         c.bound,
		ready:         c.ready,
		resource:      c.resource,
		fullJID:       c.fullJID,
		bareJID:       c.bareJID,
		available:     c.available,
		invisible:     c.invisible,
		show:          c.show,
		status:        c.status,
		priority:      c.priority,
		closed:        c.closed,
	}
	if c.user != nil {
		snap.user = *c.user
		snap.hasUser = true
	}
	return snap
}

func (c *Conn) isClosed() bool {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	return c.closed
}

func (c *Conn) remoteAddr() string {
	c.stateMu.Lock()
	addr := c.peerAddr
	nc := c.nc
	c.stateMu.Unlock()
	if addr != "" {
		return addr
	}
	if nc == nil || nc.RemoteAddr() == nil {
		return ""
	}
	return nc.RemoteAddr().String()
}

// Close closes the outbound queue and underlying socket immediately without
// acquiring Server.mu.
func (c *Conn) Close() {
	c.stateMu.Lock()
	c.closed = true
	if !c.sendClosed && c.sendCh != nil {
		c.sendClosed = true
		close(c.sendCh)
	}
	nc := c.nc
	c.stateMu.Unlock()
	if nc != nil {
		_ = nc.Close()
	}
}

// CloseAfterFlush marks the connection closed, waits for already-queued stanzas
// (such as a SASL or TLS failure response) to flush via writeLoop, then closes
// the socket.
func (c *Conn) CloseAfterFlush() {
	c.stateMu.Lock()
	c.closed = true
	if !c.sendClosed && c.sendCh != nil {
		c.sendClosed = true
		close(c.sendCh)
	}
	writeDone := c.writeDone
	nc := c.nc
	c.stateMu.Unlock()
	if writeDone != nil {
		<-writeDone
	}
	if nc != nil {
		_ = nc.Close()
	}
}

func (c *Conn) writeLoop(nc net.Conn, sendCh <-chan string, done chan<- struct{}) {
	defer close(done)
	for msg := range sendCh {
		if err := nc.SetWriteDeadline(time.Now().Add(c.srv.writeTimeout)); err != nil {
			c.Close()
			return
		}
		if _, err := io.WriteString(nc, msg); err != nil {
			c.Close()
			return
		}
	}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		now := time.Now().UnixNano()
		for i := range b {
			b[i] = byte(now >> uint(i*3))
		}
	}
	return hex.EncodeToString(b)
}

// writeRaw enqueues a raw XML payload onto the connection's bounded outbound
// channel. If the channel is full (slow or stalled reader), the connection is
// closed immediately instead of stalling peers.
func (c *Conn) writeRaw(s string) error {
	c.stateMu.Lock()
	if c.closed || c.sendClosed || c.sendCh == nil {
		c.stateMu.Unlock()
		return ErrConnClosed
	}
	select {
	case c.sendCh <- s:
		c.stateMu.Unlock()
		return nil
	default:
		c.stateMu.Unlock()
		c.Close()
		return ErrSendQueueFull
	}
}

func (c *Conn) writeNode(n *xmlstream.Node) error {
	if n == nil {
		return nil
	}
	return c.writeRaw(n.Serialize())
}

func (s *Server) readTimeouts() (preAuth, idle time.Duration) {
	s.mu.Lock()
	preAuth = s.preAuthTimeout
	idle = s.idleTimeout
	s.mu.Unlock()
	return preAuth, idle
}

func (s *Server) getAuthLimiter() *authRateLimiter {
	s.mu.Lock()
	l := s.authLimiter
	s.mu.Unlock()
	return l
}

func (c *Conn) readLoop() {
	r := xmlstream.NewReader(c.br)
	preAuthTimeout, idleTimeout := c.srv.readTimeouts()
	preAuthDeadline := time.Now().Add(preAuthTimeout)
	for {
		c.stateMu.Lock()
		authed := c.authenticated
		nc := c.nc
		c.stateMu.Unlock()
		if nc != nil {
			if !authed && preAuthTimeout > 0 {
				_ = nc.SetReadDeadline(preAuthDeadline)
			} else if authed && idleTimeout > 0 {
				_ = nc.SetReadDeadline(time.Now().Add(idleTimeout))
			}
		}

		tok, err := r.Next()
		if err != nil {
			return
		}
		switch tok.Kind {
		case xmlstream.KindStreamOpen:
			c.onStreamOpen(tok.Attrs)
		case xmlstream.KindStreamClose:
			return
		case xmlstream.KindStanza:
			if c.handleStanza(tok.Stanza) {
				r = xmlstream.NewReader(c.br)
			}
		}
		if c.isClosed() {
			return
		}
	}
}

func (s *Server) removeConn(c *Conn, uid int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.conns[uid]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(s.conns, uid)
		}
	}
}

func (s *Server) connsOf(uid int64) []*Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	m := s.conns[uid]
	out := make([]*Conn, 0, len(m))
	for c := range m {
		out = append(out, c)
	}
	return out
}

func (s *Server) connsOfReady(uid int64) []*Conn {
	all := s.connsOf(uid)
	out := make([]*Conn, 0, len(all))
	for _, c := range all {
		if c.snapshot().ready {
			out = append(out, c)
		}
	}
	return out
}

func (s *Server) hasAvailableSession(uid int64, exclude *Conn) bool {
	for _, c := range s.connsOf(uid) {
		if c == exclude {
			continue
		}
		if c.snapshot().available {
			return true
		}
	}
	return false
}

func (s *Server) updateUserSnapshot(u *store.User) {
	for _, c := range s.connsOf(u.ID) {
		cp := *u
		c.stateMu.Lock()
		if c.user != nil {
			c.user = &cp
		}
		if c.authUser != nil {
			cp2 := *u
			c.authUser = &cp2
		}
		c.stateMu.Unlock()
	}
}

// cleanup runs when a connection ends. It removes the connection first and
// broadcasts unavailable presence to peers only if the user has zero remaining
// available sessions.
func (c *Conn) cleanup() {
	c.stateMu.Lock()
	if c.cleaned {
		c.stateMu.Unlock()
		return
	}
	c.cleaned = true
	snap := c.snapshotLocked()
	c.closed = true
	c.available = false
	c.ready = false
	if !c.sendClosed && c.sendCh != nil {
		c.sendClosed = true
		close(c.sendCh)
	}
	nc := c.nc
	writeDone := c.writeDone
	c.stateMu.Unlock()

	if nc != nil {
		_ = nc.Close()
	}
	if writeDone != nil {
		<-writeDone
	}

	c.srv.mu.Lock()
	delete(c.srv.allActive, c)
	if c.peerIP != "" {
		if n := c.srv.connsByIP[c.peerIP] - 1; n <= 0 {
			delete(c.srv.connsByIP, c.peerIP)
		} else {
			c.srv.connsByIP[c.peerIP] = n
		}
	}
	c.srv.mu.Unlock()

	if snap.bound && snap.hasUser && snap.user.ID > 0 {
		c.srv.removeConn(c, snap.user.ID)
		if snap.available && !c.srv.hasAvailableSession(snap.user.ID, nil) {
			c.srv.broadcastPresenceSnapshot(snap, false)
		}
		c.srv.cleanupRoomPresence(c, snap)
	}
}

// splitJID splits "local@domain/resource" into its parts.
func splitJID(jid string) (bare, local, domain, resource string) {
	jid = strings.TrimSpace(jid)
	if i := strings.IndexByte(jid, '/'); i >= 0 {
		resource = jid[i+1:]
		jid = jid[:i]
	}
	bare = jid
	if i := strings.IndexByte(bare, '@'); i >= 0 {
		local = bare[:i]
		domain = bare[i+1:]
	} else {
		local = bare
	}
	return
}

func bareOf(jid string) string {
	bare, _, _, _ := splitJID(jid)
	return bare
}

func numericUserID(bare string) int64 {
	_, local, _, _ := splitJID(bare)
	id, err := strconv.ParseInt(local, 10, 64)
	if err != nil {
		return 0
	}
	return id
}

func (c *Conn) String() string {
	snap := c.snapshot()
	if snap.fullJID != "" {
		return snap.fullJID
	}
	return fmt.Sprintf("conn(%s)", c.sessionID)
}

type authRateLimiter struct {
	mu          sync.Mutex
	maxPerIP    int
	maxPerAcct  int
	window      time.Duration
	maxEntries  int
	lastPrune   time.Time
	ipFails     map[string][]time.Time
	acctFails   map[string][]time.Time
}

func newAuthRateLimiter(maxPerIP, maxPerAcct int, window time.Duration, maxEntries int) *authRateLimiter {
	return &authRateLimiter{
		maxPerIP:   maxPerIP,
		maxPerAcct: maxPerAcct,
		window:     window,
		maxEntries: maxEntries,
		ipFails:    make(map[string][]time.Time),
		acctFails:  make(map[string][]time.Time),
	}
}

func normalizeAuthAccount(login string) string {
	return strings.ToLower(strings.TrimSpace(login))
}

func (l *authRateLimiter) pruneKeyLocked(m map[string][]time.Time, key string, cutoff time.Time) []time.Time {
	list := m[key]
	if len(list) == 0 {
		return nil
	}
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(m, key)
		return nil
	}
	m[key] = kept
	return kept
}

func (l *authRateLimiter) pruneMapLocked(m map[string][]time.Time, cutoff time.Time) {
	for k, list := range m {
		kept := list[:0]
		for _, ts := range list {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(m, k)
		} else {
			m[k] = kept
		}
	}
}

func (l *authRateLimiter) appendBoundedLocked(m map[string][]time.Time, key string, now, cutoff time.Time, capPerKey int) {
	if key == "" || capPerKey <= 0 {
		return
	}
	kept := l.pruneKeyLocked(m, key, cutoff)
	if _, exists := m[key]; !exists && l.maxEntries > 0 && len(m) >= l.maxEntries {
		l.pruneMapLocked(m, cutoff)
		if len(m) >= l.maxEntries {
			var victim string
			var oldest time.Time
			for k, list := range m {
				latest := list[len(list)-1]
				if victim == "" || latest.Before(oldest) {
					victim = k
					oldest = latest
				}
			}
			if victim != "" {
				delete(m, victim)
			}
		}
	}
	if len(kept) >= capPerKey {
		kept = kept[len(kept)-capPerKey+1:]
	}
	m[key] = append(kept, now)
}

func (l *authRateLimiter) maybePruneAllLocked(now, cutoff time.Time) {
	if l.window > 0 && (len(l.ipFails) > 0 || len(l.acctFails) > 0) && now.Sub(l.lastPrune) >= l.window {
		l.pruneMapLocked(l.ipFails, cutoff)
		l.pruneMapLocked(l.acctFails, cutoff)
		l.lastPrune = now
	}
}

func (l *authRateLimiter) allow(ip, login string) bool {
	if l == nil {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	l.maybePruneAllLocked(now, cutoff)
	if ip != "" && l.maxPerIP > 0 && len(l.pruneKeyLocked(l.ipFails, ip, cutoff)) >= l.maxPerIP {
		return false
	}
	acct := normalizeAuthAccount(login)
	if acct != "" && l.maxPerAcct > 0 && len(l.pruneKeyLocked(l.acctFails, acct, cutoff)) >= l.maxPerAcct {
		return false
	}
	return true
}

func (l *authRateLimiter) recordFailure(ip, login string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	l.maybePruneAllLocked(now, cutoff)
	l.appendBoundedLocked(l.ipFails, ip, now, cutoff, l.maxPerIP)
	l.appendBoundedLocked(l.acctFails, normalizeAuthAccount(login), now, cutoff, l.maxPerAcct)
}

func (l *authRateLimiter) resetAccount(login string) {
	if l == nil {
		return
	}
	acct := normalizeAuthAccount(login)
	if acct == "" {
		return
	}
	l.mu.Lock()
	delete(l.acctFails, acct)
	l.mu.Unlock()
}
