// Package relay implements Outpost Server's file-transfer routing relay:
// plain SOCKS5 on RelayListen (default 127.0.0.1:15135) and an optional
// direct-TLS SOCKS5 / STARTTLS listener on RelayTLSListen (default
// 127.0.0.1:15122). It pairs two connections that present the same 40-char
// lowercase hex routing hash (the second token may carry extra metadata after
// "||") and splices their byte streams, enforcing pairing TTL, transfer
// deadlines, concurrency caps and an aggregate per-pair byte limit.
//
// Legacy Output Messenger clients also present long (>255 byte) routing tokens
// as a raw unframed string instead of a SOCKS5 CONNECT request on the plain
// port, and use raw token -> banner -> STARTTLS on the TLS port. The relay
// detects the first byte on each listener to accept both handshakes.
//
// The relay is also usable in a server-initiated upload direction: a handler
// registered with HandleIncoming is invoked once, after the SOCKS success
// reply, when a client connects with the registered hash.
package relay

import (
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

const (
	defaultListen          = "127.0.0.1:15135"
	defaultTLSListen       = "127.0.0.1:15122"
	defaultMaxFileBytes    = 100 << 20
	defaultPairTTL         = 60 * time.Second
	defaultIdleTimeout     = 90 * time.Second
	defaultTransferTimeout = 5 * time.Minute
	defaultMaxPairs        = 256
	defaultMaxPending      = 1024
	handshakeTimeout       = 15 * time.Second
	maxRawTokenBytes       = 4096
	rawTokenIdleTimeout    = 120 * time.Millisecond
	startTLSBanner         = "OK\r\n"
)

var (
	socksSuccess = []byte{0x05, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}
	socksFailure = []byte{0x05, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00}

	errNotHash = errors.New("relay: routing token is not a lowercase sha1 hex hash")
)

// Config controls the relay listeners and transfer limits. Zero values pick
// defaults; TLSConfig nil disables the TLS listener entirely.
type Config struct {
	Listen                string
	TLSListen             string
	TLSConfig             *tls.Config
	MaxFileBytes          int64
	PairTTL               time.Duration
	IdleTimeout           time.Duration
	TransferTimeout       time.Duration
	MaxPairs              int
	MaxPending            int
	RequireRegisteredHash bool
	Log                   *log.Logger
}

// Service is a running relay handle.
type Service struct {
	cfg Config
	log *log.Logger

	plainLn   net.Listener
	tlsLn     net.Listener
	plainPort int
	tlsPort   int

	done      chan struct{}
	closeOnce sync.Once

	mu         sync.Mutex
	closed     bool
	tlsCfg     *tls.Config
	pending    map[string]*pendingConn
	handlers   map[string]func(net.Conn)
	persistent map[string]func(net.Conn)
	registered map[string]hashRegistration
	conns      map[net.Conn]struct{}
	pairs      int
}

type hashRegistration struct {
	expires  time.Time
	maxBytes int64
}

type pendingConn struct {
	hash     string
	conn     net.Conn
	result   chan peerConn // buffered(1): peer delivered by the second connection
	maxBytes int64
}

// peerConn carries the second connection of a pair plus whether that
// connection still expects a SOCKS5 success reply (false for raw-token and
// STARTTLS handshakes, which have no SOCKS reply in the stream).
type peerConn struct {
	conn     net.Conn
	replyOK  bool
	maxBytes int64
}

// prefixConn replays bytes already consumed during protocol detection before
// reading from the underlying connection.
type prefixConn struct {
	net.Conn
	prefix []byte
}

func (p *prefixConn) Read(b []byte) (int, error) {
	if len(p.prefix) > 0 {
		n := copy(b, p.prefix)
		p.prefix = p.prefix[n:]
		return n, nil
	}
	return p.Conn.Read(b)
}

// New binds the plain listener and, when TLSConfig is non-nil, the TLS
// listener. Listen addresses may use port 0; actual bound ports are available
// through PlainPort and TLSPort.
func New(cfg Config) (*Service, error) {
	if strings.TrimSpace(cfg.Listen) == "" {
		cfg.Listen = defaultListen
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = defaultMaxFileBytes
	}
	if cfg.PairTTL <= 0 {
		cfg.PairTTL = defaultPairTTL
	}
	if cfg.IdleTimeout <= 0 {
		cfg.IdleTimeout = defaultIdleTimeout
	}
	if cfg.TransferTimeout <= 0 {
		cfg.TransferTimeout = defaultTransferTimeout
	}
	if cfg.MaxPairs <= 0 {
		cfg.MaxPairs = defaultMaxPairs
	}
	if cfg.MaxPending <= 0 {
		cfg.MaxPending = defaultMaxPending
	}
	logger := cfg.Log
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}

	s := &Service{
		cfg:        cfg,
		log:        logger,
		done:       make(chan struct{}),
		tlsCfg:     cfg.TLSConfig,
		pending:    make(map[string]*pendingConn),
		handlers:   make(map[string]func(net.Conn)),
		persistent: make(map[string]func(net.Conn)),
		registered: make(map[string]hashRegistration),
		conns:      make(map[net.Conn]struct{}),
	}

	plainLn, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	s.plainLn = plainLn
	s.plainPort = listenerPort(plainLn)

	if cfg.TLSConfig != nil {
		tlsAddr := strings.TrimSpace(cfg.TLSListen)
		if tlsAddr == "" {
			tlsAddr = defaultTLSListen
		}
		rawTLS, err := net.Listen("tcp", tlsAddr)
		if err != nil {
			_ = plainLn.Close()
			return nil, err
		}
		// Stored raw: the listener accepts both direct-TLS SOCKS5 and the
		// legacy raw-token -> banner -> STARTTLS handshake.
		s.tlsLn = rawTLS
		s.tlsPort = listenerPort(rawTLS)
	}

	go s.acceptLoop(s.plainLn, false)
	if s.tlsLn != nil {
		go s.acceptLoop(s.tlsLn, true)
	}
	go s.sweepLoop()
	return s, nil
}

// SetTLSConfig hot-swaps the TLS configuration used for new TLS relay
// handshakes (e.g. after regenerating the server certificate).
func (s *Service) SetTLSConfig(tc *tls.Config) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.tlsCfg = tc
	s.mu.Unlock()
}

func (s *Service) getTLSConfig() *tls.Config {
	s.mu.Lock()
	tc := s.tlsCfg
	s.mu.Unlock()
	if tc == nil {
		return nil
	}
	return tc.Clone()
}

func (s *Service) sweepLoop() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-s.done:
			return
		case now := <-ticker.C:
			s.mu.Lock()
			s.pruneRegisteredLocked(now)
			s.mu.Unlock()
		}
	}
}

func (s *Service) pruneRegisteredLocked(now time.Time) {
	for h, reg := range s.registered {
		if !reg.expires.IsZero() && now.After(reg.expires) {
			delete(s.registered, h)
		}
	}
}

func listenerPort(ln net.Listener) int {
	if ln == nil {
		return 0
	}
	if ta, ok := ln.Addr().(*net.TCPAddr); ok {
		return ta.Port
	}
	_, portStr, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		return 0
	}
	port, err := net.LookupPort("tcp", portStr)
	if err == nil {
		return port
	}
	return 0
}

// PlainPort returns the actual bound port of the plain SOCKS5 listener (0 if
// none).
func (s *Service) PlainPort() int { return s.plainPort }

// TLSPort returns the actual bound port of the TLS listener (0 when disabled).
func (s *Service) TLSPort() int { return s.tlsPort }

// Done returns a channel closed when the service is closed.
func (s *Service) Done() <-chan struct{} { return s.done }

// Close stops the relay listeners and closes all pending, paired and handler
// connections. It is safe to call more than once.
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.closeOnce.Do(func() {
		s.mu.Lock()
		s.closed = true
		lns := make([]net.Listener, 0, 2)
		if s.plainLn != nil {
			lns = append(lns, s.plainLn)
		}
		if s.tlsLn != nil {
			lns = append(lns, s.tlsLn)
		}
		conns := make([]net.Conn, 0, len(s.conns))
		for c := range s.conns {
			conns = append(conns, c)
		}
		s.handlers = make(map[string]func(net.Conn))
		s.persistent = make(map[string]func(net.Conn))
		s.registered = make(map[string]hashRegistration)
		s.mu.Unlock()
		close(s.done)
		for _, ln := range lns {
			_ = ln.Close()
		}
		for _, c := range conns {
			_ = c.Close()
		}
	})
}

// HandleIncoming registers a one-shot handler for hash. When a client later
// connects with that routing hash (plain "hash" or "hash||meta"), the relay
// sends the SOCKS5 success reply and invokes fn with the server-side conn.
// The connection is closed when fn returns. It returns false when the service
// is closed, fn is nil, the hash is invalid, or a handler is already pending.
func (s *Service) HandleIncoming(hash string, fn func(net.Conn)) bool {
	if s == nil || fn == nil || !validHash(hash) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if _, exists := s.handlers[hash]; exists {
		return false
	}
	s.handlers[hash] = fn
	return true
}

// HandleIncomingPersistent registers a handler that serves every client
// connecting with hash (until RemoveIncoming or Close). Used for
// server-buffered broadcasts such as room file fan-out.
func (s *Service) HandleIncomingPersistent(hash string, fn func(net.Conn)) bool {
	if s == nil || fn == nil || !validHash(hash) {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if _, exists := s.persistent[hash]; exists {
		return false
	}
	s.persistent[hash] = fn
	return true
}

// RemoveIncoming drops one-shot and persistent handlers for hash.
func (s *Service) RemoveIncoming(hash string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.handlers, hash)
	delete(s.persistent, hash)
	s.mu.Unlock()
}

// RegisterHash authorizes pairing on hash for ttl, optionally capping the
// transfer at maxBytes (0 uses the service default). It is used when
// RequireRegisteredHash is enabled so only hashes announced by an
// authenticated SI offer can pair.
func (s *Service) RegisterHash(hash string, ttl time.Duration, maxBytes int64) bool {
	if s == nil || !validHash(hash) {
		return false
	}
	if ttl <= 0 {
		ttl = 10 * time.Minute
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if maxBytes <= 0 || maxBytes > s.cfg.MaxFileBytes {
		maxBytes = s.cfg.MaxFileBytes
	}
	now := time.Now()
	s.pruneRegisteredLocked(now)
	s.registered[hash] = hashRegistration{expires: now.Add(ttl), maxBytes: maxBytes}
	return true
}

// UnregisterHash removes a registered routing hash.
func (s *Service) UnregisterHash(hash string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	delete(s.registered, hash)
	s.mu.Unlock()
}

// hashAllowed reports whether hash may pair/serve and the byte cap to apply.
func (s *Service) hashAllowed(hash string) (bool, int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.persistent[hash]; ok {
		if reg, ok := s.registered[hash]; ok && reg.maxBytes > 0 {
			return true, reg.maxBytes
		}
		return true, 0
	}
	if _, ok := s.handlers[hash]; ok {
		if reg, ok := s.registered[hash]; ok && reg.maxBytes > 0 {
			return true, reg.maxBytes
		}
		return true, 0
	}
	if !s.cfg.RequireRegisteredHash {
		if reg, ok := s.registered[hash]; ok && reg.maxBytes > 0 {
			return true, reg.maxBytes
		}
		return true, 0
	}
	reg, ok := s.registered[hash]
	if !ok {
		return false, 0
	}
	if !reg.expires.IsZero() && time.Now().After(reg.expires) {
		delete(s.registered, hash)
		return false, 0
	}
	return true, reg.maxBytes
}

func (s *Service) acceptLoop(ln net.Listener, tlsPort bool) {
	for {
		c, err := ln.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = c.Close()
			return
		}
		s.conns[c] = struct{}{}
		s.mu.Unlock()
		go s.serveConn(c, tlsPort)
	}
}

// swapConn replaces old in the tracked connection set with the TLS-wrapped
// connection after a successful handshake.
func (s *Service) swapConn(old, wrapped net.Conn) {
	s.mu.Lock()
	delete(s.conns, old)
	if !s.closed {
		s.conns[wrapped] = struct{}{}
	}
	s.mu.Unlock()
}

func (s *Service) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Service) closeConn(c net.Conn) {
	if c == nil {
		return
	}
	s.mu.Lock()
	delete(s.conns, c)
	s.mu.Unlock()
	_ = c.Close()
}

func (s *Service) sendFailure(c net.Conn) {
	_ = c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = c.Write(socksFailure)
}

// serveConn owns a connection until it is either handed off as the second
// half of a pair (to the first waiter) or closed here.
func (s *Service) serveConn(raw net.Conn, tlsPort bool) {
	c, token, replyOK, err := s.acceptConn(raw, tlsPort)
	if c != raw && c != nil {
		s.swapConn(raw, c)
	}
	if err != nil {
		s.closeConn(c)
		return
	}
	_ = c.SetDeadline(time.Time{})
	hash := hashFromToken(token)
	if hash == "" {
		if replyOK {
			s.sendFailure(c)
		}
		s.closeConn(c)
		return
	}
	allowed, maxBytes := s.hashAllowed(hash)
	if !allowed {
		if replyOK {
			s.sendFailure(c)
		}
		s.closeConn(c)
		return
	}

	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		s.closeConn(c)
		return
	}
	if pfn, ok := s.persistent[hash]; ok {
		s.mu.Unlock()
		if replyOK {
			_ = c.SetWriteDeadline(time.Now().Add(handshakeTimeout))
			if err := writeFull(c, socksSuccess); err != nil {
				s.closeConn(c)
				return
			}
		}
		_ = c.SetDeadline(time.Now().Add(s.cfg.TransferTimeout))
		func() {
			defer func() {
				if r := recover(); r != nil {
					s.log.Printf("relay: incoming handler panic: %v", r)
				}
			}()
			pfn(c)
		}()
		s.closeConn(c)
		return
	}
	if fn, ok := s.handlers[hash]; ok {
		delete(s.handlers, hash)
		s.mu.Unlock()
		if replyOK {
			_ = c.SetWriteDeadline(time.Now().Add(handshakeTimeout))
			if err := writeFull(c, socksSuccess); err != nil {
				s.closeConn(c)
				return
			}
		}
		_ = c.SetDeadline(time.Now().Add(s.cfg.TransferTimeout))
		func() {
			defer func() {
				if r := recover(); r != nil {
					s.log.Printf("relay: incoming handler panic: %v", r)
				}
			}()
			fn(c)
		}()
		s.closeConn(c)
		return
	}
	if p, ok := s.pending[hash]; ok {
		if s.pairs >= s.cfg.MaxPairs {
			s.mu.Unlock()
			if replyOK {
				s.sendFailure(c)
			}
			s.closeConn(c)
			return
		}
		delete(s.pending, hash)
		s.pairs++
		// The first connection already received its SOCKS success reply when
		// it became pending (if it expected one); only the second gets its
		// reply in runPair.
		select {
		case p.result <- peerConn{conn: c, replyOK: replyOK, maxBytes: maxBytes}:
		default:
			s.pairs--
			s.pending[hash] = p
			s.mu.Unlock()
			if replyOK {
				s.sendFailure(c)
			}
			s.closeConn(c)
			return
		}
		s.mu.Unlock()
		// Ownership of c transfers to the first waiter's runPair.
		return
	}
	if len(s.pending) >= s.cfg.MaxPending {
		s.mu.Unlock()
		if replyOK {
			s.sendFailure(c)
		}
		s.closeConn(c)
		return
	}
	p := &pendingConn{hash: hash, conn: c, result: make(chan peerConn, 1), maxBytes: maxBytes}
	s.pending[hash] = p
	s.mu.Unlock()

	// Send the SOCKS5 CONNECT success reply immediately after releasing s.mu so
	// a stalled peer never blocks other relay connections globally. Receivers
	// need it to send <streamhost-used/> to the initiator; the initiator only
	// dials the relay after that arrives. Raw-token and STARTTLS handshakes
	// carry no SOCKS reply and must receive none.
	if replyOK {
		_ = c.SetWriteDeadline(time.Now().Add(handshakeTimeout))
		if err := writeFull(c, socksSuccess); err != nil {
			s.mu.Lock()
			if cur, ok := s.pending[hash]; ok && cur == p {
				delete(s.pending, hash)
				s.mu.Unlock()
				s.closeConn(c)
				return
			}
			s.mu.Unlock()
			// A second connection already claimed p and incremented s.pairs.
			peer := <-p.result
			if peer.replyOK {
				s.sendFailure(peer.conn)
			}
			s.closeConn(c)
			s.closeConn(peer.conn)
			s.mu.Lock()
			if s.pairs > 0 {
				s.pairs--
			}
			s.mu.Unlock()
			return
		}
	}
	// A second connection for the same hash may already have arrived and
	// delivered itself while we were writing the reply.
	select {
	case peer := <-p.result:
		s.runPair(c, peer, maxBytes)
		return
	default:
	}

	timer := time.NewTimer(s.cfg.PairTTL)
	defer timer.Stop()
	select {
	case peer := <-p.result:
		s.runPair(c, peer, maxBytes)
		return
	case <-timer.C:
		s.mu.Lock()
		if cur, ok := s.pending[hash]; ok && cur == p {
			delete(s.pending, hash)
			s.mu.Unlock()
			s.closeConn(c)
			return
		}
		s.mu.Unlock()
		// The second connection removed the pending entry and delivered its
		// conn to p.result while holding s.mu.
		peer := <-p.result
		s.runPair(c, peer, maxBytes)
		return
	case <-s.done:
		s.mu.Lock()
		if cur, ok := s.pending[hash]; ok && cur == p {
			delete(s.pending, hash)
			s.mu.Unlock()
			s.closeConn(c)
			return
		}
		s.mu.Unlock()
		peer := <-p.result
		s.runPair(c, peer, maxBytes)
		return
	}
}

// runPair joins the pending first connection (a, which has already received
// its SOCKS5 success reply when it expected one) with the second connection
// (b). Only b still needs the success reply, and only when b used SOCKS5;
// writing one to a or to a raw/STARTTLS client would inject stray bytes into
// the file stream.
func (s *Service) runPair(a net.Conn, peer peerConn, limit int64) {
	b := peer.conn
	if peer.maxBytes > 0 && (limit <= 0 || peer.maxBytes < limit) {
		limit = peer.maxBytes
	}
	defer func() {
		s.mu.Lock()
		if s.pairs > 0 {
			s.pairs--
		}
		s.mu.Unlock()
	}()
	if peer.replyOK {
		_ = b.SetWriteDeadline(time.Now().Add(handshakeTimeout))
		if err := writeFull(b, socksSuccess); err != nil {
			s.closeConn(a)
			s.closeConn(b)
			return
		}
	}
	_ = a.SetWriteDeadline(time.Time{})
	_ = b.SetWriteDeadline(time.Time{})
	s.splice(a, b, limit)
}

// splice copies bytes in both directions with deadlines and an aggregate
// per-pair byte cap. When either direction ends or the cap is hit both
// connections are closed.
func (s *Service) splice(a, b net.Conn, maxBytes int64) {
	defer s.closeConn(a)
	defer s.closeConn(b)

	var (
		used  int64
		capMu sync.Mutex
	)
	max := maxBytes
	if max <= 0 {
		max = s.cfg.MaxFileBytes
	}
	if max > s.cfg.MaxFileBytes {
		max = s.cfg.MaxFileBytes
	}
	take := func(n int) (allowed int, exceeded bool) {
		capMu.Lock()
		defer capMu.Unlock()
		if used >= max {
			return 0, true
		}
		rem := max - used
		if int64(n) > rem {
			used = max
			return int(rem), true
		}
		used += int64(n)
		return n, false
	}

	totalDeadline := time.Now().Add(s.cfg.TransferTimeout)
	transfer := func(dst, src net.Conn) {
		buf := make([]byte, 32*1024)
		for {
			deadline := time.Now().Add(s.cfg.IdleTimeout)
			if deadline.After(totalDeadline) {
				deadline = totalDeadline
			}
			_ = src.SetReadDeadline(deadline)
			n, rerr := src.Read(buf)
			if n > 0 {
				allowed, exceeded := take(n)
				if allowed > 0 {
					wdeadline := time.Now().Add(s.cfg.IdleTimeout)
					if wdeadline.After(totalDeadline) {
						wdeadline = totalDeadline
					}
					_ = dst.SetWriteDeadline(wdeadline)
					if _, werr := dst.Write(buf[:allowed]); werr != nil {
						return
					}
				}
				if exceeded {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}

	done := make(chan struct{}, 2)
	go func() {
		transfer(b, a)
		done <- struct{}{}
	}()
	go func() {
		transfer(a, b)
		done <- struct{}{}
	}()
	<-done
	s.closeConn(a)
	s.closeConn(b)
	<-done
}

func isRawTokenStart(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

// acceptConn detects the relay handshake on a freshly accepted connection.
// Plain port: 0x05 starts SOCKS5, an ASCII hex byte starts an unframed legacy
// routing token. TLS port: 0x16 starts a direct TLS session that then speaks
// SOCKS5; an ASCII hex byte is followed by the STARTTLS flow (read raw token,
// write banner, upgrade to TLS, stream). replyOK reports whether the
// connection expects SOCKS5 success replies in its byte stream.
func (s *Service) acceptConn(raw net.Conn, tlsPort bool) (net.Conn, string, bool, error) {
	_ = raw.SetDeadline(time.Now().Add(handshakeTimeout))
	var first [1]byte
	if _, err := io.ReadFull(raw, first[:]); err != nil {
		return raw, "", false, err
	}
	if !tlsPort && first[0] == 0x05 {
		token, err := s.handshake(&prefixConn{Conn: raw, prefix: []byte{0x05}})
		return raw, token, true, err
	}
	if tlsPort && first[0] == 0x16 {
		tlsCfg := s.getTLSConfig()
		if tlsCfg == nil {
			return raw, "", false, errors.New("relay: TLS not configured")
		}
		tc := tls.Server(&prefixConn{Conn: raw, prefix: []byte{0x16}}, tlsCfg)
		_ = tc.SetDeadline(time.Now().Add(handshakeTimeout))
		if err := tc.Handshake(); err != nil {
			return raw, "", false, err
		}
		token, err := s.handshake(tc)
		if err != nil {
			return raw, "", false, err
		}
		return tc, token, true, nil
	}
	if !isRawTokenStart(first[0]) {
		return raw, "", false, errors.New("relay: bad handshake")
	}
	pc := &prefixConn{Conn: raw, prefix: []byte{first[0]}}
	token, err := readRawToken(pc)
	if err != nil {
		return raw, "", false, err
	}
	if !tlsPort {
		return raw, token, false, nil
	}
	_ = raw.SetWriteDeadline(time.Now().Add(handshakeTimeout))
	if err := writeFull(raw, []byte(startTLSBanner)); err != nil {
		return raw, "", false, err
	}
	tlsCfg := s.getTLSConfig()
	if tlsCfg == nil {
		return raw, "", false, errors.New("relay: TLS not configured")
	}
	tc := tls.Server(raw, tlsCfg)
	_ = tc.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := tc.Handshake(); err != nil {
		return raw, "", false, err
	}
	return tc, token, false, nil
}

// readRawToken consumes an unframed legacy routing token. The client writes
// the token and then waits for the server, so the end of the token is the
// short idle gap before any pipelined bytes; the token is bounded in size.
func readRawToken(c net.Conn) (string, error) {
	buf := make([]byte, 0, 512)
	tmp := make([]byte, 512)
	for len(buf) < maxRawTokenBytes {
		_ = c.SetReadDeadline(time.Now().Add(rawTokenIdleTimeout))
		limit := maxRawTokenBytes - len(buf)
		if limit > len(tmp) {
			limit = len(tmp)
		}
		n, err := c.Read(tmp[:limit])
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if len(buf) >= maxRawTokenBytes {
				return "", errors.New("relay: routing token too long")
			}
			continue
		}
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				break
			}
			if errors.Is(err, io.EOF) {
				break
			}
			return "", err
		}
		break
	}
	token := strings.TrimRight(string(buf), "\x00\r\n")
	if strings.TrimSpace(token) == "" {
		return "", errors.New("relay: empty routing token")
	}
	return token, nil
}

func (s *Service) handshake(c net.Conn) (string, error) {
	_ = c.SetDeadline(time.Now().Add(handshakeTimeout))
	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return "", err
	}
	if hdr[0] != 0x05 {
		return "", errors.New("relay: bad socks version")
	}
	nm := int(hdr[1])
	if nm <= 0 {
		return "", errors.New("relay: empty method list")
	}
	methods := make([]byte, nm)
	if _, err := io.ReadFull(c, methods); err != nil {
		return "", err
	}
	hasNoAuth := false
	for _, m := range methods {
		if m == 0x00 {
			hasNoAuth = true
			break
		}
	}
	if !hasNoAuth {
		_, _ = c.Write([]byte{0x05, 0xff})
		return "", errors.New("relay: no acceptable auth method")
	}
	if err := writeFull(c, []byte{0x05, 0x00}); err != nil {
		return "", err
	}

	var req [4]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return "", err
	}
	if req[0] != 0x05 || req[1] != 0x01 {
		s.sendFailure(c)
		return "", errors.New("relay: unsupported socks command")
	}
	var token string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		token = net.IP(ip).String()
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return "", err
		}
		domain := make([]byte, int(lb[0]))
		if _, err := io.ReadFull(c, domain); err != nil {
			return "", err
		}
		token = string(domain)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		token = net.IP(ip).String()
	default:
		s.sendFailure(c)
		return "", errors.New("relay: unsupported address type")
	}
	// Destination port is meaningless for routing tokens but is part of the
	// SOCKS5 CONNECT request and must be consumed.
	var port [2]byte
	if _, err := io.ReadFull(c, port[:]); err != nil {
		return "", err
	}
	_ = binary.BigEndian.Uint16(port[:])
	if hashFromToken(token) == "" {
		s.sendFailure(c)
		return "", errNotHash
	}
	return token, nil
}

// hashFromToken returns the 40-char lowercase hex pairing hash from a routing
// token ("hash" or "hash||meta..."), or "" when invalid.
func hashFromToken(token string) string {
	hash := token
	if i := strings.Index(token, "||"); i >= 0 {
		hash = token[:i]
	}
	if !validHash(hash) {
		return ""
	}
	return hash
}

func validHash(hash string) bool {
	if len(hash) != 40 {
		return false
	}
	for i := 0; i < len(hash); i++ {
		ch := hash[i]
		if !((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f')) {
			return false
		}
	}
	return true
}

func writeFull(w io.Writer, b []byte) error {
	for len(b) > 0 {
		n, err := w.Write(b)
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// ClientConnect performs the SOCKS5 no-auth greeting and CONNECT request with
// token (plain hash for the sender/server direction, or hash||meta for a
// receiver) and consumes the success reply. It is provided for server-side
// senders and tests; the relay package itself has no server/store imports.
func ClientConnect(c net.Conn, token string) error {
	if len(token) > 255 {
		return errors.New("relay: routing token exceeds SOCKS5 domain limit")
	}
	if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		return err
	}
	gr := make([]byte, 2)
	if _, err := io.ReadFull(c, gr); err != nil {
		return err
	}
	if gr[0] != 0x05 || gr[1] != 0x00 {
		return errors.New("relay: SOCKS5 auth rejected")
	}
	req := make([]byte, 0, 7+len(token))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(token)))
	req = append(req, []byte(token)...)
	req = append(req, 0x00, 0x00)
	if _, err := c.Write(req); err != nil {
		return err
	}
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c, hdr); err != nil {
		return err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return errors.New("relay: SOCKS5 connect rejected")
	}
	switch hdr[3] {
	case 0x01:
		_, err := io.ReadFull(c, make([]byte, 6))
		return err
	case 0x03:
		var lb [1]byte
		if _, err := io.ReadFull(c, lb[:]); err != nil {
			return err
		}
		_, err := io.ReadFull(c, make([]byte, int(lb[0])+2))
		return err
	case 0x04:
		_, err := io.ReadFull(c, make([]byte, 18))
		return err
	default:
		return errors.New("relay: bad SOCKS5 reply address type")
	}
}
