// Package server implements Outpost Server's XMPP-style connection handling.
package server

import (
	"bufio"
	"context"
	"crypto/rand"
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
	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const (
	nsClient    = "jabber:client"
	nsStream    = "http://etherx.jabber.org/streams"
	nsSASL      = "urn:ietf:params:xml:ns:xmpp-sasl"
	nsBind      = "urn:ietf:params:xml:ns:xmpp-bind"
	nsSession   = "urn:ietf:params:xml:ns:xmpp-session"
	nsRoster    = "jabber:iq:roster"
	nsPing      = "urn:xmpp:ping"
	nsDiscoInfo = "http://jabber.org/protocol/disco#info"
	nsVersion   = "jabber:iq:version"
	nsVCard     = "vcard-temp"
	nsMuc       = "http://jabber.org/protocol/muc"
	nsMucOwner  = "http://jabber.org/protocol/muc#owner"
	nsMucUser   = "http://jabber.org/protocol/muc#user"
)

type Server struct {
	cfg config.Config
	st  *store.Store
	Log *log.Logger

	mu    sync.Mutex
	conns map[int64]map[*Conn]struct{}
}

func New(cfg config.Config, st *store.Store, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.New(io.Discard, "", 0)
	}
	return &Server{
		cfg:   cfg,
		st:    st,
		Log:   logger,
		conns: make(map[int64]map[*Conn]struct{}),
	}
}

func (s *Server) Config() config.Config { return s.cfg }
func (s *Server) Store() *store.Store   { return s.st }

// Serve accepts connections until ctx is cancelled or the listener fails.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		nc, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			return err
		}
		go s.HandleConn(nc)
	}
}

// HandleConn owns a single client TCP connection for its full lifetime.
func (s *Server) HandleConn(nc net.Conn) {
	c := &Conn{
		srv:       s,
		nc:        nc,
		br:        bufio.NewReaderSize(nc, 32*1024),
		sessionID: randomHex(8),
		streamID:  randomHex(4),
	}
	defer c.cleanup()
	c.readLoop()
}

type Conn struct {
	srv *Server
	nc  net.Conn
	br  *bufio.Reader

	wmu sync.Mutex

	sessionID string
	streamID  string

	authenticated bool
	authUser      *store.User
	bound         bool
	user          *store.User
	resource      string
	fullJID       string
	bareJID       string

	available   bool
	offlineSent bool
	show        string
	status      string
	priority    string

	closed bool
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

func (c *Conn) writeRaw(s string) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	if c.closed {
		return errors.New("connection closed")
	}
	_, err := io.WriteString(c.nc, s)
	return err
}

func (c *Conn) writeNode(n *xmlstream.Node) error {
	if n == nil {
		return nil
	}
	return c.writeRaw(n.Serialize())
}

func (c *Conn) readLoop() {
	r := xmlstream.NewReader(c.br)
	for {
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
			c.handleStanza(tok.Stanza)
		}
		c.wmu.Lock()
		closed := c.closed
		c.wmu.Unlock()
		if closed {
			return
		}
	}
}

func (s *Server) addConn(c *Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.conns[c.user.ID] == nil {
		s.conns[c.user.ID] = make(map[*Conn]struct{})
	}
	s.conns[c.user.ID][c] = struct{}{}
}

func (s *Server) removeConn(c *Conn) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m := s.conns[c.user.ID]; m != nil {
		delete(m, c)
		if len(m) == 0 {
			delete(s.conns, c.user.ID)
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

func (s *Server) onlineUsersLocked() map[int64][]*Conn {
	out := make(map[int64][]*Conn, len(s.conns))
	for uid, m := range s.conns {
		list := make([]*Conn, 0, len(m))
		for c := range m {
			list = append(list, c)
		}
		out[uid] = list
	}
	return out
}

// cleanup runs when a connection ends. It broadcasts unavailable presence.
func (c *Conn) cleanup() {
	if c.closed {
		return
	}
	wasAvailable := c.available
	uid := int64(0)
	if c.user != nil {
		uid = c.user.ID
	}
	c.wmu.Lock()
	c.closed = true
	c.wmu.Unlock()
	if c.bound && uid > 0 {
		if wasAvailable {
			c.srv.broadcastPresence(c, false)
		}
		c.srv.removeConn(c)
	}
	_ = c.nc.Close()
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

var _ = nsMuc
var _ = nsMucOwner
var _ = nsMucUser

func (c *Conn) String() string {
	if c.fullJID != "" {
		return c.fullJID
	}
	return fmt.Sprintf("conn(%s)", c.sessionID)
}
