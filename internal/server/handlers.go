package server

import (
	"bufio"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// handleStanza dispatches one top-level stanza and returns true if the stream
// reader must be reset (after STARTTLS or SASL success).
func (c *Conn) handleStanza(n *xmlstream.Node) bool {
	if n == nil {
		return false
	}
	switch strings.ToLower(n.Local) {
	case "starttls":
		return c.handleStartTLS()
	case "auth":
		return c.handleAuth(n)
	case "iq":
		c.handleIQ(n)
	case "presence":
		c.handlePresence(n)
	case "message":
		c.handleMessage(n)
	}
	return false
}

// onStreamOpen answers a <stream:stream ...> opening tag with the stream
// header and the appropriate features (pre-TLS, pre-auth, or post-auth).
func (c *Conn) onStreamOpen(_ map[string]string) {
	c.stateMu.Lock()
	c.streamID = randomHex(4)
	streamID := c.streamID
	authed := c.authenticated
	tlsStarted := c.tlsStarted
	c.stateMu.Unlock()

	header := fmt.Sprintf(
		`<stream:stream xmlns="jabber:client" xmlns:stream="http://etherx.jabber.org/streams" id="%s" from="%s" version="1.0" xml:lang="en">`,
		streamID, xmlstream.EscapeAttr(c.srv.cfg.Domain),
	)
	var sb strings.Builder
	sb.WriteString(header)
	sb.WriteString("<stream:features>")
	if !authed {
		if !c.srv.tlsRequired() || tlsStarted {
			sb.WriteString(`<mechanisms xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><mechanism>PLAIN</mechanism></mechanisms>`)
		}
		sb.WriteString(`<register xmlns="http://jabber.org/features/iq-register"/>`)
		if c.srv.hasTLS() && !tlsStarted {
			sb.WriteString(`<starttls xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>`)
		}
	} else {
		sb.WriteString(`<bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/><session xmlns="urn:ietf:params:xml:ns:xmpp-session"/>`)
	}
	sb.WriteString("</stream:features>")
	_ = c.writeRaw(sb.String())
}

func (c *Conn) handleStartTLS() bool {
	tlsCfg := c.srv.getTLSConfig()
	c.stateMu.Lock()
	if c.authenticated || c.tlsStarted || tlsCfg == nil || c.closed {
		c.stateMu.Unlock()
		_ = c.writeRaw(`<failure xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>`)
		c.CloseAfterFlush()
		return false
	}
	// Enqueue <proceed/> and close the plaintext send channel so writeLoop
	// flushes it completely and exits before we take ownership of c.nc for TLS.
	var oldDone chan struct{}
	if !c.sendClosed && c.sendCh != nil {
		select {
		case c.sendCh <- `<proceed xmlns="urn:ietf:params:xml:ns:xmpp-tls"/>`:
		default:
			c.stateMu.Unlock()
			c.Close()
			return false
		}
		c.sendClosed = true
		close(c.sendCh)
		oldDone = c.writeDone
	}
	rawConn := c.nc
	c.stateMu.Unlock()

	if oldDone != nil {
		<-oldDone
	}
	if c.isClosed() {
		return false
	}

	tlsConn := tls.Server(rawConn, tlsCfg)
	// Publish tlsConn on c.nc before Handshake so Shutdown/Close interrupts it.
	c.stateMu.Lock()
	if c.closed {
		c.stateMu.Unlock()
		_ = tlsConn.Close()
		return false
	}
	c.nc = tlsConn
	c.stateMu.Unlock()

	_ = tlsConn.SetDeadline(time.Now().Add(tlsHandshakeTimeout))
	if err := tlsConn.Handshake(); err != nil {
		c.srv.Log.Printf("starttls handshake failed remote=%s: %v", c.remoteAddr(), err)
		c.Close()
		return false
	}
	_ = tlsConn.SetDeadline(time.Time{})

	newSendCh := make(chan string, sendQueueCap)
	newWriteDone := make(chan struct{})
	c.stateMu.Lock()
	if c.closed {
		c.stateMu.Unlock()
		close(newSendCh)
		close(newWriteDone)
		_ = tlsConn.Close()
		return false
	}
	c.tlsStarted = true
	c.sendCh = newSendCh
	c.sendClosed = false
	c.writeDone = newWriteDone
	c.stateMu.Unlock()

	go c.writeLoop(tlsConn, newSendCh, newWriteDone)
	c.br = bufio.NewReaderSize(tlsConn, 32*1024)
	return true
}

func (c *Conn) saslFailure(condition string, custom string) {
	if custom != "" {
		_ = c.writeRaw(fmt.Sprintf(`<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><custom-error/><text>%s</text></failure>`, xmlstream.EscapeText(custom)))
		return
	}
	_ = c.writeRaw(fmt.Sprintf(`<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><%s/></failure>`, condition))
}

func (c *Conn) recordAuthFailure() {
	c.stateMu.Lock()
	c.authFailures++
	tooMany := c.authFailures >= maxAuthAttempts
	c.stateMu.Unlock()
	if tooMany {
		c.CloseAfterFlush()
	}
}

func (c *Conn) handleAuth(n *xmlstream.Node) bool {
	c.stateMu.Lock()
	authed := c.authenticated
	tlsStarted := c.tlsStarted
	c.stateMu.Unlock()
	if authed {
		return false
	}
	if c.srv.tlsRequired() && !tlsStarted {
		c.saslFailure("", "A secure (TLS) connection is required.")
		c.CloseAfterFlush()
		return false
	}
	ip := peerHost(c.remoteAddr())
	limiter := c.srv.getAuthLimiter()
	if !limiter.allow(ip, "") {
		c.srv.Log.Printf("auth rate-limited remote=%s", c.remoteAddr())
		c.saslFailure("temporary-auth-failure", "")
		c.CloseAfterFlush()
		return false
	}
	mech := strings.ToUpper(strings.TrimSpace(n.Get("mechanism")))
	if mech != "PLAIN" {
		limiter.recordFailure(ip, "")
		c.saslFailure("invalid-mechanism", "")
		c.recordAuthFailure()
		return false
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(n.Text))
	if err != nil {
		limiter.recordFailure(ip, "")
		c.saslFailure("incorrect-encoding", "")
		c.recordAuthFailure()
		return false
	}
	parts := strings.Split(string(decoded), "\x00")
	if len(parts) < 3 {
		limiter.recordFailure(ip, "")
		c.saslFailure("not-authorized", "")
		c.recordAuthFailure()
		return false
	}
	login := parts[1]
	password := parts[2]
	deviceID := strings.TrimSpace(n.Get("deviceid"))
	if deviceID == "" && len(parts) >= 5 {
		deviceID = strings.TrimSpace(parts[4])
	}

	if !limiter.allow(ip, login) {
		c.srv.Log.Printf("auth rate-limited user=%q remote=%s", login, c.remoteAddr())
		c.saslFailure("temporary-auth-failure", "")
		c.CloseAfterFlush()
		return false
	}

	user, err := c.srv.st.VerifyPassword(login, password)
	if err != nil {
		limiter.recordFailure(ip, login)
		c.srv.Log.Printf("auth failed user=%q remote=%s", login, c.remoteAddr())
		c.saslFailure("not-authorized", "")
		c.recordAuthFailure()
		return false
	}
	limiter.resetAccount(login)

	userCopy := *user
	c.stateMu.Lock()
	c.authenticated = true
	c.authUser = &userCopy
	c.deviceID = deviceID
	c.stateMu.Unlock()

	detail := loginDetail(c.srv.cfg, user, deviceID)
	// Official client reads Detail attribute; older clients read chardata.
	_ = c.writeRaw(fmt.Sprintf(
		`<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl" Detail="%s">%s</success>`,
		xmlstream.EscapeAttr(detail), xmlstream.EscapeText(detail),
	))
	return true
}

func sanitizeResource(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "om"
	}
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case ' ', '\t', '\r', '\n', '/', '<', '>', '&', '"', '\'', '^', '|':
			continue
		default:
			if count >= 64 {
				break
			}
			b.WriteRune(r)
			count++
		}
	}
	out := b.String()
	if out == "" {
		return "om"
	}
	return out
}

func normalizeShow(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "chat", "away", "xa", "dnd":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return ""
	}
}

func (c *Conn) replyIQResult(req *xmlstream.Node, payload *xmlstream.Node) {
	snap := c.snapshot()
	r := xmlstream.New("iq", "type", "result", "id", req.Get("id"), "from", c.srv.cfg.Domain)
	if snap.fullJID != "" {
		r.Set("to", snap.fullJID)
	}
	if payload != nil {
		r.AddChild(payload)
	}
	_ = c.writeNode(r)
}

func (c *Conn) replyIQError(req *xmlstream.Node, errType, condition string) {
	snap := c.snapshot()
	e := xmlstream.New("iq", "type", "error", "id", req.Get("id"), "from", c.srv.cfg.Domain)
	if snap.fullJID != "" {
		e.Set("to", snap.fullJID)
	}
	errNode := xmlstream.New("error", "type", errType)
	errNode.AddChild(xmlstream.NewNS(condition, nsStanzas))
	e.AddChild(errNode)
	_ = c.writeNode(e)
}

func (c *Conn) handleIQ(n *xmlstream.Node) {
	snap := c.snapshot()
	if !snap.authenticated {
		return
	}
	typ := strings.ToLower(strings.TrimSpace(n.Get("type")))
	for _, ch := range n.Children {
		switch strings.ToLower(ch.Local) {
		case "bind":
			if typ == "set" {
				c.handleBind(n, ch)
				return
			}
		case "session":
			if typ == "set" {
				c.replyIQResult(n, nil)
				return
			}
		case "ping":
			if typ == "get" {
				c.replyIQResult(n, nil)
				return
			}
		case "query":
			switch ch.Space {
			case nsRoster:
				if !snap.bound || !snap.hasUser {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "get" {
					c.handleRosterGet(n, ch)
					return
				}
				c.replyIQError(n, "cancel", "service-unavailable")
				return
			case nsDiscoInfo:
				if typ == "get" {
					c.handleDiscoInfo(n)
					return
				}
			case nsVersion:
				if typ == "get" {
					c.handleVersion(n)
					return
				}
			case nsMucOwner, nsMucAdmin:
				if c.handleMucIQ(n, ch, typ) {
					return
				}
				c.replyIQError(n, "cancel", "service-unavailable")
				return
			case nsDiscoItems:
				if typ == "get" && c.handleDiscoItemsIQ(n, ch) {
					return
				}
			case nsByteStreams:
				if c.handleByteStreamIQ(n, ch, typ) {
					return
				}
			case nsOutpostSearch:
				if !snap.bound || !snap.hasUser {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "get" {
					c.handleSearchIQ(n, ch, snap)
					return
				}
			case nsOutpostUnfurl:
				if !snap.bound || !snap.hasUser {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "get" {
					c.handleUnfurlIQ(n, ch)
					return
				}
			case nsOutpostFileFetch:
				if !snap.bound || !snap.hasUser {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "set" || typ == "get" {
					c.handleFileFetchIQ(n, ch, snap)
					return
				}
			case nsOutpostPassword:
				if !snap.bound || !snap.hasUser {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "set" {
					c.handlePasswordIQ(n, ch, snap)
					return
				}
			case nsOutpostSessions:
				if !snap.bound || !snap.hasUser {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "get" || typ == "set" {
					c.handleSessionsIQ(n, ch, typ, snap)
					return
				}
			}
		case "si":
			if c.handleSIQ(n, ch) {
				return
			}
		case "vcard":
			if !snap.bound || !snap.hasUser {
				c.replyIQError(n, "auth", "not-authorized")
				return
			}
			if typ == "get" {
				c.handleVCardGet(n, ch)
				return
			}
			if typ == "set" {
				c.handleVCardSet(n, ch)
				return
			}
		}
	}
	if typ == "get" || typ == "set" {
		c.replyIQError(n, "cancel", "service-unavailable")
	}
}

func (c *Conn) handleBind(iq, bindNode *xmlstream.Node) {
	c.stateMu.Lock()
	if c.authUser == nil {
		c.stateMu.Unlock()
		c.replyIQError(iq, "auth", "not-authorized")
		return
	}
	if c.bound {
		c.stateMu.Unlock()
		c.replyIQError(iq, "cancel", "not-allowed")
		return
	}
	u := *c.authUser
	deviceID := c.deviceID
	c.stateMu.Unlock()

	if reqDev := strings.TrimSpace(iq.Get("deviceid")); reqDev != "" {
		deviceID = reqDev
	}
	res := "om"
	if r := bindNode.Child("resource"); r != nil {
		if s := strings.TrimSpace(r.Text); s != "" {
			res = sanitizeResource(s)
		}
	}
	bareJID := c.srv.cfg.UserJID(u.ID)
	fullJID := bareJID + "/" + res
	remoteLogout := strings.TrimSpace(iq.Get("remotelogout")) == "1"

	// Atomically check for duplicate resources (or collect sessions to evict)
	// and register the bound connection under Server.mu.
	var toEvict []*Conn
	c.srv.mu.Lock()
	existing := c.srv.conns[u.ID]
	for other := range existing {
		if other == c {
			continue
		}
		if remoteLogout {
			toEvict = append(toEvict, other)
			continue
		}
		if other.snapshot().resource == res {
			c.srv.mu.Unlock()
			c.replyIQError(iq, "cancel", "conflict")
			return
		}
	}
	if c.srv.conns[u.ID] == nil {
		c.srv.conns[u.ID] = make(map[*Conn]struct{})
	}
	c.stateMu.Lock()
	c.user = &u
	c.bareJID = bareJID
	c.resource = res
	c.fullJID = fullJID
	c.deviceID = deviceID
	c.bound = true
	c.stateMu.Unlock()
	c.srv.conns[u.ID][c] = struct{}{}
	c.srv.mu.Unlock()

	for _, other := range toEvict {
		other.Close()
	}

	jidNode := xmlstream.NewNS("jid", nsBind)
	jidNode.Text = fullJID
	b := xmlstream.NewNS("bind", nsBind)
	b.AddChild(jidNode)
	reply := xmlstream.New("iq",
		"type", "result",
		"id", iq.Get("id"),
		"from", bareJID,
		"to", fullJID,
		"sid", c.sessionID,
		"nid", "0",
		"deviceid", deviceID,
		"ismob", "0",
	)
	reply.AddChild(b)
	_ = c.writeNode(reply)
}

func (c *Conn) handleRosterGet(iq, _ *xmlstream.Node) {
	snap := c.snapshot()
	users, err := c.srv.st.ListActiveUsers()
	q := xmlstream.NewNS("query", nsRoster)
	if err == nil {
		for i := range users {
			u := &users[i]
			if u.ID == snap.user.ID {
				continue
			}
			item := xmlstream.NewNS("item", nsRoster,
				"jid", c.srv.cfg.UserJID(u.ID)+"/om",
				"name", u.DisplayName,
				"subscription", "both",
			)
			if u.PersonalMessage != "" {
				item.Set("pmsg", u.PersonalMessage)
			}
			if u.PhotoKey != "" {
				item.Set("pk", u.PhotoKey)
			}
			if u.Title != "" {
				item.Set("title", u.Title)
			}
			g := xmlstream.NewNS("group", nsRoster)
			g.Text = u.GroupName
			item.AddChild(g)
			q.AddChild(item)
		}
	}
	nowUTC := time.Now().UTC().Format("2006-01-02 15:04:05")
	reply := xmlstream.New("iq",
		"type", "result",
		"id", iq.Get("id"),
		"from", c.srv.cfg.Domain,
		"to", snap.fullJID,
		"fullrefresh", "1",
		"userupdateddate", nowUTC,
		"groupupdateddate", nowUTC,
		"refreshdate", nowUTC,
	)
	reply.AddChild(q)
	_ = c.writeNode(reply)
	c.sendPresenceSnapshot(iq.Get("minify") == "1", iq.Get("syncpersonalmessage") == "1")
	c.srv.sendRoomList(c)
}

func (c *Conn) sendPresenceSnapshot(minify, syncPmsg bool) {
	snap := c.snapshot()
	msg := xmlstream.New("message",
		"type", "custom",
		"to", snap.fullJID,
		"from", snap.bareJID,
		"mt", "5",
		"cmd", "46",
		"sid", c.sessionID,
	)
	if minify {
		msg.Set("minify", "1")
	}
	if syncPmsg {
		msg.Set("syncpersonalmessage", "1")
	}
	body := xmlstream.New("body")
	body.Text = c.srv.presenceSnapshotBody(c)
	msg.AddChild(body)
	_ = c.writeNode(msg)
}

func formatCmd46Record(snap connSnapshot) string {
	pmsg := snap.status
	if pmsg == "" {
		pmsg = snap.user.PersonalMessage
	}
	full := presenceReplaceData(snap.bareJID) + "/" + presenceReplaceData(snap.resource)
	return full + "^" + presenceReplaceData(snap.show) + "^" + presenceReplaceData(pmsg) + "^" + presenceReplaceData(snap.user.PhotoKey)
}

func (s *Server) presenceSnapshotBody(self *Conn) string {
	selfSnap := self.snapshot()
	all := s.allConns()
	var recs []string
	seen := map[int64]bool{}
	for _, cn := range all {
		if cn == self {
			continue
		}
		snap := cn.snapshot()
		if !snap.available || !snap.hasUser || snap.user.ID == selfSnap.user.ID {
			continue
		}
		if seen[snap.user.ID] {
			continue
		}
		seen[snap.user.ID] = true
		recs = append(recs, formatCmd46Record(snap))
	}
	recs = append(recs, formatCmd46Record(selfSnap))
	return strings.Join(recs, "|")
}

func (s *Server) allConns() []*Conn {
	s.mu.Lock()
	var out []*Conn
	for _, m := range s.conns {
		for c := range m {
			out = append(out, c)
		}
	}
	s.mu.Unlock()
	type entry struct {
		c   *Conn
		uid int64
	}
	entries := make([]entry, len(out))
	for i, c := range out {
		entries[i] = entry{c: c, uid: c.snapshot().user.ID}
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].uid != entries[j].uid {
			return entries[i].uid < entries[j].uid
		}
		return entries[i].c.sessionID < entries[j].c.sessionID
	})
	for i, e := range entries {
		out[i] = e.c
	}
	return out
}

func (c *Conn) handleDiscoInfo(n *xmlstream.Node) {
	if c.srv.handleStreamerDiscoInfo(c, n) {
		return
	}
	q := xmlstream.NewNS("query", nsDiscoInfo)
	q.AddChild(xmlstream.NewNS("identity", nsDiscoInfo, "category", "server", "type", "im", "name", c.srv.cfg.CompanyName))
	for _, f := range []string{
		nsDiscoInfo,
		"http://jabber.org/protocol/disco#items",
		"http://jabber.org/protocol/muc",
		nsRoster,
		nsVersion,
		nsVCard,
		nsPing,
		"http://jabber.org/protocol/si",
		"http://jabber.org/protocol/bytestreams",
		nsOutpostSearch,
		nsOutpostUnfurl,
		nsOutpostPassword,
		nsOutpostSessions,
	} {
		q.AddChild(xmlstream.NewNS("feature", nsDiscoInfo, "var", f))
	}
	c.replyIQResult(n, q)
}

func (c *Conn) handleVersion(n *xmlstream.Node) {
	q := xmlstream.NewNS("query", nsVersion)
	name := xmlstream.NewNS("name", nsVersion)
	name.Text = c.srv.cfg.CompanyName
	ver := xmlstream.NewNS("ver", nsVersion)
	ver.Text = c.srv.cfg.ServerVersion
	osNode := xmlstream.NewNS("os", nsVersion)
	osNode.Text = "Windows"
	q.AddChild(name)
	q.AddChild(ver)
	q.AddChild(osNode)
	c.replyIQResult(n, q)
}

func (s *Server) liveUserStatus(uid int64) string {
	for _, cn := range s.connsOf(uid) {
		snap := cn.snapshot()
		if snap.available {
			if snap.show != "" {
				return snap.show
			}
			return "Online"
		}
	}
	return "F"
}

func (c *Conn) handleVCardGet(n, vcReq *xmlstream.Node) {
	snap := c.snapshot()
	target := &snap.user
	if to := strings.TrimSpace(n.Get("to")); to != "" {
		bare, _, domain, _ := splitJID(to)
		if domain != "" && !strings.EqualFold(domain, c.srv.cfg.Domain) {
			c.replyIQError(n, "cancel", "item-not-found")
			return
		}
		id := numericUserID(bare)
		if id <= 0 {
			c.replyIQError(n, "cancel", "item-not-found")
			return
		}
		u, err := c.srv.st.GetActiveUserByID(id)
		if err != nil {
			c.replyIQError(n, "cancel", "item-not-found")
			return
		}
		target = u
	}

	// <filter> inside <vCard> is an EXCLUSION list (OM.OMLinkServerPro.decompiled.cs:57733-57883).
	excluded := map[string]bool{}
	if vcReq != nil {
		if flt := vcReq.Child("filter"); flt != nil {
			for _, ch := range flt.Children {
				excluded[strings.ToLower(ch.Local)] = true
			}
		}
	}

	vc := xmlstream.NewNS("vCard", nsVCard)
	add := func(tag, value string, omitEmpty bool) {
		if excluded[strings.ToLower(tag)] {
			return
		}
		if omitEmpty && value == "" {
			return
		}
		ch := xmlstream.NewNS(tag, nsVCard)
		ch.Text = value
		vc.AddChild(ch)
	}
	add("FN", target.DisplayName, true)
	add("NICKNAME", target.DisplayName, true)
	add("GENDER", target.Gender, false)
	add("GROUPNAME", target.GroupName, true)
	add("TITLE", target.Title, true)
	add("EMAIL", target.Email, true)
	add("MOBILE_PHONE", target.Phone, true)
	add("USERNAME", target.Username, false)
	add("USERSTATUS", c.srv.liveUserStatus(target.ID), false)
	add("PHOTOKEY", target.PhotoKey, true)
	add("PHOTO", target.PhotoData, true)

	reply := xmlstream.New("iq",
		"type", "result",
		"id", n.Get("id"),
		"from", c.srv.cfg.UserJID(target.ID),
		"to", snap.fullJID,
	)
	reply.AddChild(vc)
	_ = c.writeNode(reply)
}

func (c *Conn) handleVCardSet(n, vc *xmlstream.Node) {
	snap := c.snapshot()
	if vc != nil && snap.hasUser {
		u := snap.user
		getText := func(tag string) (string, bool) {
			for _, ch := range vc.Children {
				if strings.EqualFold(ch.Local, tag) {
					return ch.Text, true
				}
			}
			return "", false
		}
		if v, ok := getText("NICKNAME"); ok {
			u.DisplayName = v
		}
		if v, ok := getText("GENDER"); ok {
			u.Gender = v
		}
		if v, ok := getText("TITLE"); ok {
			u.Title = v
		}
		if v, ok := getText("EMAIL"); ok {
			u.Email = v
		}
		if v, ok := getText("MOBILE_PHONE"); ok {
			u.Phone = v
		}
		explicitPhotoKey := false
		if v, ok := getText("PHOTOKEY"); ok {
			u.PhotoKey = strings.TrimSpace(v)
			explicitPhotoKey = true
		}
		if v, ok := getText("PHOTO"); ok {
			v = strings.TrimSpace(v)
			if v != "" && c.srv.cfg.MaxPhotoBytes > 0 {
				maxEncoded := (c.srv.cfg.MaxPhotoBytes*4)/3 + 16
				if int64(len(v)) > maxEncoded {
					c.replyIQError(n, "cancel", "not-allowed")
					return
				}
				if decoded, err := base64.StdEncoding.DecodeString(v); err == nil {
					if int64(len(decoded)) > c.srv.cfg.MaxPhotoBytes {
						c.replyIQError(n, "cancel", "not-allowed")
						return
					}
				} else if int64(len(v)) > c.srv.cfg.MaxPhotoBytes {
					c.replyIQError(n, "cancel", "not-allowed")
					return
				}
			}
			u.PhotoData = v
			if !explicitPhotoKey {
				if v == "" {
					u.PhotoKey = ""
				} else {
					sum := sha256.Sum256([]byte(v))
					u.PhotoKey = hex.EncodeToString(sum[:8])
				}
			}
		}
		if err := c.srv.st.UpdateProfile(u); err == nil {
			c.srv.updateUserSnapshot(&u)
			updatedSnap := c.snapshot()
			if updatedSnap.available {
				c.srv.broadcastProfileUpdate(c, updatedSnap)
			}
		}
	}
	c.replyIQResult(n, nil)
}

func (c *Conn) handlePresence(n *xmlstream.Node) {
	snap := c.snapshot()
	if !snap.bound || !snap.hasUser {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	typ := strings.ToLower(strings.TrimSpace(n.Get("type")))
	if to != "" {
		// Directed presence: room joins/leaves and probes (muc.go).
		c.handleDirectedPresence(n)
		return
	}
	if typ != "" && typ != "unavailable" && typ != "invisible" {
		return
	}

	invisible := typ == "invisible"
	available := typ == ""
	show := ""
	if sn := n.Child("show"); sn != nil {
		show = normalizeShow(sn.Text)
	}
	statusNode := n.Child("status")
	priorityNode := n.Child("priority")

	c.stateMu.Lock()
	firstPresence := !c.offlineSent
	statusChanged := false
	if statusNode != nil {
		c.status = strings.TrimSpace(statusNode.Text)
		statusChanged = true
	} else if firstPresence && c.status == "" && c.user != nil && c.user.PersonalMessage != "" {
		c.status = c.user.PersonalMessage
	}
	if priorityNode != nil {
		c.priority = strings.TrimSpace(priorityNode.Text)
	}
	c.show = show
	c.available = available
	c.invisible = invisible
	newStatus := c.status
	uid := c.user.ID
	if statusChanged && (available || invisible) && c.user != nil {
		c.user.PersonalMessage = newStatus
	}
	newSnap := c.snapshotLocked()
	c.stateMu.Unlock()

	if statusChanged && (available || invisible) {
		if err := c.srv.st.UpdatePersonalMessage(uid, newStatus); err == nil {
			if fresh, err := c.srv.st.GetUserByID(uid); err == nil {
				c.srv.updateUserSnapshot(fresh)
				newSnap = c.snapshot()
			}
		}
	}

	// Echo presence change to own other sessions.
	c.srv.broadcastOwnPresence(c, newSnap)

	// Broadcast to peers: available goes out immediately; unavailable/invisible
	// only broadcasts unavailable if the user has no other available sessions.
	if available {
		c.srv.broadcastPresenceSnapshot(newSnap, true)
	} else if !c.srv.hasAvailableSession(uid, c) {
		c.srv.broadcastPresenceSnapshot(newSnap, false)
	}

	// On initial presence (available OR invisible), replay offline messages
	// BEFORE marking the connection ready for live DM delivery.
	if (available || invisible) && firstPresence {
		c.drainOfflineAndMarkReady(uid)
	}
}

func presenceNodeFromSnapshot(snap connSnapshot, available bool, invisibleEcho bool) *xmlstream.Node {
	p := xmlstream.New("presence", "from", snap.fullJID)
	if invisibleEcho {
		p.Set("type", "invisible")
		return p
	}
	if !available {
		p.Set("type", "unavailable")
		return p
	}
	if snap.show != "" {
		s := xmlstream.New("show")
		s.Text = snap.show
		p.AddChild(s)
	}
	if snap.status != "" {
		s := xmlstream.New("status")
		s.Text = snap.status
		p.AddChild(s)
	}
	if snap.priority != "" {
		pr := xmlstream.New("priority")
		pr.Text = snap.priority
		p.AddChild(pr)
	}
	if snap.user.PhotoKey != "" {
		upd := xmlstream.NewNS("x", nsVCardUpdate)
		ph := xmlstream.NewNS("photo", nsVCardUpdate)
		ph.Text = snap.user.PhotoKey
		upd.AddChild(ph)
		p.AddChild(upd)
	}
	return p
}

func (s *Server) broadcastOwnPresence(from *Conn, snap connSnapshot) {
	base := presenceNodeFromSnapshot(snap, snap.available, snap.invisible)
	for _, cn := range s.connsOf(snap.user.ID) {
		if cn == from {
			continue
		}
		targetSnap := cn.snapshot()
		if !targetSnap.ready && !targetSnap.bound {
			continue
		}
		cp := base.Clone()
		cp.Set("to", targetSnap.fullJID)
		_ = cn.writeNode(cp)
	}
}

func (s *Server) broadcastPresenceSnapshot(snap connSnapshot, available bool) {
	base := presenceNodeFromSnapshot(snap, available, false)
	for _, cn := range s.allConns() {
		targetSnap := cn.snapshot()
		if !targetSnap.hasUser || targetSnap.user.ID == snap.user.ID || !targetSnap.available {
			continue
		}
		cp := base.Clone()
		cp.Set("to", targetSnap.fullJID)
		_ = cn.writeNode(cp)
	}
}

func (s *Server) broadcastProfileUpdate(from *Conn, snap connSnapshot) {
	base := presenceNodeFromSnapshot(snap, true, false)
	base.Set("profile", "1")
	for _, cn := range s.allConns() {
		if cn == from {
			continue
		}
		targetSnap := cn.snapshot()
		if !targetSnap.hasUser || !targetSnap.available {
			continue
		}
		cp := base.Clone()
		cp.Set("to", targetSnap.fullJID)
		_ = cn.writeNode(cp)
	}
}

// drainOfflineAndMarkReady replays queued offline messages in FIFO order and
// only marks the connection ready for live delivery once the queue is empty,
// guaranteeing offline messages always arrive before live messages and are
// deleted only after being queued for write.
func (c *Conn) drainOfflineAndMarkReady(uid int64) {
	for {
		if c.isClosed() {
			return
		}
		c.srv.offlineMu.Lock()
		msgs, err := c.srv.st.ListOffline(uid)
		if err != nil || len(msgs) == 0 {
			c.stateMu.Lock()
			c.offlineSent = true
			c.ready = !c.closed
			c.stateMu.Unlock()
			c.srv.offlineMu.Unlock()
			return
		}
		c.srv.offlineMu.Unlock()

		snap := c.snapshot()
		sentIDs := make([]int64, 0, len(msgs))
		writeFailed := false
		for _, m := range msgs {
			node, err := xmlstream.Parse(m.Stanza)
			if err != nil {
				// Drop corrupted row so it cannot poison future logins.
				sentIDs = append(sentIDs, m.Seq)
				continue
			}
			node.Set("to", snap.fullJID)
			stamp := m.CreatedAt
			if stamp == "" {
				stamp = time.Now().UTC().Format(time.RFC3339)
			}
			node.Set("dt", stamp)
			if node.Child("delay") == nil {
				delay := xmlstream.NewNS("delay", nsDelay, "from", c.srv.cfg.Domain, "stamp", stamp)
				node.AddChild(delay)
			}
			if err := c.writeNode(node); err != nil {
				writeFailed = true
				break
			}
			sentIDs = append(sentIDs, m.Seq)
		}
		if len(sentIDs) > 0 {
			_ = c.srv.st.DeleteOfflineIDs(uid, sentIDs)
		}
		if writeFailed {
			return
		}
	}
}

func findXEvent(n *xmlstream.Node) *xmlstream.Node {
	for _, ch := range n.Children {
		if strings.EqualFold(ch.Local, "x") && strings.EqualFold(ch.Space, nsXEvent) {
			return ch
		}
	}
	return nil
}

func isOwnEchoEvent(xEvent *xmlstream.Node) bool {
	if xEvent == nil {
		return false
	}
	for _, tag := range []string{"displayed", "acknowledge", "acknowledged", "reacted", "voted"} {
		if xEvent.Child(tag) != nil {
			return true
		}
	}
	return false
}

func isDeliveryReceiptEvent(xEvent *xmlstream.Node) bool {
	if xEvent == nil {
		return false
	}
	for _, tag := range []string{"delivered", "serverdelivered", "composing"} {
		if xEvent.Child(tag) != nil {
			return true
		}
	}
	return false
}

func (c *Conn) sendServerDelivered(req *xmlstream.Node, self connSnapshot, recipientBare string) {
	msgID := strings.TrimSpace(req.Get("id"))
	if rep := req.Child("replace"); rep != nil {
		if rid := strings.TrimSpace(rep.Get("id")); rid != "" {
			msgID = rid
		}
	}
	rcpt := xmlstream.New("message",
		"type", "chat",
		"from", recipientBare,
		"to", self.fullJID,
	)
	if mt := req.Get("mtable"); mt != "" {
		rcpt.Set("mtable", mt)
	}
	ev := xmlstream.NewNS("x", nsXEvent)
	ev.AddChild(xmlstream.NewNS("serverdelivered", nsXEvent))
	idNode := xmlstream.NewNS("id", nsXEvent)
	idNode.Text = msgID
	ev.AddChild(idNode)
	rcpt.AddChild(ev)
	_ = c.writeNode(rcpt)
}

func (c *Conn) handleMessage(n *xmlstream.Node) {
	self := c.snapshot()
	if !self.bound || !self.hasUser {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	cmd := strings.TrimSpace(n.Get("cmd"))
	mt := strings.TrimSpace(n.Get("mt"))

	// Extension hooks (Phase 5A/5B/5C). Each returns true when the stanza is
	// owned by that subsystem and must not reach the generic DM relay.
	if c.handleRoomCommand(n, self, cmd) {
		return
	}
	if c.handleHistoryCommand(n, self, cmd, mt) {
		return
	}
	if c.handleFileCommand(n, self, cmd, mt) {
		return
	}
	if to == "" {
		return
	}
	bare, _, domain, res := splitJID(to)
	if strings.Contains(strings.ToLower(domain), "conference.") {
		// Group chat / rooms (muc.go).
		c.handleRoomMessage(n, self)
		return
	}
	if domain == "" || !strings.EqualFold(domain, c.srv.cfg.Domain) {
		return
	}
	targetID := numericUserID(bare)
	if targetID <= 0 {
		return
	}

	msgType := strings.ToLower(strings.TrimSpace(n.Get("type")))
	bodyNode := n.Child("body")
	hasBody := bodyNode != nil && bodyNode.Text != ""
	xEvent := findXEvent(n)
	hasReplace := n.Child("replace") != nil
	hasCmdOrMT := n.Has("cmd") || n.Has("mt")

	isEphemeralTyping := msgType == "chat" && !hasBody && xEvent == nil && !hasReplace && !hasCmdOrMT
	isSkipOffline := isEphemeralTyping || (!hasBody && isDeliveryReceiptEvent(xEvent))
	echoWithSessionID := isOwnEchoEvent(xEvent)

	// Verify target user exists and is active before routing or receipting.
	if targetID != self.user.ID {
		if _, err := c.srv.st.GetActiveUserByID(targetID); err != nil {
			return
		}
	}

	if targetID != self.user.ID {
		if !c.srv.authorizeMessageEvent(self, "dm", historyDMKey(self.user.ID, targetID), n) {
			return
		}
	}

	// Persist direct message events (Phase 5B history hook).
	c.srv.recordDirectMessage(self, n, targetID, bare)

	// Emit <serverdelivered/> receipt on non-empty chat messages.
	if msgType == "chat" && hasBody && targetID != self.user.ID {
		c.sendServerDelivered(n, self, bare)
	}

	clone := n.Clone()
	clone.Set("from", self.fullJID)

	deliverLive := func() bool {
		delivered := false
		for _, rc := range c.srv.connsOfReady(targetID) {
			if rc == c {
				continue
			}
			rcSnap := rc.snapshot()
			if res != "" && rcSnap.resource != res {
				continue
			}
			cp := clone.Clone()
			cp.Set("to", rcSnap.fullJID)
			if err := rc.writeNode(cp); err == nil {
				delivered = true
			}
		}
		return delivered
	}

	delivered := deliverLive()

	if targetID == self.user.ID {
		return
	}

	// Echo to sender's other sessions, preserving the original recipient 'to'.
	for _, sc := range c.srv.connsOfReady(self.user.ID) {
		if sc == c {
			continue
		}
		cp := clone.Clone()
		cp.Set("to", to)
		if echoWithSessionID {
			cp.Set("sessionid", c.sessionID)
		}
		_ = sc.writeNode(cp)
	}

	if !delivered && !isSkipOffline {
		c.srv.offlineMu.Lock()
		// Re-check under offlineMu in case target finished offline drain concurrently.
		if !deliverLive() {
			cp := clone.Clone()
			cp.Set("to", bare)
			_ = c.srv.st.QueueOffline(targetID, self.fullJID, cp.Serialize())
		}
		c.srv.offlineMu.Unlock()
	}
}
