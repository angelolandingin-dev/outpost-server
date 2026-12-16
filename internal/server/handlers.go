package server

import (
	"encoding/base64"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

func (c *Conn) handleStanza(n *xmlstream.Node) {
	if n == nil {
		return
	}
	switch strings.ToLower(n.Local) {
	case "auth":
		c.handleAuth(n)
	case "iq":
		c.handleIQ(n)
	case "presence":
		c.handlePresence(n)
	case "message":
		c.handleMessage(n)
	}
}

// onStreamOpen answers a <stream:stream ...> opening tag with the stream
// header and the appropriate features (pre-auth or post-auth).
func (c *Conn) onStreamOpen(_ map[string]string) {
	c.streamID = randomHex(4)
	header := fmt.Sprintf(
		`<stream:stream xmlns="jabber:client" xmlns:stream="http://etherx.jabber.org/streams" id="%s" from="%s" version="1.0" xml:lang="en">`,
		c.streamID, xmlstream.EscapeAttr(c.srv.cfg.Domain),
	)
	var features string
	if !c.authenticated {
		features = `<stream:features><mechanisms xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><mechanism>PLAIN</mechanism></mechanisms><register xmlns="http://jabber.org/features/iq-register"/></stream:features>`
	} else {
		features = `<stream:features><bind xmlns="urn:ietf:params:xml:ns:xmpp-bind"/><session xmlns="urn:ietf:params:xml:ns:xmpp-session"/></stream:features>`
	}
	_ = c.writeRaw(header + features)
}

func (c *Conn) saslFailure(condition string, custom string) {
	if custom != "" {
		_ = c.writeRaw(fmt.Sprintf(`<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><not-authorized/><text>%s</text></failure>`, xmlstream.EscapeText(custom)))
		return
	}
	_ = c.writeRaw(fmt.Sprintf(`<failure xmlns="urn:ietf:params:xml:ns:xmpp-sasl"><%s/></failure>`, condition))
}

func (c *Conn) handleAuth(n *xmlstream.Node) {
	if c.authenticated {
		return
	}
	mech := strings.ToUpper(strings.TrimSpace(n.Get("mechanism")))
	if mech != "PLAIN" {
		c.saslFailure("invalid-mechanism", "")
		return
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(n.Text))
	if err != nil {
		c.saslFailure("incorrect-encoding", "")
		return
	}
	parts := strings.Split(string(decoded), "\x00")
	if len(parts) < 3 {
		c.saslFailure("not-authorized", "")
		return
	}
	login := parts[1]
	password := strings.Join(parts[2:], "\x00")
	user, err := c.srv.st.VerifyPassword(login, password)
	if err != nil {
		c.srv.Log.Printf("auth failed user=%q remote=%s", login, c.nc.RemoteAddr())
		c.saslFailure("not-authorized", "")
		return
	}
	c.authenticated = true
	c.authUser = user
	detail := loginDetail(c.srv.cfg, user)
	// The official client reads the Detail attribute; older Outpost builds read
	// chardata, so send both representations of the same settings string.
	_ = c.writeRaw(fmt.Sprintf(
		`<success xmlns="urn:ietf:params:xml:ns:xmpp-sasl" Detail="%s">%s</success>`,
		xmlstream.EscapeAttr(detail), xmlstream.EscapeText(detail),
	))
}

func sanitizeResource(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "om"
	}
	var b strings.Builder
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\n', '/', '<', '>', '&', '"', '\'':
			continue
		default:
			b.WriteRune(r)
		}
	}
	out := b.String()
	if out == "" {
		return "om"
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func (c *Conn) replyIQResult(req *xmlstream.Node, payload *xmlstream.Node) {
	r := xmlstream.New("iq", "type", "result", "id", req.Get("id"), "from", c.srv.cfg.Domain)
	if c.fullJID != "" {
		r.Set("to", c.fullJID)
	}
	if payload != nil {
		r.AddChild(payload)
	}
	_ = c.writeNode(r)
}

func (c *Conn) replyIQError(req *xmlstream.Node, errType, condition string) {
	e := xmlstream.New("iq", "type", "error", "id", req.Get("id"), "from", c.srv.cfg.Domain)
	if c.fullJID != "" {
		e.Set("to", c.fullJID)
	}
	errNode := xmlstream.New("error", "type", errType)
	errNode.AddChild(xmlstream.NewNS(condition, "urn:ietf:params:xml:ns:xmpp-stanzas"))
	e.AddChild(errNode)
	_ = c.writeNode(e)
}

func (c *Conn) handleIQ(n *xmlstream.Node) {
	if !c.authenticated {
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
				if c.user == nil {
					c.replyIQError(n, "auth", "not-authorized")
					return
				}
				if typ == "get" {
					c.handleRosterGet(n, ch)
					return
				}
				c.replyIQResult(n, nil)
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
			case nsMucOwner:
				if typ == "get" {
					c.replyIQError(n, "cancel", "service-unavailable")
					return
				}
				if typ == "set" {
					c.replyIQError(n, "cancel", "service-unavailable")
					return
				}
			case "http://jabber.org/protocol/si", "http://jabber.org/protocol/bytestreams":
				// File transfer routing: addressed peer-to-peer IQs are relayed later.
				// Until SI relay is implemented, silently drop addressed IQs and
				// answer bare server queries with service-unavailable.
				if strings.TrimSpace(n.Get("to")) == "" {
					c.replyIQError(n, "cancel", "service-unavailable")
					return
				}
				return
			}
		case "vcard":
			if typ == "get" && c.user != nil {
				c.handleVCardGet(n)
				return
			}
			if typ == "set" && c.user != nil {
				c.handleVCardSet(n)
				return
			}
		}
	}
	if typ == "get" || typ == "set" {
		c.replyIQResult(n, nil)
	}
}

func (c *Conn) handleBind(iq, bindNode *xmlstream.Node) {
	if c.authUser == nil {
		c.replyIQError(iq, "auth", "not-authorized")
		return
	}
	res := "om"
	if r := bindNode.Child("resource"); r != nil {
		if s := strings.TrimSpace(r.Text); s != "" {
			res = sanitizeResource(s)
		}
	}
	u := c.authUser
	c.user = u
	c.bareJID = c.srv.cfg.UserJID(u.ID)
	c.resource = res
	c.fullJID = c.bareJID + "/" + res
	c.bound = true
	c.srv.addConn(c)

	jidNode := xmlstream.NewNS("jid", nsBind)
	jidNode.Text = c.fullJID
	b := xmlstream.NewNS("bind", nsBind)
	b.AddChild(jidNode)
	reply := xmlstream.New("iq",
		"type", "result",
		"id", iq.Get("id"),
		"from", c.bareJID,
		"to", c.fullJID,
		"sid", c.sessionID,
		"nid", "0",
		"deviceid", iq.Get("deviceid"),
		"ismob", "0",
	)
	reply.AddChild(b)
	_ = c.writeNode(reply)
}

func (c *Conn) handleRosterGet(iq, _ *xmlstream.Node) {
	users, err := c.srv.st.ListUsers()
	q := xmlstream.NewNS("query", nsRoster)
	if err == nil {
		for i := range users {
			u := &users[i]
			if u.ID == c.user.ID {
				continue
			}
			item := xmlstream.New("item",
				"jid", c.srv.cfg.UserJID(u.ID),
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
			if u.GroupName != "" {
				g := xmlstream.New("group")
				g.Text = u.GroupName
				item.AddChild(g)
			}
			q.AddChild(item)
		}
	}
	c.replyIQResult(iq, q)
	c.sendPresenceSnapshot(iq.Get("minify") == "1", iq.Get("syncpersonalmessage") == "1")
}

func (c *Conn) sendPresenceSnapshot(minify, syncPmsg bool) {
	msg := xmlstream.New("message",
		"type", "custom",
		"to", c.fullJID,
		"from", c.bareJID,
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

func (s *Server) presenceSnapshotBody(self *Conn) string {
	all := s.allConns()
	var recs []string
	seen := map[int64]bool{}
	for _, cn := range all {
		if cn == self || !cn.available || cn.user == nil || cn.user.ID == self.user.ID {
			continue
		}
		if seen[cn.user.ID] {
			continue
		}
		seen[cn.user.ID] = true
		pmsg := cn.status
		if pmsg == "" {
			pmsg = cn.user.PersonalMessage
		}
		recs = append(recs, cn.fullJID+"^"+cn.show+"^"+presenceReplaceData(pmsg)+"^"+cn.user.PhotoKey)
	}
	selfPmsg := self.status
	if selfPmsg == "" {
		selfPmsg = self.user.PersonalMessage
	}
	recs = append(recs, self.fullJID+"^"+self.show+"^"+presenceReplaceData(selfPmsg)+"^"+self.user.PhotoKey)
	return strings.Join(recs, "|")
}

func (s *Server) allConns() []*Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []*Conn
	for _, m := range s.conns {
		for c := range m {
			out = append(out, c)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].user.ID != out[j].user.ID {
			return out[i].user.ID < out[j].user.ID
		}
		return out[i].sessionID < out[j].sessionID
	})
	return out
}

func (c *Conn) handleDiscoInfo(n *xmlstream.Node) {
	q := xmlstream.NewNS("query", nsDiscoInfo)
	q.AddChild(xmlstream.New("identity", "category", "server", "type", "im", "name", c.srv.cfg.CompanyName))
	for _, f := range []string{
		nsDiscoInfo,
		"http://jabber.org/protocol/disco#items",
		"http://jabber.org/protocol/muc",
		"jabber:iq:roster",
		"jabber:iq:version",
		"vcard-temp",
		nsPing,
		"http://jabber.org/protocol/si",
		"http://jabber.org/protocol/bytestreams",
	} {
		q.AddChild(xmlstream.New("feature", "var", f))
	}
	c.replyIQResult(n, q)
}

func (c *Conn) handleVersion(n *xmlstream.Node) {
	q := xmlstream.NewNS("query", nsVersion)
	name := xmlstream.New("name")
	name.Text = c.srv.cfg.CompanyName
	ver := xmlstream.New("ver")
	ver.Text = c.srv.cfg.ServerVersion
	osNode := xmlstream.New("os")
	osNode.Text = "Windows"
	q.AddChild(name)
	q.AddChild(ver)
	q.AddChild(osNode)
	c.replyIQResult(n, q)
}

func (c *Conn) handleVCardGet(n *xmlstream.Node) {
	target := c.user
	if to := strings.TrimSpace(n.Get("to")); to != "" {
		if id := numericUserID(bareOf(to)); id > 0 {
			if u, err := c.srv.st.GetUserByID(id); err == nil {
				target = u
			}
		}
	}
	vc := xmlstream.NewNS("vCard", nsVCard)
	add := func(tag, value string) {
		if value == "" {
			return
		}
		ch := xmlstream.New(tag)
		ch.Text = value
		vc.AddChild(ch)
	}
	add("FN", target.DisplayName)
	add("NICKNAME", target.DisplayName)
	add("GROUPNAME", target.GroupName)
	add("TITLE", target.Title)
	if target.Email != "" {
		em := xmlstream.New("EMAIL")
		em.Text = target.Email
		vc.AddChild(em)
	}
	add("MOBILE_PHONE", target.Phone)
	add("PHOTOKEY", target.PhotoKey)
	reply := xmlstream.New("iq", "type", "result", "id", n.Get("id"), "from", c.srv.cfg.UserJID(target.ID), "to", c.fullJID)
	reply.AddChild(vc)
	_ = c.writeNode(reply)
}

func (c *Conn) handleVCardSet(n *xmlstream.Node) {
	var vc *xmlstream.Node
	for _, ch := range n.Children {
		if strings.EqualFold(ch.Local, "vcard") {
			vc = ch
			break
		}
	}
	if vc != nil && c.user != nil {
		u := *c.user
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
		if v, ok := getText("TITLE"); ok {
			u.Title = v
		}
		if v, ok := getText("EMAIL"); ok {
			u.Email = v
		}
		if v, ok := getText("MOBILE_PHONE"); ok {
			u.Phone = v
		}
		if err := c.srv.st.UpdateProfile(u.ID, u.DisplayName, u.GroupName, u.Email, u.Phone, u.Title, u.PhotoKey, u.PersonalMessage); err == nil {
			c.user = &u
			c.authUser = &u
		}
	}
	c.replyIQResult(n, nil)
}

func (c *Conn) handlePresence(n *xmlstream.Node) {
	if !c.bound || c.user == nil {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	typ := strings.ToLower(strings.TrimSpace(n.Get("type")))
	if to != "" {
		// Directed presence (room joins, probes) is handled once rooms exist.
		return
	}
	available := typ != "unavailable"
	show := ""
	if sn := n.Child("show"); sn != nil {
		show = strings.ToLower(strings.TrimSpace(sn.Text))
	}
	statusChanged := false
	if st := n.Child("status"); st != nil {
		c.status = strings.TrimSpace(st.Text)
		statusChanged = true
	}
	if pr := n.Child("priority"); pr != nil {
		c.priority = strings.TrimSpace(pr.Text)
	}
	c.show = show
	c.available = available
	if statusChanged && available {
		if err := c.srv.st.UpdatePersonalMessage(c.user.ID, c.status); err == nil {
			c.user.PersonalMessage = c.status
		}
	}
	c.srv.broadcastPresence(c, available)
	if available && !c.offlineSent {
		c.offlineSent = true
		c.flushOffline()
	}
}

// presenceNode builds a presence stanza from c for broadcast.
func (c *Conn) presenceNode(available bool) *xmlstream.Node {
	p := xmlstream.New("presence", "from", c.fullJID)
	if !available {
		p.Set("type", "unavailable")
		return p
	}
	if c.show != "" {
		s := xmlstream.New("show")
		s.Text = c.show
		p.AddChild(s)
	}
	if c.status != "" {
		s := xmlstream.New("status")
		s.Text = c.status
		p.AddChild(s)
	}
	if c.priority != "" {
		pr := xmlstream.New("priority")
		pr.Text = c.priority
		p.AddChild(pr)
	}
	return p
}

func (s *Server) broadcastPresence(from *Conn, available bool) {
	base := from.presenceNode(available)
	for _, cn := range s.allConns() {
		if cn == from || cn.user == nil || cn.user.ID == from.user.ID || !cn.available {
			continue
		}
		cp := base.Clone()
		cp.Set("to", cn.fullJID)
		_ = cn.writeNode(cp)
	}
}

func (c *Conn) flushOffline() {
	msgs, err := c.srv.st.TakeOffline(c.user.ID)
	if err != nil || len(msgs) == 0 {
		return
	}
	for _, m := range msgs {
		node, err := xmlstream.Parse(m.Stanza)
		if err != nil {
			continue
		}
		node.Set("to", c.fullJID)
		_ = c.writeNode(node)
	}
}

func (c *Conn) handleMessage(n *xmlstream.Node) {
	if !c.bound || c.user == nil {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	if to == "" {
		// Server-directed commands (pin sync GET, room list sync) have no 'to'.
		return
	}
	bare, _, domain, res := splitJID(to)
	if strings.Contains(strings.ToLower(domain), "conference.") {
		// Group chat / rooms are implemented in the room subsystem.
		return
	}
	targetID := numericUserID(bare)
	if targetID <= 0 {
		return
	}
	clone := n.Clone()
	clone.Set("from", c.fullJID)
	clone.Del("to")

	delivered := false
	for _, rc := range c.srv.connsOf(targetID) {
		if rc == c {
			continue
		}
		if res != "" && !strings.EqualFold(rc.resource, res) {
			continue
		}
		cp := clone.Clone()
		cp.Set("to", rc.fullJID)
		_ = rc.writeNode(cp)
		delivered = true
	}
	if targetID == c.user.ID {
		return
	}
	// Relay a copy to the sender's other sessions so multi-session clients stay in sync.
	for _, sc := range c.srv.connsOf(c.user.ID) {
		if sc == c {
			continue
		}
		cp := clone.Clone()
		cp.Set("to", sc.fullJID)
		_ = sc.writeNode(cp)
	}
	if !delivered {
		cp := clone.Clone()
		cp.Set("to", bare)
		_ = c.srv.st.QueueOffline(targetID, c.fullJID, cp.Serialize())
	}
}

var _ = store.ErrUserNotFound
var _ = strconv.Itoa
