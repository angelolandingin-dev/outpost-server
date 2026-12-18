package server

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const (
	mucTimeLayout     = "2006-01-02 15:04:05"
	mucMaxPinBytes    = 8 << 10
	mucMaxNickRunes   = 64
	mucMaxRoomNameLen = 255
)

// mucPresenceMu serializes room occupancy transitions (join/leave/delete/kick/
// config removal/cleanup) across connections so occupant presence broadcasts
// cannot be reordered or miss a concurrent join. Each Conn's joinedRooms map is
// still protected by Conn.stateMu.
var mucPresenceMu sync.Mutex

func mucNowUTC() string {
	return time.Now().UTC().Format(mucTimeLayout)
}

func mucTruncateRunes(s string, max int) string {
	if max <= 0 || utf8.RuneCountInString(s) <= max {
		return s
	}
	n := 0
	for i := range s {
		if n == max {
			return s[:i]
		}
		n++
	}
	return s
}

func mucClampBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func mucSanitizeNick(s string) string {
	s = strings.TrimSpace(s)
	var b strings.Builder
	count := 0
	for _, r := range s {
		if r == utf8.RuneError || r < 0x20 || r == 0x7f {
			continue
		}
		switch r {
		case '/', '\\', '<', '>', '&', '"', '\'':
			continue
		}
		if count >= mucMaxNickRunes {
			break
		}
		b.WriteRune(r)
		count++
	}
	return strings.TrimSpace(b.String())
}

func mucBit(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

func mucBoolValue(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "1", "true", "yes":
		return true
	default:
		return false
	}
}

func mucSanitizeListField(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == ',' || r == '|' || r == '^' || r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// mucBumpTime returns prev advanced to now, or one second past prev when the
// clock has not moved yet, so stored updated_at values strictly increase.
func mucBumpTime(prev string) string {
	now := mucNowUTC()
	if strings.TrimSpace(prev) == "" || now > prev {
		return now
	}
	if t, err := time.ParseInLocation(mucTimeLayout, prev, time.UTC); err == nil {
		return t.Add(time.Second).UTC().Format(mucTimeLayout)
	}
	return now
}

// mucParseRoomJID validates a directed presence/message/IQ target against
// conference.<Domain> and returns the canonical lowercase bare room JID plus
// the optional resource.
func (s *Server) mucParseRoomJID(jid string) (roomBare, resource string, ok bool) {
	jid = strings.TrimSpace(jid)
	if jid == "" {
		return "", "", false
	}
	bare, local, domain, res := splitJID(jid)
	if bare == "" || local == "" || domain == "" {
		return "", "", false
	}
	if strings.ContainsAny(local, ",|^ \t\r\n") {
		return "", "", false
	}
	if !strings.EqualFold(domain, "conference."+strings.TrimSpace(s.cfg.Domain)) {
		return "", "", false
	}
	return strings.ToLower(bare), res, true
}

// mucUserIDFromJID maps a numeric user JID (or bare local part) to a server
// user id, rejecting other domains and non-numeric local parts.
func (s *Server) mucUserIDFromJID(jid string) int64 {
	jid = strings.TrimSpace(jid)
	if jid == "" {
		return 0
	}
	_, local, domain, _ := splitJID(jid)
	if local == "" {
		return 0
	}
	if domain != "" && !strings.EqualFold(domain, strings.TrimSpace(s.cfg.Domain)) {
		return 0
	}
	id, err := strconv.ParseInt(local, 10, 64)
	if err != nil || id <= 0 {
		return 0
	}
	return id
}

type mucOccupant struct {
	conn   *Conn
	nick   string
	uid    int64
	full   string
	closed bool
}

func (c *Conn) mucJoinedNick(roomKey string) (string, bool) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()
	nick, ok := c.joinedRooms[roomKey]
	return nick, ok
}

// mucOnlineConns returns all live bound sessions of a user (including bound
// connections that have not yet completed initial presence). Control traffic
// such as room invites, config relays, and pins uses this; groupchat message
// fan-out and offline decisions use connsOfReady.
func (s *Server) mucOnlineConns(uid int64) []*Conn {
	all := s.connsOf(uid)
	out := make([]*Conn, 0, len(all))
	for _, cn := range all {
		snap := cn.snapshot()
		if snap.closed || snap.fullJID == "" {
			continue
		}
		out = append(out, cn)
	}
	return out
}

// mucConnectionsInRoom snapshots every live bound connection currently joined
// to roomKey. Callers must NOT hold any Conn.stateMu while calling it.
func (s *Server) mucConnectionsInRoom(roomKey string) []mucOccupant {
	all := s.allConns()
	out := make([]mucOccupant, 0)
	for _, cn := range all {
		cn.stateMu.Lock()
		nick, ok := cn.joinedRooms[roomKey]
		if ok {
			snap := cn.snapshotLocked()
			if snap.fullJID != "" {
				out = append(out, mucOccupant{
					conn:   cn,
					nick:   nick,
					uid:    snap.user.ID,
					full:   snap.fullJID,
					closed: snap.closed,
				})
			}
		}
		cn.stateMu.Unlock()
	}
	return out
}

func (c *Conn) mucSendPresenceError(roomBare, nick, errType, condition string) {
	snap := c.snapshot()
	if !snap.bound || snap.fullJID == "" {
		return
	}
	from := roomBare
	if nick != "" {
		from = roomBare + "/" + nick
	}
	p := xmlstream.New("presence", "type", "error", "from", from, "to", snap.fullJID)
	errNode := xmlstream.New("error", "type", errType)
	errNode.AddChild(xmlstream.NewNS(condition, nsStanzas))
	p.AddChild(errNode)
	_ = c.writeNode(p)
}

func (c *Conn) mucSendMessageError(from, toFull, id, errType, condition string) {
	if toFull == "" {
		return
	}
	attrs := []string{"from", from, "to", toFull, "type", "error"}
	if id != "" {
		attrs = append(attrs, "id", id)
	}
	m := xmlstream.New("message", attrs...)
	errNode := xmlstream.New("error", "type", errType)
	errNode.AddChild(xmlstream.NewNS(condition, nsStanzas))
	m.AddChild(errNode)
	_ = c.writeNode(m)
}

func (c *Conn) mucSendIQError(req *xmlstream.Node, from, errType, condition string) {
	if strings.TrimSpace(from) == "" {
		from = c.srv.cfg.Domain
	}
	snap := c.snapshot()
	iq := xmlstream.New("iq", "type", "error", "id", req.Get("id"), "from", from)
	if snap.fullJID != "" {
		iq.Set("to", snap.fullJID)
	}
	errNode := xmlstream.New("error", "type", errType)
	errNode.AddChild(xmlstream.NewNS(condition, nsStanzas))
	iq.AddChild(errNode)
	_ = c.writeNode(iq)
}

func (c *Conn) mucSendIQResult(req *xmlstream.Node, from, toFull string, payload *xmlstream.Node) {
	iq := xmlstream.New("iq", "type", "result", "id", req.Get("id"), "from", from)
	if toFull != "" {
		iq.Set("to", toFull)
	}
	if payload != nil {
		iq.AddChild(payload)
	}
	_ = c.writeNode(iq)
}

func (s *Server) mucJoinBroadcast(joiner *Conn, roomKey, nick string) {
	jin := joiner.snapshot()
	if jin.fullJID == "" {
		return
	}
	mucPresenceMu.Lock()
	defer mucPresenceMu.Unlock()

	joiner.stateMu.Lock()
	if joiner.joinedRooms == nil {
		joiner.joinedRooms = make(map[string]string)
	}
	prevNick, existed := joiner.joinedRooms[roomKey]
	joiner.joinedRooms[roomKey] = nick
	joiner.stateMu.Unlock()
	if existed && prevNick == nick {
		return
	}

	occ := s.mucConnectionsInRoom(roomKey)
	if existed && prevNick != "" && prevNick != nick {
		for _, oc := range occ {
			if oc.conn == joiner || oc.closed || oc.full == "" {
				continue
			}
			p := xmlstream.New("presence", "from", roomKey+"/"+prevNick, "type", "unavailable", "to", oc.full)
			_ = oc.conn.writeNode(p)
		}
	}

	seenNick := make(map[string]bool)
	for _, oc := range occ {
		if oc.closed || oc.full == "" {
			continue
		}
		if oc.conn != joiner && oc.nick != "" && !seenNick[oc.nick] {
			seenNick[oc.nick] = true
			p := xmlstream.New("presence", "from", roomKey+"/"+oc.nick, "to", jin.fullJID)
			_ = joiner.writeNode(p)
		}
		if oc.conn != joiner {
			p2 := xmlstream.New("presence", "from", roomKey+"/"+nick, "to", oc.full)
			_ = oc.conn.writeNode(p2)
		}
	}
}

func mucUnavailablePresence(roomBare, nick, toFull, targetBare, actorBare, reason string) *xmlstream.Node {
	attrs := []string{"from", roomBare + "/" + nick, "type", "unavailable"}
	if toFull != "" {
		attrs = append(attrs, "to", toFull)
	}
	p := xmlstream.New("presence", attrs...)
	x := xmlstream.NewNS("x", nsMucUser)
	item := xmlstream.NewNS("item", nsMucUser, "affiliation", "none", "role", "none")
	if targetBare != "" {
		item.Set("jid", targetBare)
	}
	if actorBare != "" {
		item.AddChild(xmlstream.NewNS("actor", nsMucUser, "jid", actorBare))
	}
	if reason != "" {
		r := xmlstream.NewNS("reason", nsMucUser)
		r.Text = reason
		item.AddChild(r)
	}
	x.AddChild(item)
	p.AddChild(x)
	return p
}

// mucRemoveRoomOccupants clears room occupancy for targetUIDs and notifies
// both removed members and remaining room occupants with unavailable presence.
func (s *Server) mucRemoveRoomOccupants(roomBare string, targetUIDs map[int64]bool, fallbackNick map[int64]string, actorBare, reason string) {
	if len(targetUIDs) == 0 {
		return
	}
	mucPresenceMu.Lock()
	defer mucPresenceMu.Unlock()

	occ := s.mucConnectionsInRoom(roomBare)
	nicks := make(map[int64]string, len(targetUIDs))
	for _, oc := range occ {
		if !targetUIDs[oc.uid] || oc.nick == "" {
			continue
		}
		if _, ok := nicks[oc.uid]; !ok {
			nicks[oc.uid] = oc.nick
		}
	}
	for uid := range targetUIDs {
		if nicks[uid] == "" {
			n := mucSanitizeNick(fallbackNick[uid])
			if n == "" {
				n = strconv.FormatInt(uid, 10)
			}
			nicks[uid] = n
		}
	}

	for uid := range targetUIDs {
		for _, cn := range s.connsOf(uid) {
			cn.stateMu.Lock()
			delete(cn.joinedRooms, roomBare)
			cn.stateMu.Unlock()
		}
	}

	for uid, nick := range nicks {
		targetBare := s.cfg.UserJID(uid)
		base := mucUnavailablePresence(roomBare, nick, "", targetBare, actorBare, reason)
		sent := make(map[*Conn]bool)
		for _, oc := range occ {
			if oc.closed || oc.full == "" || sent[oc.conn] {
				continue
			}
			sent[oc.conn] = true
			cp := base.Clone()
			cp.Set("to", oc.full)
			_ = oc.conn.writeNode(cp)
		}
		for _, cn := range s.mucOnlineConns(uid) {
			if sent[cn] {
				continue
			}
			cnSnap := cn.snapshot()
			if cnSnap.closed || cnSnap.fullJID == "" {
				continue
			}
			sent[cn] = true
			cp := base.Clone()
			cp.Set("to", cnSnap.fullJID)
			_ = cn.writeNode(cp)
		}
	}
}

func (s *Server) mucRelayInvite(roomBare, inviterBare string, targetID int64, reason string) {
	base := xmlstream.New("message", "type", "normal", "from", roomBare)
	x := xmlstream.NewNS("x", nsMucUser)
	inv := xmlstream.NewNS("invite", nsMucUser, "from", inviterBare)
	r := xmlstream.NewNS("reason", nsMucUser)
	r.Text = reason
	inv.AddChild(r)
	x.AddChild(inv)
	base.AddChild(x)

	delivered := false
	for _, rc := range s.mucOnlineConns(targetID) {
		rcSnap := rc.snapshot()
		if rcSnap.closed || rcSnap.fullJID == "" {
			continue
		}
		cp := base.Clone()
		cp.Set("to", rcSnap.fullJID)
		if err := rc.writeNode(cp); err == nil {
			delivered = true
		}
	}
	if delivered {
		return
	}
	s.offlineMu.Lock()
	defer s.offlineMu.Unlock()
	for _, rc := range s.mucOnlineConns(targetID) {
		rcSnap := rc.snapshot()
		if rcSnap.closed || rcSnap.fullJID == "" {
			continue
		}
		cp := base.Clone()
		cp.Set("to", rcSnap.fullJID)
		if err := rc.writeNode(cp); err == nil {
			delivered = true
			break
		}
	}
	if !delivered {
		cp := base.Clone()
		cp.Set("to", s.cfg.UserJID(targetID))
		_ = s.st.QueueOffline(targetID, roomBare, cp.Serialize())
	}
}

func (c *Conn) mucHandleAddInviteCommand(n *xmlstream.Node, self connSnapshot, roomBare string) {
	bodyNode := n.Child("body")
	body := ""
	if bodyNode != nil {
		body = bodyNode.Text
	}
	if strings.TrimSpace(body) == "" {
		return
	}
	entries := strings.FieldsFunc(body, func(r rune) bool { return r == ';' || r == ',' })
	for _, entry := range entries {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		target := entry
		if idx := strings.Index(entry, "||"); idx >= 0 {
			target = strings.TrimSpace(entry[idx+2:])
		}
		targetBare := bareOf(target)
		uid := c.srv.mucUserIDFromJID(targetBare)
		if uid <= 0 || uid == self.user.ID {
			continue
		}
		if _, err := c.srv.st.GetActiveUserByID(uid); err != nil {
			continue
		}
		if err := c.srv.st.EnsureRoomMember(roomBare, uid, "M"); err != nil {
			continue
		}
		c.srv.mucRelayInvite(roomBare, self.bareJID, uid, "")
	}
}

// handleDirectedPresence handles a <presence> carrying a 'to' attribute:
// room joins/leaves (to=<room>@conference.<domain>/<nick>) and probes.
func (c *Conn) handleDirectedPresence(n *xmlstream.Node) {
	if n == nil {
		return
	}
	snap := c.snapshot()
	if !snap.bound || !snap.hasUser {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	if to == "" {
		return
	}
	roomBare, res, ok := c.srv.mucParseRoomJID(to)
	if !ok {
		return
	}
	typ := strings.ToLower(strings.TrimSpace(n.Get("type")))
	if typ != "" && typ != "available" && typ != "unavailable" {
		return
	}

	nick := mucSanitizeNick(res)
	if nick == "" {
		nick = mucSanitizeNick(snap.user.DisplayName)
	}
	if nick == "" {
		local := snap.bareJID
		if i := strings.IndexByte(local, '@'); i >= 0 {
			local = local[:i]
		}
		nick = mucSanitizeNick(local)
	}
	if nick == "" {
		nick = "User"
	}

	if typ == "unavailable" {
		if res == "" && strings.TrimSpace(n.Get("chatroom")) == "1" {
			c.mucHandleRoomDelete(snap, roomBare)
			return
		}
		c.mucHandleRoomLeave(snap, roomBare, res, nick)
		return
	}

	room, err := c.srv.st.GetRoom(roomBare)
	if err != nil && !errors.Is(err, store.ErrRoomNotFound) {
		c.mucSendPresenceError(roomBare, nick, "wait", "internal-server-error")
		return
	}
	needsCreate := errors.Is(err, store.ErrRoomNotFound) || (err == nil && (room == nil || !room.IsActive))
	if needsCreate {
		if strings.TrimSpace(n.Get("owner")) != "1" {
			c.mucSendPresenceError(roomBare, nick, "auth", "registration-required")
			return
		}
		name := strings.TrimSpace(n.Get("chatroomname"))
		if name == "" {
			name = roomBare
			if i := strings.IndexByte(name, '@'); i >= 0 {
				name = name[:i]
			}
		}
		name = mucTruncateRunes(name, mucMaxRoomNameLen)
		newRoom := store.Room{
			Key:        roomBare,
			Name:       name,
			AdminOnly:  false,
			AllowLeave: true,
			CreatedBy:  snap.user.ID,
			UpdatedAt:  mucNowUTC(),
			IsActive:   true,
		}
		if err := c.srv.st.CreateRoom(newRoom, snap.user.ID); err != nil {
			c.mucSendPresenceError(roomBare, nick, "wait", "internal-server-error")
			return
		}
	} else {
		member, err := c.srv.st.GetRoomMember(roomBare, snap.user.ID)
		if err != nil || member == nil || !member.IsActive {
			c.mucSendPresenceError(roomBare, nick, "auth", "registration-required")
			return
		}
	}
	c.srv.mucJoinBroadcast(c, roomBare, nick)
}

func (c *Conn) mucHandleRoomDelete(snap connSnapshot, roomBare string) {
	room, err := c.srv.st.GetRoom(roomBare)
	if err != nil || room == nil || !room.IsActive {
		mucPresenceMu.Lock()
		c.stateMu.Lock()
		delete(c.joinedRooms, roomBare)
		c.stateMu.Unlock()
		mucPresenceMu.Unlock()
		return
	}
	member, err := c.srv.st.GetRoomMember(roomBare, snap.user.ID)
	if err != nil || member == nil || !member.IsActive || member.Role != "O" {
		c.mucSendPresenceError(roomBare, "", "auth", "forbidden")
		return
	}
	if err := c.srv.st.SetRoomActive(roomBare, false); err != nil {
		c.mucSendPresenceError(roomBare, "", "wait", "internal-server-error")
		return
	}

	mucPresenceMu.Lock()
	defer mucPresenceMu.Unlock()
	occ := c.srv.mucConnectionsInRoom(roomBare)
	deleterNotified := false
	for _, oc := range occ {
		oc.conn.stateMu.Lock()
		delete(oc.conn.joinedRooms, roomBare)
		oc.conn.stateMu.Unlock()
		if oc.closed || oc.full == "" {
			continue
		}
		nick := oc.nick
		if nick == "" {
			nick = mucSanitizeNick(snap.user.DisplayName)
			if nick == "" {
				nick = "User"
			}
		}
		p := xmlstream.New("presence", "from", roomBare+"/"+nick, "type", "unavailable", "to", oc.full)
		_ = oc.conn.writeNode(p)
		if oc.conn == c {
			deleterNotified = true
		}
	}
	c.stateMu.Lock()
	delete(c.joinedRooms, roomBare)
	c.stateMu.Unlock()
	if !deleterNotified && snap.fullJID != "" && !c.isClosed() {
		nick := mucSanitizeNick(snap.user.DisplayName)
		if nick == "" {
			nick = "User"
		}
		p := xmlstream.New("presence", "from", roomBare+"/"+nick, "type", "unavailable", "to", snap.fullJID)
		_ = c.writeNode(p)
	}
}

func (c *Conn) mucHandleRoomLeave(snap connSnapshot, roomBare, res, fallbackNick string) {
	room, err := c.srv.st.GetRoom(roomBare)
	if err != nil || room == nil || !room.IsActive {
		mucPresenceMu.Lock()
		c.stateMu.Lock()
		delete(c.joinedRooms, roomBare)
		c.stateMu.Unlock()
		mucPresenceMu.Unlock()
		return
	}
	leaveNick := ""
	if jn, ok := c.mucJoinedNick(roomBare); ok && jn != "" {
		leaveNick = jn
	} else {
		leaveNick = mucSanitizeNick(res)
	}
	if leaveNick == "" {
		leaveNick = fallbackNick
	}
	if leaveNick == "" {
		leaveNick = "User"
	}

	member, err := c.srv.st.GetRoomMember(roomBare, snap.user.ID)
	if err != nil || member == nil || !member.IsActive {
		// Not an active member: clear local occupancy and tell any remaining occupants.
		mucPresenceMu.Lock()
		occ := c.srv.mucConnectionsInRoom(roomBare)
		c.stateMu.Lock()
		delete(c.joinedRooms, roomBare)
		c.stateMu.Unlock()
		for _, oc := range occ {
			if oc.closed || oc.full == "" || oc.conn == c {
				continue
			}
			p := xmlstream.New("presence", "from", roomBare+"/"+leaveNick, "type", "unavailable", "to", oc.full)
			_ = oc.conn.writeNode(p)
		}
		mucPresenceMu.Unlock()
		return
	}

	if member.Role != "O" && member.Role != "A" {
		if !room.AllowLeave {
			c.mucSendPresenceError(roomBare, leaveNick, "auth", "forbidden")
			return
		}
	} else if member.Role == "O" {
		if members, err := c.srv.st.ListRoomMembers(roomBare); err == nil {
			others := 0
			otherOwners := 0
			for _, m := range members {
				if m.UserID == snap.user.ID {
					continue
				}
				others++
				if m.Role == "O" {
					otherOwners++
				}
			}
			if others > 0 && otherOwners == 0 {
				c.mucSendPresenceError(roomBare, leaveNick, "cancel", "conflict")
				return
			}
		}
	}

	if err := c.srv.st.SetRoomMemberActive(roomBare, snap.user.ID, false); err != nil {
		c.mucSendPresenceError(roomBare, leaveNick, "wait", "internal-server-error")
		return
	}

	mucPresenceMu.Lock()
	defer mucPresenceMu.Unlock()
	occ := c.srv.mucConnectionsInRoom(roomBare)
	for _, oc := range occ {
		if oc.uid == snap.user.ID {
			oc.conn.stateMu.Lock()
			delete(oc.conn.joinedRooms, roomBare)
			oc.conn.stateMu.Unlock()
		}
	}
	c.stateMu.Lock()
	delete(c.joinedRooms, roomBare)
	c.stateMu.Unlock()
	for _, oc := range occ {
		if oc.closed || oc.full == "" || oc.conn == c {
			continue
		}
		p := xmlstream.New("presence", "from", roomBare+"/"+leaveNick, "type", "unavailable", "to", oc.full)
		_ = oc.conn.writeNode(p)
	}
}

func mucFindInviteX(n *xmlstream.Node) *xmlstream.Node {
	if n == nil {
		return nil
	}
	for _, ch := range n.Children {
		if !strings.EqualFold(ch.Local, "x") {
			continue
		}
		if ch.Child("invite") != nil {
			return ch
		}
	}
	return nil
}

func mucFindDataFormX(query *xmlstream.Node) *xmlstream.Node {
	if query == nil {
		return nil
	}
	var fallback *xmlstream.Node
	for _, ch := range query.Children {
		if !strings.EqualFold(ch.Local, "x") {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(ch.Space), "jabber:x:data") {
			return ch
		}
		if fallback == nil {
			fallback = ch
		}
	}
	return fallback
}

func mucFormField(varName string, values []string) *xmlstream.Node {
	f := xmlstream.NewNS("field", "jabber:x:data", "var", varName)
	for _, v := range values {
		val := xmlstream.NewNS("value", "jabber:x:data")
		val.Text = v
		f.AddChild(val)
	}
	return f
}

func (s *Server) mucRoomConfigQuery(room store.Room, members []store.RoomMember, formType string) *xmlstream.Node {
	q := xmlstream.NewNS("query", nsMucOwner)
	x := xmlstream.NewNS("x", "jabber:x:data", "type", formType)
	x.AddChild(mucFormField("FORM_TYPE", []string{"http://jabber.org/protocol/muc#roomconfig"}))
	x.AddChild(mucFormField("muc#roomconfig_roomname", []string{room.Name}))
	var owners, admins, mems []string
	for _, m := range members {
		jid := s.cfg.UserJID(m.UserID)
		switch strings.ToUpper(strings.TrimSpace(m.Role)) {
		case "O":
			owners = append(owners, jid)
		case "A":
			admins = append(admins, jid)
		default:
			mems = append(mems, jid)
		}
	}
	x.AddChild(mucFormField("muc#roomconfig_roomowners", owners))
	x.AddChild(mucFormField("muc#roomconfig_roomadmins", admins))
	x.AddChild(mucFormField("muc#roomconfig_roommembers", mems))
	q.AddChild(x)
	return q
}

// mucParseRoomMemberValues maps roomconfig form <value> entries (bare numeric
// JID or jid||display) to active user ids, rejecting malformed or unknown users.
func (c *Conn) mucParseRoomMemberValues(vals []string) ([]int64, string, string) {
	seen := make(map[int64]bool)
	var ids []int64
	for _, raw := range vals {
		v := strings.TrimSpace(raw)
		if v == "" {
			continue
		}
		if idx := strings.Index(v, "||"); idx >= 0 {
			v = strings.TrimSpace(v[:idx])
		}
		if v == "" {
			continue
		}
		id := c.srv.mucUserIDFromJID(v)
		if id <= 0 {
			return nil, "modify", "bad-request"
		}
		if seen[id] {
			continue
		}
		if _, err := c.srv.st.GetActiveUserByID(id); err != nil {
			return nil, "cancel", "item-not-found"
		}
		seen[id] = true
		ids = append(ids, id)
	}
	return ids, "", ""
}

func (c *Conn) mucResolveRoomMember(roomBare, nick string) (*store.RoomMember, error) {
	members, err := c.srv.st.ListRoomMembers(roomBare)
	if err != nil {
		return nil, err
	}
	nick = strings.TrimSpace(nick)
	if nick == "" {
		return nil, store.ErrRoomMemberNotFound
	}
	if id, err := strconv.ParseInt(nick, 10, 64); err == nil && id > 0 {
		for i := range members {
			if members[i].UserID == id {
				return &members[i], nil
			}
		}
	}
	if id := c.srv.mucUserIDFromJID(nick); id > 0 {
		for i := range members {
			if members[i].UserID == id {
				return &members[i], nil
			}
		}
	}
	for i := range members {
		if strings.EqualFold(strings.TrimSpace(members[i].DisplayName), nick) {
			return &members[i], nil
		}
	}
	return nil, store.ErrRoomMemberNotFound
}

func mucIsFileAttr(n *xmlstream.Node) bool {
	if n == nil {
		return false
	}
	for _, name := range []string{"file", "fi"} {
		if n.Has(name) {
			v := strings.ToLower(strings.TrimSpace(n.Get(name)))
			if v == "1" || v == "true" {
				return true
			}
		}
	}
	return false
}

func mucIsSubstantiveRoomMessage(n *xmlstream.Node) bool {
	if n == nil {
		return false
	}
	if b := n.Child("body"); b != nil && b.Text != "" {
		return true
	}
	if n.Child("replace") != nil {
		return true
	}
	if mucIsFileAttr(n) {
		return true
	}
	if strings.TrimSpace(n.Get("buzz")) == "1" {
		return true
	}
	return false
}

func mucHasSubstantiveEvent(x *xmlstream.Node) bool {
	if x == nil {
		return false
	}
	return x.Child("reacted") != nil || x.Child("voted") != nil
}

// handleMucIQ handles muc#owner (room config GET/SET) and muc#admin (kick)
// IQs addressed to a conference room. Returns true when handled.
func (c *Conn) handleMucIQ(n *xmlstream.Node, query *xmlstream.Node, typ string) bool {
	if n == nil || query == nil {
		return false
	}
	isOwner := strings.EqualFold(strings.TrimSpace(query.Space), nsMucOwner)
	isAdmin := strings.EqualFold(strings.TrimSpace(query.Space), nsMucAdmin)
	if !isOwner && !isAdmin {
		return false
	}
	if isAdmin {
		if typ != "set" {
			return false
		}
		if len(query.ChildrenNamed("item")) == 0 {
			// Keep the legacy empty muc#admin query unhandled (service-unavailable).
			return false
		}
	}

	snap := c.snapshot()
	if !snap.bound || !snap.hasUser {
		c.mucSendIQError(n, c.srv.cfg.Domain, "auth", "not-authorized")
		return true
	}

	roomBare, _, ok := c.srv.mucParseRoomJID(n.Get("to"))
	if !ok {
		c.mucSendIQError(n, c.srv.cfg.Domain, "cancel", "item-not-found")
		return true
	}
	room, err := c.srv.st.GetRoom(roomBare)
	if err != nil || room == nil || !room.IsActive {
		c.mucSendIQError(n, roomBare, "cancel", "item-not-found")
		return true
	}
	member, err := c.srv.st.GetRoomMember(roomBare, snap.user.ID)
	if err != nil || member == nil || !member.IsActive {
		c.mucSendIQError(n, roomBare, "auth", "forbidden")
		return true
	}

	if isAdmin {
		return c.mucHandleRoomKick(n, query, snap, member, roomBare)
	}

	switch typ {
	case "get":
		members, err := c.srv.st.ListRoomMembers(roomBare)
		if err != nil {
			c.mucSendIQError(n, roomBare, "wait", "internal-server-error")
			return true
		}
		iq := xmlstream.New("iq", "type", "result", "id", n.Get("id"), "from", roomBare, "to", snap.fullJID,
			"dt", room.UpdatedAt,
			"adminonlychat", mucBit(room.AdminOnly),
			"leaveroom", mucBit(room.AllowLeave),
			"pkey", room.PhotoKey,
			"pinmsg", room.PinMessage,
			"notify", mucBit(member.Notify),
		)
		iq.AddChild(c.srv.mucRoomConfigQuery(*room, members, "form"))
		_ = c.writeNode(iq)
		return true
	case "set":
		return c.mucHandleRoomConfigSet(n, query, snap, member, roomBare, *room)
	default:
		return false
	}
}

func (c *Conn) mucHandleRoomConfigSet(n, query *xmlstream.Node, snap connSnapshot, member *store.RoomMember, roomBare string, room store.Room) bool {
	if member.Role != "O" && member.Role != "A" {
		c.mucSendIQError(n, roomBare, "auth", "forbidden")
		return true
	}

	curMembers, err := c.srv.st.ListRoomMembers(roomBare)
	if err != nil {
		c.mucSendIQError(n, roomBare, "wait", "internal-server-error")
		return true
	}

	var ownersVals, adminsVals, membersVals []string
	var hasOwners, hasAdmins, hasMembers bool
	roomName := ""
	if x := mucFindDataFormX(query); x != nil {
		for _, f := range x.ChildrenNamed("field") {
			varName := strings.ToLower(strings.TrimSpace(f.Get("var")))
			var vals []string
			for _, v := range f.ChildrenNamed("value") {
				vals = append(vals, strings.TrimSpace(v.Text))
			}
			switch {
			case strings.HasSuffix(varName, "roomname"):
				if len(vals) > 0 {
					roomName = strings.TrimSpace(vals[0])
				}
			case strings.HasSuffix(varName, "roomowners"):
				hasOwners = true
				ownersVals = vals
			case strings.HasSuffix(varName, "roomadmins"):
				hasAdmins = true
				adminsVals = vals
			case strings.HasSuffix(varName, "roommembers"):
				hasMembers = true
				membersVals = vals
			}
		}
	}

	var ownersIDs, adminsIDs, memberIDs []int64
	if hasOwners {
		ids, et, ec := c.mucParseRoomMemberValues(ownersVals)
		if et != "" {
			c.mucSendIQError(n, roomBare, et, ec)
			return true
		}
		ownersIDs = ids
	}
	if hasAdmins {
		ids, et, ec := c.mucParseRoomMemberValues(adminsVals)
		if et != "" {
			c.mucSendIQError(n, roomBare, et, ec)
			return true
		}
		adminsIDs = ids
	}
	if hasMembers {
		ids, et, ec := c.mucParseRoomMemberValues(membersVals)
		if et != "" {
			c.mucSendIQError(n, roomBare, et, ec)
			return true
		}
		memberIDs = ids
	}

	curOwners := make(map[int64]bool)
	for _, m := range curMembers {
		if m.Role == "O" {
			curOwners[m.UserID] = true
		}
	}

	if member.Role != "O" {
		if hasOwners {
			if len(ownersIDs) != len(curOwners) {
				c.mucSendIQError(n, roomBare, "auth", "forbidden")
				return true
			}
			for _, id := range ownersIDs {
				if !curOwners[id] {
					c.mucSendIQError(n, roomBare, "auth", "forbidden")
					return true
				}
			}
		}
		if hasAdmins {
			for _, id := range adminsIDs {
				if curOwners[id] {
					c.mucSendIQError(n, roomBare, "auth", "forbidden")
					return true
				}
			}
		}
		if hasMembers {
			for _, id := range memberIDs {
				if curOwners[id] {
					c.mucSendIQError(n, roomBare, "auth", "forbidden")
					return true
				}
			}
		}
	}

	hasAnyMemberField := hasOwners || hasAdmins || hasMembers
	finalRoles := make(map[int64]string)
	if hasAnyMemberField {
		if hasOwners {
			for _, id := range ownersIDs {
				finalRoles[id] = "O"
			}
		} else {
			for _, m := range curMembers {
				if m.Role == "O" {
					finalRoles[m.UserID] = "O"
				}
			}
		}
		if hasAdmins {
			for _, id := range adminsIDs {
				if _, exists := finalRoles[id]; !exists {
					finalRoles[id] = "A"
				}
			}
		} else {
			for _, m := range curMembers {
				if m.Role == "A" {
					if _, exists := finalRoles[m.UserID]; !exists {
						finalRoles[m.UserID] = "A"
					}
				}
			}
		}
		if hasMembers {
			for _, id := range memberIDs {
				if _, exists := finalRoles[id]; !exists {
					finalRoles[id] = "M"
				}
			}
		} else {
			for _, m := range curMembers {
				if m.Role == "M" {
					if _, exists := finalRoles[m.UserID]; !exists {
						finalRoles[m.UserID] = "M"
					}
				}
			}
		}
		hasOwner := false
		for _, role := range finalRoles {
			if role == "O" {
				hasOwner = true
				break
			}
		}
		if !hasOwner {
			if member.Role != "O" {
				c.mucSendIQError(n, roomBare, "auth", "forbidden")
				return true
			}
			finalRoles[snap.user.ID] = "O"
		}
	} else {
		for _, m := range curMembers {
			finalRoles[m.UserID] = m.Role
		}
	}

	if member.Role != "O" {
		for ownerID := range curOwners {
			if finalRoles[ownerID] != "O" {
				c.mucSendIQError(n, roomBare, "auth", "forbidden")
				return true
			}
		}
		for id, role := range finalRoles {
			if role == "O" && !curOwners[id] {
				c.mucSendIQError(n, roomBare, "auth", "forbidden")
				return true
			}
		}
	}

	finalMembers := make([]store.RoomMember, 0, len(finalRoles))
	for id, role := range finalRoles {
		finalMembers = append(finalMembers, store.RoomMember{RoomKey: roomBare, UserID: id, Role: role, IsActive: true})
	}
	sort.Slice(finalMembers, func(i, j int) bool { return finalMembers[i].UserID < finalMembers[j].UserID })

	removed := make(map[int64]bool)
	removedNames := make(map[int64]string)
	for _, m := range curMembers {
		if _, still := finalRoles[m.UserID]; !still {
			removed[m.UserID] = true
			removedNames[m.UserID] = m.DisplayName
		}
	}

	newRoom := room
	if dt := strings.TrimSpace(n.Get("dt")); dt != "" {
		newRoom.UpdatedAt = mucTruncateRunes(dt, 64)
	} else {
		newRoom.UpdatedAt = mucNowUTC()
	}
	if n.Has("adminonlychat") {
		newRoom.AdminOnly = mucBoolValue(n.Get("adminonlychat"))
	}
	if n.Has("leaveroom") {
		newRoom.AllowLeave = mucBoolValue(n.Get("leaveroom"))
	}
	if roomName != "" {
		newRoom.Name = mucTruncateRunes(roomName, mucMaxRoomNameLen)
	}
	if n.Has("pkey") {
		newRoom.PhotoKey = mucClampBytes(strings.TrimSpace(n.Get("pkey")), 512)
	}
	if n.Has("pinmsg") {
		newRoom.PinMessage = mucClampBytes(strings.TrimSpace(n.Get("pinmsg")), mucMaxPinBytes)
	}

	if err := c.srv.st.SaveRoomConfig(newRoom, finalMembers); err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			c.mucSendIQError(n, roomBare, "cancel", "item-not-found")
		} else {
			c.mucSendIQError(n, roomBare, "wait", "internal-server-error")
		}
		return true
	}
	if n.Has("notify") {
		if _, ok := finalRoles[snap.user.ID]; ok {
			_ = c.srv.st.SetRoomMemberNotify(roomBare, snap.user.ID, mucBoolValue(n.Get("notify")))
		}
	}

	updatedMembers, err := c.srv.st.ListRoomMembers(roomBare)
	if err != nil {
		updatedMembers = finalMembers
	}

	c.mucSendIQResult(n, roomBare, snap.fullJID, nil)

	formQuery := c.srv.mucRoomConfigQuery(newRoom, updatedMembers, "submit")
	for _, m := range updatedMembers {
		if m.UserID == snap.user.ID {
			continue
		}
		for _, cn := range c.srv.mucOnlineConns(m.UserID) {
			if cn == c {
				continue
			}
			cnSnap := cn.snapshot()
			if cnSnap.closed || cnSnap.fullJID == "" {
				continue
			}
			bcast := xmlstream.New("iq",
				"type", "set",
				"id", "rc_"+randomHex(6),
				"from", roomBare,
				"to", cnSnap.fullJID,
				"dt", newRoom.UpdatedAt,
				"notify", "1",
				"adminonlychat", mucBit(newRoom.AdminOnly),
				"leaveroom", mucBit(newRoom.AllowLeave),
				"pkey", newRoom.PhotoKey,
				"pinmsg", newRoom.PinMessage,
			)
			bcast.AddChild(formQuery.Clone())
			_ = cn.writeNode(bcast)
		}
	}

	if len(removed) > 0 {
		c.srv.mucRemoveRoomOccupants(roomBare, removed, removedNames, snap.bareJID, "Removed")
	}
	return true
}

func (c *Conn) mucHandleRoomKick(n, query *xmlstream.Node, snap connSnapshot, member *store.RoomMember, roomBare string) bool {
	if member.Role != "O" && member.Role != "A" {
		c.mucSendIQError(n, roomBare, "auth", "forbidden")
		return true
	}
	type kickNotice struct {
		uid     int64
		display string
		reason  string
	}
	var notices []kickNotice
	for _, item := range query.ChildrenNamed("item") {
		nick := strings.TrimSpace(item.Get("nick"))
		if nick == "" {
			nick = strings.TrimSpace(item.Get("jid"))
		}
		if nick == "" {
			c.mucSendIQError(n, roomBare, "modify", "bad-request")
			return true
		}
		target, err := c.mucResolveRoomMember(roomBare, nick)
		if err != nil || target == nil {
			if errors.Is(err, store.ErrRoomMemberNotFound) || target == nil {
				c.mucSendIQError(n, roomBare, "cancel", "item-not-found")
			} else {
				c.mucSendIQError(n, roomBare, "wait", "internal-server-error")
			}
			return true
		}
		if target.UserID == snap.user.ID {
			c.mucSendIQError(n, roomBare, "cancel", "not-allowed")
			return true
		}
		if target.Role == "O" && member.Role != "O" {
			c.mucSendIQError(n, roomBare, "auth", "forbidden")
			return true
		}
		reason := "Removed"
		if rn := item.Child("reason"); rn != nil {
			if t := strings.TrimSpace(rn.Text); t != "" {
				reason = mucTruncateRunes(t, 255)
			}
		}
		if err := c.srv.st.SetRoomMemberActive(roomBare, target.UserID, false); err != nil {
			if errors.Is(err, store.ErrRoomMemberNotFound) {
				c.mucSendIQError(n, roomBare, "cancel", "item-not-found")
			} else {
				c.mucSendIQError(n, roomBare, "wait", "internal-server-error")
			}
			return true
		}
		notices = append(notices, kickNotice{uid: target.UserID, display: target.DisplayName, reason: reason})
	}

	c.mucSendIQResult(n, roomBare, snap.fullJID, nil)
	for _, kn := range notices {
		c.srv.mucRemoveRoomOccupants(roomBare, map[int64]bool{kn.uid: true}, map[int64]string{kn.uid: kn.display}, snap.bareJID, kn.reason)
	}
	return true
}

// handleRoomMessage routes a groupchat stanza addressed to a conference room.
func (c *Conn) handleRoomMessage(n *xmlstream.Node, self connSnapshot) {
	if n == nil || !self.bound || !self.hasUser {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	if to == "" {
		return
	}
	roomBare, _, ok := c.srv.mucParseRoomJID(to)
	if !ok {
		return
	}
	room, err := c.srv.st.GetRoom(roomBare)
	if err != nil || room == nil || !room.IsActive {
		c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "cancel", "item-not-found")
		return
	}
	member, err := c.srv.st.GetRoomMember(roomBare, self.user.ID)
	if err != nil || member == nil || !member.IsActive {
		c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "auth", "forbidden")
		return
	}

	// Incoming MUC invite relay: <message to='room'><x xmlns='muc#user'><invite .../></x></message>.
	if x := mucFindInviteX(n); x != nil {
		if inv := x.Child("invite"); inv != nil {
			targetID := c.srv.mucUserIDFromJID(inv.Get("to"))
			if targetID > 0 && targetID != self.user.ID {
				if _, err := c.srv.st.GetActiveUserByID(targetID); err == nil {
					reason := ""
					if rn := inv.Child("reason"); rn != nil {
						reason = strings.TrimSpace(rn.Text)
					}
					c.srv.mucRelayInvite(roomBare, self.bareJID, targetID, reason)
				}
			}
			return
		}
	}

	cmd := strings.TrimSpace(n.Get("cmd"))
	if cmd == "113" || cmd == "80" {
		if member.Role != "O" && member.Role != "A" {
			c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "auth", "forbidden")
			return
		}
		c.mucHandleAddInviteCommand(n, self, roomBare)
		return
	}

	msgType := strings.ToLower(strings.TrimSpace(n.Get("type")))
	if msgType != "groupchat" && msgType != "securegroupchat" {
		return
	}

	isAdmin := member.Role == "O" || member.Role == "A"
	if room.AdminOnly && !isAdmin && mucIsSubstantiveRoomMessage(n) {
		c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "auth", "forbidden")
		return
	}

	if !c.srv.authorizeMessageEvent(self, "room", roomBare, n) {
		return
	}

	// Phase 5B history hook: once for each authorized room stanza. Displayed
	// receipts return the newly-recorded message ID -> author map for fan-out.
	roomReadOwners := c.srv.recordRoomMessage(self, n, roomBare)

	nick := ""
	if jn, ok := c.mucJoinedNick(roomBare); ok && jn != "" {
		nick = jn
	}
	if nick == "" {
		nick = mucSanitizeNick(self.user.DisplayName)
	}
	if nick == "" {
		local := self.bareJID
		if i := strings.IndexByte(local, '@'); i >= 0 {
			local = local[:i]
		}
		nick = mucSanitizeNick(local)
	}
	if nick == "" {
		nick = "User"
	}

	base := n.Clone()
	base.Set("from", roomBare+"/"+nick)
	base.Set("fu", strconv.FormatInt(self.user.ID, 10))
	base.Set("rname", room.Name)
	base.Set("chatroom", "1")

	xEvent := findXEvent(n)
	if xEvent != nil && xEvent.Child("displayed") != nil {
		// Room read receipt: update the reader's last_seen_at, echo to the
		// reader's own other sessions, and push seen-by receipts to the message
		// author's online sessions only (never broadcast to the whole room).
		_ = c.srv.st.SetRoomMemberLastSeen(roomBare, self.user.ID, mucNowUTC())
		for _, sc := range c.srv.mucOnlineConns(self.user.ID) {
			if sc == c {
				continue
			}
			scSnap := sc.snapshot()
			if scSnap.closed || scSnap.fullJID == "" {
				continue
			}
			cp := base.Clone()
			cp.Set("to", scSnap.fullJID)
			_ = sc.writeNode(cp)
		}
		if len(roomReadOwners) > 0 {
			byOwner := make(map[int64][]string)
			for msgID, ownerUID := range roomReadOwners {
				if ownerUID <= 0 || ownerUID == self.user.ID {
					continue
				}
				byOwner[ownerUID] = append(byOwner[ownerUID], msgID)
			}
			for ownerUID, ids := range byOwner {
				sort.Strings(ids)
				for _, rc := range c.srv.connsOfReady(ownerUID) {
					if rc == c {
						continue
					}
					rcSnap := rc.snapshot()
					if rcSnap.closed || rcSnap.fullJID == "" {
						continue
					}
					cp := base.Clone()
					cp.Set("to", rcSnap.fullJID)
					if x := findXEvent(cp); x != nil {
						if idNode := x.Child("id"); idNode != nil {
							idNode.Text = strings.Join(ids, ",")
						}
					}
					_ = rc.writeNode(cp)
				}
			}
		}
		return
	}

	bodyNode := n.Child("body")
	hasBody := bodyNode != nil && bodyNode.Text != ""
	hasReplace := n.Child("replace") != nil
	hasFile := mucIsFileAttr(n)
	skipOffline := !hasBody && !hasReplace && !hasFile && !mucHasSubstantiveEvent(xEvent)

	members, err := c.srv.st.ListRoomMembers(roomBare)
	if err != nil {
		return
	}
	fromJID := base.Get("from")
	for _, m := range members {
		if m.UserID == self.user.ID {
			for _, sc := range c.srv.connsOfReady(self.user.ID) {
				if sc == c {
					continue
				}
				scSnap := sc.snapshot()
				if scSnap.closed || scSnap.fullJID == "" {
					continue
				}
				cp := base.Clone()
				cp.Set("to", scSnap.fullJID)
				_ = sc.writeNode(cp)
			}
			continue
		}
		delivered := false
		for _, rc := range c.srv.connsOfReady(m.UserID) {
			rcSnap := rc.snapshot()
			if rcSnap.closed || rcSnap.fullJID == "" {
				continue
			}
			cp := base.Clone()
			cp.Set("to", rcSnap.fullJID)
			if err := rc.writeNode(cp); err == nil {
				delivered = true
			}
		}
		if delivered || skipOffline {
			continue
		}
		c.srv.offlineMu.Lock()
		for _, rc := range c.srv.connsOfReady(m.UserID) {
			rcSnap := rc.snapshot()
			if rcSnap.closed || rcSnap.fullJID == "" {
				continue
			}
			cp := base.Clone()
			cp.Set("to", rcSnap.fullJID)
			if err := rc.writeNode(cp); err == nil {
				delivered = true
				break
			}
		}
		if !delivered {
			cp := base.Clone()
			cp.Set("to", c.srv.cfg.UserJID(m.UserID))
			_ = c.srv.st.QueueOffline(m.UserID, fromJID, cp.Serialize())
		}
		c.srv.offlineMu.Unlock()
	}
}

// handleRoomCommand handles room-related custom-message commands:
// cmd 44 (room list pull), 86 (notify toggle), 112 (member list),
// 126 (last-seen / Seen-by), 142 (room pin). Returns true when consumed.
func (c *Conn) handleRoomCommand(n *xmlstream.Node, self connSnapshot, cmd string) bool {
	if n == nil {
		return false
	}
	if cmd == "44" {
		c.srv.sendRoomList(c)
		return true
	}
	switch cmd {
	case "86", "112", "126", "142":
	default:
		return false
	}
	if !self.bound || !self.hasUser {
		return false
	}
	to := strings.TrimSpace(n.Get("to"))
	if to == "" {
		return false
	}
	roomBare, _, ok := c.srv.mucParseRoomJID(to)
	if !ok {
		return false
	}
	room, err := c.srv.st.GetRoom(roomBare)
	if err != nil || room == nil || !room.IsActive {
		c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "cancel", "item-not-found")
		return true
	}
	member, err := c.srv.st.GetRoomMember(roomBare, self.user.ID)
	if err != nil || member == nil || !member.IsActive {
		c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "auth", "forbidden")
		return true
	}

	switch cmd {
	case "86":
		body := ""
		if b := n.Child("body"); b != nil {
			body = strings.TrimSpace(b.Text)
		}
		notify := body == "1"
		if err := c.srv.st.SetRoomMemberNotify(roomBare, self.user.ID, notify); err != nil {
			c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "wait", "internal-server-error")
			return true
		}
		val := "0"
		if notify {
			val = "1"
		}
		for _, sc := range c.srv.mucOnlineConns(self.user.ID) {
			if sc == c {
				continue
			}
			scSnap := sc.snapshot()
			if scSnap.closed || scSnap.fullJID == "" {
				continue
			}
			msg := xmlstream.New("message", "type", "custom", "from", roomBare, "to", scSnap.fullJID, "mt", "5", "cmd", "86")
			b := xmlstream.New("body")
			b.Text = val
			msg.AddChild(b)
			_ = sc.writeNode(msg)
		}
		return true

	case "112":
		// Member list body: semicolon-separated "uid|displayName|role" entries
		// (fields escaped with presenceReplaceData so '|' and '^' stay delimiters).
		members, err := c.srv.st.ListRoomMembers(roomBare)
		if err != nil {
			c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "wait", "internal-server-error")
			return true
		}
		parts := make([]string, 0, len(members))
		for _, m := range members {
			parts = append(parts, strconv.FormatInt(m.UserID, 10)+"|"+presenceReplaceData(m.DisplayName)+"|"+presenceReplaceData(m.Role))
		}
		msg := xmlstream.New("message", "type", "custom", "from", roomBare, "to", self.fullJID, "mt", "5", "cmd", "112", "chatroom", "1")
		b := xmlstream.New("body")
		b.Text = strings.Join(parts, ";")
		msg.AddChild(b)
		_ = c.writeNode(msg)
		return true

	case "126":
		// Body is semicolon-separated numeric user ids whose last_seen_at >= dt.
		dtRaw := strings.TrimSpace(n.Get("dt"))
		var ids []int64
		if dtRaw != "" {
			if t, err := time.ParseInLocation(mucTimeLayout, dtRaw, time.UTC); err == nil {
				ids, _ = c.srv.st.ListRoomSeenSince(roomBare, t.UTC().Format(mucTimeLayout))
			}
		}
		parts := make([]string, 0, len(ids))
		for _, id := range ids {
			parts = append(parts, strconv.FormatInt(id, 10))
		}
		msg := xmlstream.New("message", "type", "custom", "from", roomBare, "to", self.fullJID, "mt", "5", "cmd", "126", "chatroom", "1")
		if id := strings.TrimSpace(n.Get("id")); id != "" {
			msg.Set("id", id)
		}
		b := xmlstream.New("body")
		b.Text = strings.Join(parts, ";")
		msg.AddChild(b)
		_ = c.writeNode(msg)
		return true

	case "142":
		if room.AdminOnly && member.Role != "O" && member.Role != "A" {
			c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "auth", "forbidden")
			return true
		}
		pin := ""
		if b := n.Child("body"); b != nil {
			pin = mucClampBytes(b.Text, mucMaxPinBytes)
		}
		if err := c.srv.st.UpdateRoomPin(roomBare, pin, mucBumpTime(room.UpdatedAt)); err != nil {
			c.mucSendMessageError(roomBare, self.fullJID, n.Get("id"), "wait", "internal-server-error")
			return true
		}
		base := n.Clone()
		base.Set("from", roomBare)
		base.Set("chatroom", "1")
		base.Set("mt", "5")
		base.Set("cmd", "142")
		if !base.Has("type") || strings.TrimSpace(base.Get("type")) == "" {
			base.Set("type", "custom")
		}
		members, err := c.srv.st.ListRoomMembers(roomBare)
		if err != nil {
			return true
		}
		for _, m := range members {
			for _, cn := range c.srv.mucOnlineConns(m.UserID) {
				if cn == c {
					continue
				}
				cnSnap := cn.snapshot()
				if cnSnap.closed || cnSnap.fullJID == "" {
					continue
				}
				cp := base.Clone()
				cp.Set("to", cnSnap.fullJID)
				_ = cn.writeNode(cp)
			}
		}
		return true
	}
	return true
}

// sendRoomList pushes the cmd="44" room list for the requester (login and
// on-demand cmd="44" pulls).
func (s *Server) sendRoomList(c *Conn) {
	snap := c.snapshot()
	if !snap.bound || !snap.hasUser || snap.fullJID == "" {
		return
	}
	rooms, err := s.st.ListRoomsForUser(snap.user.ID)
	if err != nil || len(rooms) == 0 {
		return
	}
	entries := make([]string, 0, len(rooms))
	for _, r := range rooms {
		if !r.IsActive {
			continue
		}
		key := mucSanitizeListField(r.Key)
		if key == "" {
			continue
		}
		updated := mucSanitizeListField(r.UpdatedAt)
		photo := mucSanitizeListField(r.PhotoKey)
		entries = append(entries, key+"|"+updated+"|"+photo+"|")
	}
	if len(entries) == 0 {
		return
	}
	msg := xmlstream.New("message",
		"type", "custom",
		"to", snap.fullJID,
		"from", snap.bareJID,
		"mt", "5",
		"cmd", "44",
		"sid", c.sessionID,
		"sessionid", c.sessionID,
	)
	b := xmlstream.New("body")
	b.Text = strings.Join(entries, ",")
	msg.AddChild(b)
	_ = c.writeNode(msg)
}

// cleanupRoomPresence broadcasts unavailable room presence for rooms joined
// by a connection that is closing.
func (s *Server) cleanupRoomPresence(c *Conn, snap connSnapshot) {
	mucPresenceMu.Lock()
	defer mucPresenceMu.Unlock()

	c.stateMu.Lock()
	if len(c.joinedRooms) == 0 {
		c.stateMu.Unlock()
		return
	}
	rooms := make(map[string]string, len(c.joinedRooms))
	for k, v := range c.joinedRooms {
		rooms[k] = v
	}
	c.joinedRooms = make(map[string]string)
	c.stateMu.Unlock()

	for roomKey, nick := range rooms {
		// Suppress flicker when another session of the same user is still in the room.
		otherSession := false
		for _, cn := range s.connsOf(snap.user.ID) {
			if cn == c {
				continue
			}
			cn.stateMu.Lock()
			_, joined := cn.joinedRooms[roomKey]
			cn.stateMu.Unlock()
			if joined {
				otherSession = true
				break
			}
		}
		if otherSession {
			continue
		}
		occ := s.mucConnectionsInRoom(roomKey)
		for _, oc := range occ {
			if oc.conn == c || oc.closed || oc.full == "" {
				continue
			}
			p := xmlstream.New("presence", "from", roomKey+"/"+nick, "type", "unavailable", "to", oc.full)
			_ = oc.conn.writeNode(p)
		}
	}
}
