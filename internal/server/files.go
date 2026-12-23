package server

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/relay"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// StartFileRelay starts the plain and TLS relay listeners configured by the
// server config and attaches them to the server. It returns immediately after
// binding; listeners run until ctx is cancelled or the relay is closed.
func (s *Server) StartFileRelay(ctx context.Context) error {
	if s.cfg.NoRelay {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	s.loadOfflineFileOffers()
	r, err := relay.New(relay.Config{
		Listen:                s.cfg.RelayListen,
		TLSListen:             s.cfg.RelayTLSListen,
		TLSConfig:             s.getTLSConfig(),
		MaxFileBytes:          s.cfg.MaxFileBytes,
		RequireRegisteredHash: true,
		Log:                   s.Log,
	})
	if err != nil {
		return err
	}
	s.SetFileRelay(r)

	go func() {
		select {
		case <-ctx.Done():
			r.Close()
		case <-r.Done():
		}
		s.cleanupFilesState()
	}()
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.Done():
				return
			case <-ticker.C:
				s.cleanupExpiredFiles()
			}
		}
	}()
	return nil
}

// handleFileCommand handles server-directed file/photo commands:
// cmd 102 (user photo ZIP), cmd 115 (room photo ZIP), etc. Returns true when
// consumed.
func (c *Conn) handleFileCommand(n *xmlstream.Node, self connSnapshot, cmd, mt string) bool {
	if n == nil || !self.bound || !self.hasUser || !self.authenticated {
		return false
	}
	switch strings.TrimSpace(cmd) {
	case "102":
		c.handleUserPhotoZipCmd(n, self)
		return true
	case "115":
		c.handleRoomPhotoZipCmd(n, self)
		return true
	}
	return false
}

// handleSIQ handles a client IQ with a top-level <si xmlns='…/protocol/si'>
// child (SI file offer / accept). Returns true when handled.
func (c *Conn) handleSIQ(n, si *xmlstream.Node) bool {
	if n == nil {
		return true
	}
	self := c.snapshot()
	if !self.bound || !self.hasUser || !self.authenticated {
		return true
	}
	typ := strings.ToLower(strings.TrimSpace(n.Get("type")))
	st := c.srv.filesState()

	if typ == "result" || typ == "error" {
		iqID := strings.TrimSpace(n.Get("id"))
		if off := st.takeOfferFor(iqID, self.user.ID); off != nil {
			if typ == "error" || si == nil {
				c.srv.discardServerOffer(off)
				return true
			}
			c.srv.forgetOfflineOfferRecord(off)
			c.srv.startServerSend(c, self, off)
			return true
		}
		var senderHintUID int64
		var roomHintKey string
		if to := strings.TrimSpace(n.Get("to")); to != "" {
			tbare, _, tdomain, _ := splitJID(to)
			if isFileConferenceDomain(tdomain, c.srv.cfg.Domain) {
				roomHintKey = strings.ToLower(tbare)
			} else if strings.EqualFold(tdomain, c.srv.cfg.Domain) {
				senderHintUID = numericUserID(tbare)
			}
		}
		if pr := st.relayForAccept(iqID, self.user.ID, senderHintUID, roomHintKey); pr != nil {
			if pr.isRoom {
				if rt := st.roomTransferBySID(pr.senderUID, pr.roomSID); rt != nil && typ == "result" {
					if rt.markAccepted(self.user.ID) {
						c.srv.maybePushRoomBytestream(self.user.ID, rt)
					}
				}
				return true
			}
			if origin := c.srv.findRelayOrigin(pr); origin != nil {
				clone := n.Clone()
				clone.Set("type", typ)
				clone.Set("from", self.fullJID)
				origSnap := origin.snapshot()
				clone.Set("to", origSnap.fullJID)
				_ = origin.writeNode(clone)
			}
			return true
		}
		// Fallback for results whose pending relay entry expired or was absent:
		// direct user-addressed accept/decline.
		if to := strings.TrimSpace(n.Get("to")); to != "" {
			tbare, _, tdomain, tres := splitJID(to)
			if !isFileConferenceDomain(tdomain, c.srv.cfg.Domain) && strings.EqualFold(tdomain, c.srv.cfg.Domain) {
				uid := numericUserID(tbare)
				if uid > 0 {
					if uid != self.user.ID {
						if _, err := c.srv.st.GetActiveUserByID(uid); err != nil {
							return true
						}
					}
					for _, rc := range c.srv.connsOfReady(uid) {
						if rc == c {
							continue
						}
						rcSnap := rc.snapshot()
						if tres != "" && rcSnap.resource != tres {
							continue
						}
						clone := n.Clone()
						clone.Set("type", typ)
						clone.Set("from", self.fullJID)
						clone.Set("to", rcSnap.fullJID)
						_ = rc.writeNode(clone)
					}
				}
			}
		}
		return true
	}

	if typ != "set" {
		return true
	}
	if si == nil {
		si = n.Child("si")
		if si == nil {
			return true
		}
	}
	upProfile := fileTruthy(n.Get("uploadprofile"))
	upRoom := fileTruthy(n.Get("uploadroomprofile"))
	if upProfile || upRoom {
		return c.handlePhotoUploadOffer(n, si, self, upRoom)
	}
	if fileTruthy(n.Get("silent")) || fileTruthy(n.Get("synclog")) {
		return true
	}
	// Malformed SI offers without a file child are not file transfers; leave
	// them unhandled so the dispatcher returns service-unavailable.
	if si.Child("file") == nil {
		return false
	}
	return c.handleSIOffer(n, si, self)
}

func (s *Server) findRelayOrigin(pr *pendingRelay) *Conn {
	if pr == nil {
		return nil
	}
	conns := s.connsOf(pr.senderUID)
	var fallback *Conn
	for _, cn := range conns {
		snap := cn.snapshot()
		if snap.closed || !snap.bound {
			continue
		}
		if cn.sessionID == pr.senderSessionID || snap.fullJID == pr.senderFull {
			return cn
		}
		if snap.ready && fallback == nil {
			fallback = cn
		}
	}
	return fallback
}

func (c *Conn) handleSIOffer(n, si *xmlstream.Node, self connSnapshot) bool {
	to := strings.TrimSpace(n.Get("to"))
	if to == "" {
		c.replyFileIQError(n, c.srv.cfg.Domain, "bad-request", "modify")
		return true
	}
	bare, _, domain, res := splitJID(to)
	sid := strings.TrimSpace(si.Get("id"))
	if sid == "" {
		sid = strings.TrimSpace(n.Get("id"))
	}
	hash := strings.TrimSpace(n.Get("hash"))
	if hash == "" {
		hash = fileHashToken(sid, self.fullJID, to)
	}
	fileNode := si.Child("file")
	var fileSize int64
	if fileNode != nil {
		if sz, err := parseFileSizeAttr(fileNode.Get("size")); err == nil {
			fileSize = sz
			if c.srv.cfg.MaxFileBytes > 0 && fileSize > c.srv.cfg.MaxFileBytes {
				c.replyFileIQError(n, bare, "not-allowed", "cancel")
				return true
			}
		}
	}
	if isFileConferenceDomain(domain, c.srv.cfg.Domain) {
		return c.relayRoomSIOffer(n, si, self, bare, sid, hash, fileNode)
	}
	if domain == "" || !strings.EqualFold(domain, c.srv.cfg.Domain) {
		c.replyFileIQError(n, c.srv.cfg.Domain, "item-not-found", "cancel")
		return true
	}
	targetID := numericUserID(bare)
	if targetID <= 0 {
		c.replyFileIQError(n, bare, "item-not-found", "cancel")
		return true
	}
	targetUser, err := c.srv.st.GetActiveUserByID(targetID)
	if err != nil {
		c.replyFileIQError(n, bare, "item-not-found", "cancel")
		return true
	}

	var targets []*Conn
	readyOther := 0
	for _, rc := range c.srv.connsOfReady(targetID) {
		if rc == c && targetID == self.user.ID {
			continue
		}
		readyOther++
		rcSnap := rc.snapshot()
		if res != "" && rcSnap.resource != res {
			continue
		}
		targets = append(targets, rc)
	}
	deferOffline := n.Get("defer_offline") == "1" || si.Get("defer_offline") == "1"
	isFetchServe := n.Get("fetch_serve") == "1" || si.Get("fetch_serve") == "1"
	fileName := ""
	caption := strings.TrimSpace(n.Get("fdescription"))
	if caption == "" {
		caption = strings.TrimSpace(si.Get("fdescription"))
	}
	if fileNode != nil {
		fileName = strings.TrimSpace(fileNode.Get("name"))
	}
	if !isFetchServe && fileSize > 0 {
		dmKey := historyDMKey(self.user.ID, targetUser.ID)
		c.srv.recordFileTransferHistory("dm", dmKey, self.user.ID, targetUser.ID, hash, fileName, fileSize, hash, caption)
	}

	if len(targets) == 0 {
		if readyOther > 0 {
			// The target is online on other resources: reject stale cached
			// full-JID candidates instead of treating the user as offline.
			c.replyFileIQError(n, bare, "recipient-unavailable", "wait")
			return true
		}
		if targetUser.ID == self.user.ID {
			c.replyFileIQError(n, bare, "not-acceptable", "cancel")
			return true
		}
		if deferOffline {
			_ = c.writeNode(buildSIRecordedResult(n.Get("id"), bare, self.fullJID, hash, sid, false))
			return true
		}
		return c.srv.handleOfflineSIOffer(c, n, si, self, targetUser, bare, sid, hash, fileSize, fileNode)
	}

	offerID := strings.TrimSpace(n.Get("id"))
	if r := c.srv.FileRelay(); r != nil {
		r.RegisterHash(hash, pendingRelayTTL, fileSize)
	}
	if offerID != "" {
		c.srv.filesState().addRelay(&pendingRelay{
			offerID:         offerID,
			senderUID:       self.user.ID,
			senderSessionID: self.sessionID,
			senderFull:      self.fullJID,
			targetUID:       targetID,
			createdAt:       time.Now(),
		})
	}
	delivered := false
	for _, rc := range targets {
		rcSnap := rc.snapshot()
		clone := n.Clone()
		clone.Set("from", self.fullJID)
		clone.Set("to", rcSnap.fullJID)
		if strings.TrimSpace(clone.Get("hash")) == "" {
			clone.Set("hash", hash)
		}
		if clone.Child("si") == nil {
			clone.AddChild(si.Clone())
		}
		if err := rc.writeNode(clone); err == nil {
			delivered = true
		}
	}
	if !delivered {
		if offerID != "" {
			c.srv.filesState().deleteRelay(self.user.ID, offerID)
		}
		if deferOffline {
			_ = c.writeNode(buildSIRecordedResult(n.Get("id"), bare, self.fullJID, hash, sid, false))
			return true
		}
		return c.srv.handleOfflineSIOffer(c, n, si, self, targetUser, bare, sid, hash, fileSize, fileNode)
	}
	return true
}

func (c *Conn) relayRoomSIOffer(n, si *xmlstream.Node, self connSnapshot, roomBare, sid, hash string, fileNode *xmlstream.Node) bool {
	roomKey := strings.ToLower(roomBare)
	room, err := c.srv.st.GetRoom(roomKey)
	if err != nil || room == nil || !room.IsActive {
		c.replyFileIQError(n, roomBare, "item-not-found", "cancel")
		return true
	}
	role, err := c.srv.st.RoomMemberRole(roomKey, self.user.ID)
	if err != nil {
		c.replyFileIQError(n, roomBare, "forbidden", "auth")
		return true
	}
	if room.AdminOnly && role != "O" && role != "A" {
		c.replyFileIQError(n, roomBare, "forbidden", "auth")
		return true
	}
	members, err := c.srv.st.ListActiveRoomMemberIDs(roomKey)
	if err != nil {
		c.replyFileIQError(n, roomBare, "service-unavailable", "cancel")
		return true
	}
	var fileSize int64
	if fileNode != nil {
		sz, szErr := parseFileSizeAttr(fileNode.Get("size"))
		if szErr != nil || sz <= 0 {
			c.replyFileIQError(n, roomBare, "not-acceptable", "cancel")
			return true
		}
		fileSize = sz
	}
	if fileSize <= 0 {
		c.replyFileIQError(n, roomBare, "not-acceptable", "cancel")
		return true
	}
	if c.srv.cfg.MaxFileBytes > 0 && fileSize > c.srv.cfg.MaxFileBytes {
		c.replyFileIQError(n, roomBare, "not-allowed", "cancel")
		return true
	}
	if !c.srv.filesState().roomSpoolAllows(fileSize) {
		c.replyFileIQError(n, roomBare, "not-allowed", "cancel")
		return true
	}
	offerID := strings.TrimSpace(n.Get("id"))
	fileName := ""
	if fileNode != nil {
		fileName = strings.TrimSpace(fileNode.Get("name"))
	}
	caption := strings.TrimSpace(n.Get("fdescription"))
	if caption == "" {
		caption = strings.TrimSpace(si.Get("fdescription"))
	}
	deferOffline := n.Get("defer_offline") == "1" || si.Get("defer_offline") == "1"
	isFetchServe := n.Get("fetch_serve") == "1" || si.Get("fetch_serve") == "1"
	if !isFetchServe && fileSize > 0 {
		c.srv.recordFileTransferHistory("room", roomKey, self.user.ID, 0, hash, fileName, fileSize, hash, caption)
	}
	now := time.Now()
	rt := &roomTransfer{
		sid:        sid,
		offerID:    offerID,
		hash:       hash,
		senderUID:  self.user.ID,
		senderFull: self.fullJID,
		roomKey:    roomKey,
		roomBare:   roomBare,
		fileName:   fileName,
		size:       fileSize,
		createdAt:  now,
		expires:    now.Add(pendingRelayTTL),
		accepted:   map[int64]bool{},
		offered:    map[int64]bool{},
	}
	roomFrom := roomBare + "/" + fileDisplayNameOf(self)
	delivered := false
	for _, uid := range members {
		for _, rc := range c.srv.connsOfReady(uid) {
			if rc == c || uid == self.user.ID {
				continue
			}
			rcSnap := rc.snapshot()
			clone := n.Clone()
			clone.Set("from", roomFrom)
			clone.Set("to", rcSnap.fullJID)
			if strings.TrimSpace(clone.Get("hash")) == "" {
				clone.Set("hash", hash)
			}
			if strings.TrimSpace(clone.Get("chatroom")) == "" {
				clone.Set("chatroom", "1")
			}
			if strings.TrimSpace(clone.Get("chatroomkey")) == "" {
				clone.Set("chatroomkey", roomBare)
			}
			if cloneSI := clone.Child("si"); cloneSI != nil {
				if strings.TrimSpace(cloneSI.Get("chatroom")) == "" {
					cloneSI.Set("chatroom", "1")
				}
				if strings.TrimSpace(cloneSI.Get("chatroomkey")) == "" {
					cloneSI.Set("chatroomkey", roomBare)
				}
			}
			if err := rc.writeNode(clone); err == nil {
				delivered = true
				rt.mu.Lock()
				rt.offered[uid] = true
				rt.mu.Unlock()
			}
		}
	}
	if !delivered {
		if deferOffline {
			_ = c.writeNode(buildSIRecordedResult(n.Get("id"), roomBare, self.fullJID, hash, sid, true))
			return true
		}
		c.replyFileIQError(n, roomBare, "service-unavailable", "cancel")
		return true
	}
	c.srv.filesState().addRoomTransfer(rt)
	if offerID != "" {
		c.srv.filesState().addRelay(&pendingRelay{
			offerID:         offerID,
			senderUID:       self.user.ID,
			senderSessionID: self.sessionID,
			senderFull:      self.fullJID,
			roomKey:         roomKey,
			roomSID:         sid,
			isRoom:          true,
			createdAt:       now,
		})
	}
	if r := c.srv.FileRelay(); r != nil {
		r.RegisterHash(hash, pendingRelayTTL, fileSize)
	}
	// Acknowledge the offer to the sender immediately; the server buffers the
	// upload and fans the blob out to every accepting member independently.
	res := xmlstream.New("iq", "type", "result", "id", n.Get("id"), "from", roomBare, "to", self.fullJID)
	_ = c.writeNode(res)
	return true
}

// handleByteStreamIQ handles IQ queries in the bytestreams namespace
// (streamhost discovery/relay). Returns true when handled.
func (c *Conn) handleByteStreamIQ(n, query *xmlstream.Node, typ string) bool {
	if n == nil {
		return true
	}
	self := c.snapshot()
	if !self.bound || !self.hasUser || !self.authenticated {
		return true
	}
	typ = strings.ToLower(strings.TrimSpace(typ))
	if typ == "" {
		typ = strings.ToLower(strings.TrimSpace(n.Get("type")))
	}
	if query == nil {
		query = n.Child("query")
	}
	to := strings.TrimSpace(n.Get("to"))
	cfgDomain := c.srv.cfg.Domain
	streamer := "streamer." + cfgDomain
	bare, _, domain, res := splitJID(to)
	isServerTarget := to == "" ||
		strings.EqualFold(bare, cfgDomain) ||
		strings.EqualFold(bare, streamer) ||
		strings.EqualFold(domain, streamer)

	if typ == "get" && isServerTarget {
		return c.answerStreamHostGet(n, self, streamer)
	}
	if typ == "set" && query != nil {
		sid := strings.TrimSpace(query.Get("sid"))
		if sid != "" {
			if c.handlePendingPhotoByStream(n, query, self) {
				return true
			}
			if c.srv.handlePendingOfflineByStream(c, n, query, self) {
				return true
			}
			if rt := c.srv.filesState().roomTransferBySID(self.user.ID, sid); rt != nil {
				c.srv.beginRoomUpload(c, n, self, rt)
				return true
			}
		}
	}
	if isServerTarget {
		// Receiver acknowledgement (streamhost-used result/error) for a
		// server-originated bytestream offer, or other server-addressed stanza.
		return true
	}
	if typ == "get" {
		return false
	}
	if isFileConferenceDomain(domain, cfgDomain) {
		roomKey := strings.ToLower(bare)
		room, err := c.srv.st.GetRoom(roomKey)
		if err != nil || room == nil || !room.IsActive {
			if typ == "set" {
				c.replyFileIQError(n, bare, "item-not-found", "cancel")
			}
			return true
		}
		role, err := c.srv.st.RoomMemberRole(roomKey, self.user.ID)
		if err != nil || (room.AdminOnly && role != "O" && role != "A") {
			if typ == "set" {
				c.replyFileIQError(n, bare, "forbidden", "auth")
			}
			return true
		}
		if typ == "set" && query != nil {
			if sid := strings.TrimSpace(query.Get("sid")); sid != "" {
				if rt := c.srv.filesState().roomTransferBySID(self.user.ID, sid); rt != nil && rt.roomKey == roomKey {
					c.srv.beginRoomUpload(c, n, self, rt)
					return true
				}
			}
		}
		members, err := c.srv.st.ListActiveRoomMemberIDs(roomKey)
		if err != nil {
			return true
		}
		roomFrom := bare + "/" + fileDisplayNameOf(self)
		for _, uid := range members {
			for _, rc := range c.srv.connsOfReady(uid) {
				if rc == c {
					continue
				}
				rcSnap := rc.snapshot()
				clone := n.Clone()
				clone.Set("from", roomFrom)
				clone.Set("to", rcSnap.fullJID)
				_ = rc.writeNode(clone)
			}
		}
		return true
	}
	if domain == "" || !strings.EqualFold(domain, cfgDomain) {
		if typ == "set" {
			c.replyFileIQError(n, cfgDomain, "item-not-found", "cancel")
		}
		return true
	}
	targetID := numericUserID(bare)
	if targetID <= 0 {
		if typ == "set" {
			c.replyFileIQError(n, cfgDomain, "item-not-found", "cancel")
		}
		return true
	}
	if targetID != self.user.ID {
		if _, err := c.srv.st.GetActiveUserByID(targetID); err != nil {
			if typ == "set" {
				c.replyFileIQError(n, bare, "item-not-found", "cancel")
			}
			return true
		}
	}
	delivered := false
	for _, rc := range c.srv.connsOfReady(targetID) {
		if rc == c && targetID == self.user.ID {
			continue
		}
		rcSnap := rc.snapshot()
		if res != "" && rcSnap.resource != res {
			continue
		}
		clone := n.Clone()
		clone.Set("from", self.fullJID)
		clone.Set("to", rcSnap.fullJID)
		if err := rc.writeNode(clone); err == nil {
			delivered = true
		}
	}
	if !delivered && typ == "set" {
		c.replyFileIQError(n, bare, "recipient-unavailable", "wait")
	}
	return true
}

func (c *Conn) relayHost() string {
	if c == nil || c.srv == nil {
		return "127.0.0.1"
	}
	c.stateMu.Lock()
	nc := c.nc
	c.stateMu.Unlock()
	if nc != nil {
		return c.srv.cfg.RelayHostForLocalAddr(nc.LocalAddr())
	}
	return c.srv.cfg.RelayHost()
}

func (c *Conn) answerStreamHostGet(n *xmlstream.Node, self connSnapshot, streamer string) bool {
	r := c.srv.FileRelay()
	if r == nil || r.PlainPort() == 0 {
		c.replyFileIQError(n, streamer, "service-unavailable", "cancel")
		return true
	}
	host := c.relayHost()
	q := xmlstream.NewNS("query", nsByteStreams)
	q.AddChild(xmlstream.NewNS("streamhost", nsByteStreams,
		"jid", streamer, "host", host, "port", strconv.Itoa(r.PlainPort())))
	if tp := r.TLSPort(); tp > 0 {
		q.AddChild(xmlstream.NewNS("streamhost", nsByteStreams,
			"jid", streamer, "host", host, "port", strconv.Itoa(tp), "ssl", "1"))
	}
	res := xmlstream.New("iq", "type", "result", "id", n.Get("id"), "from", streamer)
	if self.fullJID != "" {
		res.Set("to", self.fullJID)
	}
	res.AddChild(q)
	_ = c.writeNode(res)
	return true
}

// handleDiscoItemsIQ handles disco#items get queries to the server domain or
// its child services. Returns true when handled.
func (c *Conn) handleDiscoItemsIQ(n, query *xmlstream.Node) bool {
	if n == nil {
		return false
	}
	self := c.snapshot()
	if !self.authenticated {
		return false
	}
	to := strings.TrimSpace(n.Get("to"))
	bare, _, domain, _ := splitJID(to)
	cfgDomain := c.srv.cfg.Domain
	streamer := "streamer." + cfgDomain
	target := ""
	switch {
	case to == "":
		target = cfgDomain
	case strings.EqualFold(bare, cfgDomain):
		target = cfgDomain
	case strings.EqualFold(bare, streamer) || strings.EqualFold(domain, streamer):
		target = streamer
	default:
		return false
	}
	q := xmlstream.NewNS("query", nsDiscoItems)
	if target == cfgDomain {
		q.AddChild(xmlstream.NewNS("item", nsDiscoItems, "jid", streamer, "name", "File Transfer Relay"))
		q.AddChild(xmlstream.NewNS("item", nsDiscoItems, "jid", "conference."+cfgDomain, "name", "Chatroom Service"))
	}
	res := xmlstream.New("iq", "type", "result", "id", n.Get("id"), "from", target)
	if self.fullJID != "" {
		res.Set("to", self.fullJID)
	}
	res.AddChild(q)
	_ = c.writeNode(res)
	return true
}

// handleStreamerDiscoInfo answers disco#info get queries addressed to
// streamer.<domain>. Returns true when handled.
func (s *Server) handleStreamerDiscoInfo(c *Conn, n *xmlstream.Node) bool {
	if n == nil {
		return false
	}
	self := c.snapshot()
	if !self.authenticated {
		return false
	}
	to := strings.TrimSpace(n.Get("to"))
	bare, _, domain, _ := splitJID(to)
	cfgDomain := s.cfg.Domain
	streamer := "streamer." + cfgDomain
	conference := "conference." + cfgDomain
	isStreamer := strings.EqualFold(bare, streamer) || strings.EqualFold(domain, streamer)
	isConference := strings.EqualFold(bare, conference) || strings.EqualFold(domain, conference)
	if !isStreamer && !isConference {
		return false
	}
	q := xmlstream.NewNS("query", nsDiscoInfo)
	res := xmlstream.New("iq", "type", "result", "id", n.Get("id"))
	if isStreamer {
		res.Set("from", streamer)
		q.AddChild(xmlstream.NewNS("identity", nsDiscoInfo,
			"category", "proxy", "type", "bytestreams", "name", "File Transfer Relay"))
		q.AddChild(xmlstream.NewNS("feature", nsDiscoInfo, "var", nsByteStreams))
		q.AddChild(xmlstream.NewNS("feature", nsDiscoInfo, "var", nsDiscoInfo))
	} else {
		res.Set("from", conference)
		q.AddChild(xmlstream.NewNS("identity", nsDiscoInfo,
			"category", "conference", "type", "text", "name", "Chatroom Service"))
		for _, f := range []string{
			nsDiscoInfo, nsDiscoItems, nsMuc, nsMucOwner, nsMucAdmin,
			"muc_public", "muc_hidden", "muc_temporary", "muc_open",
			"muc_unmoderated", "muc_nonanonymous", "muc_passwordprotected", "muc_unsecured",
		} {
			q.AddChild(xmlstream.NewNS("feature", nsDiscoInfo, "var", f))
		}
	}
	if self.fullJID != "" {
		res.Set("to", self.fullJID)
	}
	res.AddChild(q)
	_ = c.writeNode(res)
	return true
}
