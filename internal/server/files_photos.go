package server

import (
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

func buildSIStreamMethodX(xType string, asForm bool) *xmlstream.Node {
	x := xmlstream.NewNS("x", nsDataForm, "type", xType)
	field := xmlstream.NewNS("field", nsDataForm, "var", "stream-method")
	if asForm {
		field.Set("type", "list-single")
		opt := xmlstream.NewNS("option", nsDataForm)
		val := xmlstream.NewNS("value", nsDataForm)
		val.Text = nsByteStreams
		opt.AddChild(val)
		field.AddChild(opt)
	} else {
		val := xmlstream.NewNS("value", nsDataForm)
		val.Text = nsByteStreams
		field.AddChild(val)
	}
	x.AddChild(field)
	return x
}

func buildSIStreamMethodSubmit(sid string) *xmlstream.Node {
	si := xmlstream.NewNS("si", nsSI, "id", sid)
	feat := xmlstream.NewNS("feature", nsFeatureNeg)
	feat.AddChild(buildSIStreamMethodX("submit", false))
	si.AddChild(feat)
	return si
}

func buildSIAcceptResult(iqID, from, to, hash, sid string, offline bool) *xmlstream.Node {
	res := xmlstream.New("iq", "type", "result", "id", iqID)
	if from != "" {
		res.Set("from", from)
	}
	if to != "" {
		res.Set("to", to)
	}
	if hash != "" {
		res.Set("hash", hash)
	}
	if offline {
		res.Set("offline", "true")
	}
	res.AddChild(buildSIStreamMethodSubmit(sid))
	return res
}

// handlePhotoUploadOffer validates and accepts a profile/room photo upload SI
// offer (uploadprofile='1' / uploadroomprofile='1'), registering a pending
// upload that is armed when the sender's bytestream IQ arrives.
func (c *Conn) handlePhotoUploadOffer(n, si *xmlstream.Node, self connSnapshot, isRoom bool) bool {
	cfg := c.srv.cfg
	iqID := strings.TrimSpace(n.Get("id"))
	sid := strings.TrimSpace(si.Get("id"))
	if sid == "" {
		sid = iqID
	}
	if sid == "" {
		c.replyFileIQError(n, cfg.Domain, "bad-request", "modify")
		return true
	}
	to := strings.TrimSpace(n.Get("to"))
	fileNode := si.Child("file")
	if fileNode == nil {
		c.replyFileIQError(n, cfg.Domain, "not-acceptable", "cancel")
		return true
	}
	size, err := parseFileSizeAttr(fileNode.Get("size"))
	if err != nil || size <= 0 {
		c.replyFileIQError(n, cfg.Domain, "not-acceptable", "cancel")
		return true
	}
	if cfg.MaxPhotoBytes > 0 && size > cfg.MaxPhotoBytes {
		c.replyFileIQError(n, cfg.Domain, "not-allowed", "cancel")
		return true
	}
	name := strings.TrimSpace(fileNode.Get("name"))
	if name == "" {
		name = strings.TrimSpace(fileNode.Get("orgname"))
	}
	kind := "user"
	roomKey := ""
	var fileKey string
	if isRoom {
		kind = "room"
		bare, _, domain, _ := splitJID(to)
		if !isFileConferenceDomain(domain, cfg.Domain) {
			c.replyFileIQError(n, cfg.Domain, "item-not-found", "cancel")
			return true
		}
		roomKey = strings.ToLower(bare)
		role, err := c.srv.st.RoomMemberRole(roomKey, self.user.ID)
		if err != nil || (role != "O" && role != "A") {
			c.replyFileIQError(n, bare, "forbidden", "auth")
			return true
		}
		key, ok := roomPhotoKeyFromName(name)
		if !ok {
			c.replyFileIQError(n, bare, "not-acceptable", "modify")
			return true
		}
		fileKey = key
	} else {
		if to != "" {
			tbare := bareOf(to)
			if !strings.EqualFold(tbare, self.bareJID) {
				c.replyFileIQError(n, self.bareJID, "forbidden", "auth")
				return true
			}
		}
		key, ok := userPhotoKeyFromName(name)
		if !ok {
			c.replyFileIQError(n, self.bareJID, "not-acceptable", "modify")
			return true
		}
		fileKey = key
	}
	hash := strings.TrimSpace(n.Get("hash"))
	if hash == "" {
		if isRoom {
			hash = fileHashToken(sid, "", "")
		} else {
			hash = fileHashToken(sid, self.fullJID, to)
		}
	}
	up := &pendingUpload{
		sid:             sid,
		hash:            hash,
		senderFull:      self.fullJID,
		senderSessionID: self.sessionID,
		senderUID:       self.user.ID,
		kind:            kind,
		roomKey:         roomKey,
		fileKey:         fileKey,
		fileName:        name,
		size:            size,
		createdAt:       time.Now(),
	}
	c.srv.filesState().addUpload(up)
	from := self.fullJID
	if isRoom {
		from = to
	}
	res := buildSIAcceptResult(iqID, from, self.fullJID, hash, sid, false)
	_ = c.writeNode(res)
	return true
}

// handlePendingPhotoByStream intercepts the bytestream IQ following an
// accepted profile/room photo upload, arms the relay incoming handler, and
// replies with the IQ result the client waits on before dialing the relay.
func (c *Conn) handlePendingPhotoByStream(n, query *xmlstream.Node, self connSnapshot) bool {
	sid := strings.TrimSpace(query.Get("sid"))
	if sid == "" {
		return false
	}
	up := c.srv.filesState().takeUpload(sid, self.user.ID)
	if up == nil {
		return false
	}
	if up.senderFull != "" && !strings.EqualFold(up.senderFull, self.fullJID) {
		c.replyFileIQError(n, c.srv.cfg.Domain, "not-allowed", "cancel")
		return true
	}
	if c.srv.cfg.MaxPhotoBytes > 0 && up.size > c.srv.cfg.MaxPhotoBytes {
		c.replyFileIQError(n, c.srv.cfg.Domain, "not-allowed", "cancel")
		return true
	}
	r := c.srv.FileRelay()
	if r == nil {
		c.replyFileIQError(n, c.srv.cfg.Domain, "service-unavailable", "cancel")
		return true
	}
	upCopy := *up
	if !r.HandleIncoming(up.hash, func(nc net.Conn) {
		c.srv.receivePhotoUpload(nc, &upCopy)
	}) {
		c.replyFileIQError(n, c.srv.cfg.Domain, "service-unavailable", "cancel")
		return true
	}
	c.replyIQResult(n, nil)
	return true
}

func (s *Server) findConnBySession(uid int64, sessionID string) *Conn {
	if sessionID == "" {
		return nil
	}
	for _, cn := range s.connsOf(uid) {
		if cn.sessionID == sessionID {
			return cn
		}
	}
	return nil
}

// receivePhotoUpload runs on the relay handler goroutine once the uploader
// connects to the relay with the pending routing hash.
func (s *Server) receivePhotoUpload(nc net.Conn, up *pendingUpload) {
	defer nc.Close()
	if nc == nil || up == nil || up.size <= 0 {
		return
	}
	if s.cfg.MaxPhotoBytes > 0 && up.size > s.cfg.MaxPhotoBytes {
		return
	}
	_ = nc.SetReadDeadline(time.Now().Add(2 * time.Minute))
	data := make([]byte, int(up.size))
	if _, err := io.ReadFull(nc, data); err != nil {
		return
	}
	if !validPhotoBytes(data) {
		s.Log.Printf("rejected invalid photo upload kind=%s uid=%d size=%d", up.kind, up.senderUID, len(data))
		return
	}
	if up.kind == "room" {
		if role, err := s.st.RoomMemberRole(up.roomKey, up.senderUID); err != nil || (role != "O" && role != "A") {
			return
		}
		if err := writeFileAtomic(s.roomPhotoPath(up.roomKey), data); err != nil {
			s.Log.Printf("store room photo failed room=%s: %v", up.roomKey, err)
			return
		}
		if err := s.st.UpdateRoomPhotoKey(up.roomKey, up.fileKey); err != nil {
			s.Log.Printf("update room photo key failed room=%s: %v", up.roomKey, err)
			return
		}
		s.broadcastRoomPhotoKey(up.roomKey, up.fileKey)
		return
	}
	if err := writeFileAtomic(s.userPhotoPath(up.senderUID), data); err != nil {
		s.Log.Printf("store user photo failed uid=%d: %v", up.senderUID, err)
		return
	}
	if err := s.st.UpdateUserPhotoKey(up.senderUID, up.fileKey); err != nil {
		s.Log.Printf("update user photo key failed uid=%d: %v", up.senderUID, err)
		return
	}
	fresh, err := s.st.GetUserByID(up.senderUID)
	if err != nil {
		return
	}
	s.updateUserSnapshot(fresh)
	uploader := s.findConnBySession(up.senderUID, up.senderSessionID)
	updatedSnap := connSnapshot{
		sessionID: up.senderSessionID,
		bound:     true,
		ready:     true,
		user:      *fresh,
		hasUser:   true,
		fullJID:   up.senderFull,
		bareJID:   s.cfg.UserJID(fresh.ID),
		available: true,
	}
	s.broadcastProfileUpdate(uploader, updatedSnap)
}

func (s *Server) broadcastRoomPhotoKey(roomKey, photoKey string) {
	roomBare := roomKey
	if r, err := s.st.GetRoom(roomKey); err == nil && strings.TrimSpace(r.Key) != "" {
		roomBare = r.Key
	}
	members, err := s.st.ListActiveRoomMemberIDs(roomKey)
	if err != nil || len(members) == 0 {
		return
	}
	for _, uid := range members {
		for _, rc := range s.connsOfReady(uid) {
			snap := rc.snapshot()
			msg := xmlstream.New("message",
				"type", "custom",
				"from", roomBare,
				"to", snap.fullJID,
				"mt", "3",
				"cmd", "114",
			)
			body := xmlstream.New("body")
			body.Text = photoKey
			msg.AddChild(body)
			_ = rc.writeNode(msg)
		}
	}
}

// handleUserPhotoZipCmd serves cmd='102' (user photo ZIP download). Entry
// names are "<uid>_<photoKey>.jpg" matching Phoenix handleProfileZip.
func (c *Conn) handleUserPhotoZipCmd(n *xmlstream.Node, self connSnapshot) {
	body := ""
	if b := n.Child("body"); b != nil {
		body = strings.TrimSpace(b.Text)
	}
	all := body == "" || body == "-1"
	var ids []int64
	if !all {
		tokens := strings.FieldsFunc(body, func(r rune) bool {
			return r == ',' || r == '|' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
		})
		for _, tok := range tokens {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				continue
			}
			if tok == "-1" {
				all = true
				ids = nil
				break
			}
			id, err := strconv.ParseInt(tok, 10, 64)
			if err != nil || id <= 0 {
				continue
			}
			ids = append(ids, id)
			if len(ids) >= maxFileCmdList {
				break
			}
		}
	}
	entries := make([]zipEntry, 0)
	if all {
		users, err := c.srv.st.ListActiveUsers()
		if err == nil {
			for i := range users {
				u := &users[i]
				path := c.srv.userPhotoPath(u.ID)
				if st, err := os.Stat(path); err != nil || st.IsDir() || st.Size() == 0 {
					continue
				}
				key := strings.TrimSpace(u.PhotoKey)
				if key == "" {
					key = "U" + strconv.FormatInt(u.ID, 10)
				}
				if !validSafeComponent(key) {
					continue
				}
				entries = append(entries, zipEntry{
					name: strconv.FormatInt(u.ID, 10) + "_" + key + ".jpg",
					path: path,
				})
				if len(entries) >= 1000 {
					break
				}
			}
		}
	} else {
		seen := make(map[int64]bool, len(ids))
		for _, id := range ids {
			if seen[id] {
				continue
			}
			seen[id] = true
			u, err := c.srv.st.GetActiveUserByID(id)
			if err != nil {
				continue
			}
			path := c.srv.userPhotoPath(u.ID)
			if st, err := os.Stat(path); err != nil || st.IsDir() || st.Size() == 0 {
				continue
			}
			key := strings.TrimSpace(u.PhotoKey)
			if key == "" {
				key = "U" + strconv.FormatInt(u.ID, 10)
			}
			if !validSafeComponent(key) {
				continue
			}
			entries = append(entries, zipEntry{
				name: strconv.FormatInt(u.ID, 10) + "_" + key + ".jpg",
				path: path,
			})
		}
	}
	if len(entries) == 0 {
		return
	}
	tmp, size, err := c.srv.buildPhotoZip(entries)
	if err != nil || size <= 0 {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
		return
	}
	c.sendPhotoZipOffer(self, "zipUsers", tmp, size, "profilephotos.zip", "downloadprofile", "")
}

// handleRoomPhotoZipCmd serves cmd='115' (room photo ZIP download). Entry
// names are "<roomKey>@D@<photoKey>" matching Phoenix handleRoomProfileZip.
func (c *Conn) handleRoomPhotoZipCmd(n *xmlstream.Node, self connSnapshot) {
	body := ""
	if b := n.Child("body"); b != nil {
		body = strings.TrimSpace(b.Text)
	}
	if body == "" {
		return
	}
	rsid := strings.TrimSpace(n.Get("rsid"))
	tokens := strings.FieldsFunc(body, func(r rune) bool {
		return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	entries := make([]zipEntry, 0)
	seen := make(map[string]bool)
	count := 0
	for _, tok := range tokens {
		if count >= maxFileCmdList {
			break
		}
		bare, _, _, _ := splitJID(tok)
		if bare == "" {
			bare = tok
		}
		roomKey := strings.ToLower(strings.TrimSpace(bare))
		if roomKey == "" || seen[roomKey] {
			continue
		}
		seen[roomKey] = true
		count++
		ok, err := c.srv.st.IsActiveRoomMember(roomKey, self.user.ID)
		if err != nil || !ok {
			continue
		}
		room, err := c.srv.st.GetRoom(roomKey)
		if err != nil || room == nil || strings.TrimSpace(room.PhotoKey) == "" {
			continue
		}
		path := c.srv.roomPhotoPath(room.Key)
		if st, err := os.Stat(path); err != nil || st.IsDir() || st.Size() == 0 {
			continue
		}
		photoKey := strings.TrimSpace(room.PhotoKey)
		if !validSafeComponent(photoKey) {
			continue
		}
		canonical := room.Key
		if canonical == "" {
			canonical = roomKey
		}
		if strings.ContainsAny(canonical, `/\`) || strings.Contains(canonical, "..") || strings.HasPrefix(canonical, ".") {
			continue
		}
		entries = append(entries, zipEntry{
			name: canonical + "@D@" + photoKey,
			path: path,
		})
	}
	if len(entries) == 0 {
		return
	}
	tmp, size, err := c.srv.buildPhotoZip(entries)
	if err != nil || size <= 0 {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
		return
	}
	c.sendPhotoZipOffer(self, "zipRooms", tmp, size, "roomphotos.zip", "downloadroomprofile", rsid)
}

// sendPhotoZipOffer sends a silent server-originated SI offer for a photo ZIP.
// The recipient's accept IQ result triggers startServerSend, which offers a
// relay streamhost and streams the ZIP as the sender side of the relay.
func (c *Conn) sendPhotoZipOffer(self connSnapshot, kind, path string, size int64, zipName, offerAttr, rsid string) {
	r := c.srv.FileRelay()
	if r == nil || r.PlainPort() == 0 {
		_ = os.Remove(path)
		return
	}
	sid := "zip_" + randomHex(8)
	fromJID := "streamer." + c.srv.cfg.Domain
	toJID := self.fullJID
	hash := fileHashToken(sid, fromJID, toJID)
	r.RegisterHash(hash, zipOfferTTL, size)
	offerID := "OM_" + randomHex(8)
	now := time.Now()
	off := &serverOffer{
		id:        offerID,
		kind:      kind,
		targetUID: self.user.ID,
		path:      path,
		size:      size,
		hash:      hash,
		sid:       sid,
		createdAt: now,
		expires:   now.Add(zipOfferTTL),
	}
	c.srv.filesState().addOffer(off)

	iq := xmlstream.New("iq",
		"type", "set",
		"id", offerID,
		"from", fromJID,
		"to", toJID,
		"sid", sid,
		"hash", hash,
	)
	iq.Set(offerAttr, "1")
	iq.Set("silent", "1")
	if rsid != "" {
		iq.Set("rsid", rsid)
	}
	si := xmlstream.NewNS("si", nsSI, "id", sid, "profile", nsFileTransfer)
	si.AddChild(xmlstream.NewNS("file", nsFileTransfer,
		"name", zipName, "size", strconv.FormatInt(size, 10)))
	feat := xmlstream.NewNS("feature", nsFeatureNeg)
	feat.AddChild(buildSIStreamMethodX("form", true))
	si.AddChild(feat)
	iq.AddChild(si)
	if err := c.writeNode(iq); err != nil {
		c.srv.filesState().deleteOffer(offerID)
	}
}
