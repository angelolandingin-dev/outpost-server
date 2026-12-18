package server

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// handleOfflineSIOffer accepts an SI offer for an offline DM recipient: the
// sender receives an offline SI accept result and its subsequent bytestream IQ
// is captured so the file bytes can be stored under <DataDir>/files.
func (s *Server) handleOfflineSIOffer(c *Conn, n, si *xmlstream.Node, self connSnapshot, targetUser *store.User, targetBare, sid, hash string, fileSize int64, fileNode *xmlstream.Node) bool {
	if targetUser == nil || targetUser.ID <= 0 || targetUser.ID == self.user.ID {
		c.replyFileIQError(n, targetBare, "not-acceptable", "cancel")
		return true
	}
	if s.cfg.MaxFileBytes > 0 && fileSize > s.cfg.MaxFileBytes {
		c.replyFileIQError(n, targetBare, "not-allowed", "cancel")
		return true
	}
	if fileNode == nil || fileSize <= 0 {
		c.replyFileIQError(n, targetBare, "not-acceptable", "cancel")
		return true
	}
	if _, ok := s.relayPlainAddr(); !ok {
		c.replyFileIQError(n, targetBare, "service-unavailable", "cancel")
		return true
	}
	if !s.offlineQuotaAllows(targetUser.ID, fileSize) {
		c.replyFileIQError(n, targetBare, "not-allowed", "cancel")
		return true
	}
	if sid == "" {
		sid = "off_" + randomHex(8)
	}
	fileName := strings.TrimSpace(fileNode.Get("name"))
	orgName := strings.TrimSpace(fileNode.Get("orgname"))
	cp := &offlineCapture{
		sid:             sid,
		hash:            hash,
		senderUID:       self.user.ID,
		senderFull:      self.fullJID,
		senderSessionID: self.sessionID,
		senderBare:      self.bareJID,
		targetUID:       targetUser.ID,
		targetBare:      targetBare,
		fileName:        fileName,
		orgName:         orgName,
		size:            fileSize,
		offerNode:       n.Clone(),
		createdAt:       time.Now(),
	}
	s.filesState().addCapture(cp)
	res := buildSIAcceptResult(n.Get("id"), targetBare, self.fullJID, hash, sid, true)
	res.Set("sid", self.sessionID)
	_ = c.writeNode(res)
	return true
}

// handlePendingOfflineByStream intercepts the bytestream IQ following an
// accepted offline SI offer, arms the relay incoming handler, and replies with
// the IQ result the sender waits on before dialing the relay.
func (s *Server) handlePendingOfflineByStream(c *Conn, n, query *xmlstream.Node, self connSnapshot) bool {
	sid := strings.TrimSpace(query.Get("sid"))
	if sid == "" {
		return false
	}
	cp := s.filesState().takeCapture(sid, self.user.ID)
	if cp == nil {
		return false
	}
	if cp.senderFull != "" && !strings.EqualFold(cp.senderFull, self.fullJID) {
		c.replyFileIQError(n, s.cfg.Domain, "not-allowed", "cancel")
		return true
	}
	r := s.FileRelay()
	if r == nil {
		c.replyFileIQError(n, s.cfg.Domain, "service-unavailable", "cancel")
		return true
	}
	cpCopy := *cp
	if !r.HandleIncoming(cp.hash, func(nc net.Conn) {
		s.receiveOfflineFile(nc, &cpCopy)
	}) {
		c.replyFileIQError(n, s.cfg.Domain, "service-unavailable", "cancel")
		return true
	}
	c.replyIQResult(n, nil)
	return true
}

// receiveOfflineFile reads the uploaded bytes into <DataDir>/files/<random>.bin
// (never using a client filename), then queues a server-originated offline SI
// offer for the target that is delivered on the recipient's next login.
func (s *Server) receiveOfflineFile(nc net.Conn, cp *offlineCapture) {
	defer nc.Close()
	if cp == nil || cp.size <= 0 {
		return
	}
	if s.cfg.MaxFileBytes > 0 && cp.size > s.cfg.MaxFileBytes {
		return
	}
	if !s.reserveOfflineUpload(cp.targetUID, cp.size) {
		return
	}
	released := false
	defer func() {
		if !released {
			s.releaseOfflineUpload(cp.targetUID, cp.size)
		}
	}()
	dir := s.offlineFilesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	var path string
	var f *os.File
	for attempt := 0; attempt < 4; attempt++ {
		candidate := filepath.Join(dir, randomHex(16)+".bin")
		ff, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			path = candidate
			f = ff
			break
		}
	}
	if f == nil {
		return
	}
	_ = nc.SetReadDeadline(time.Now().Add(5 * time.Minute))
	written, copyErr := io.CopyN(f, nc, cp.size)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || written != cp.size {
		_ = os.Remove(path)
		return
	}

	offer := cp.offerNode.Clone()
	offerID := "OM_" + randomHex(8)
	offer.Set("id", offerID)
	offer.Set("type", "set")
	offer.Set("from", cp.senderBare)
	offer.Set("to", cp.targetBare)
	offer.Set("offline", "true")
	offer.Set("sid", cp.senderSessionID)
	offer.Set("hash", cp.hash)
	if si := offer.Child("si"); si != nil {
		si.Set("id", cp.sid)
	} else {
		si := xmlstream.NewNS("si", nsSI, "id", cp.sid, "profile", nsFileTransfer)
		offer.AddChild(si)
	}
	now := time.Now()
	off := &serverOffer{
		id:        offerID,
		kind:      "offlineFile",
		targetUID: cp.targetUID,
		path:      path,
		size:      cp.size,
		hash:      cp.hash,
		sid:       cp.sid,
		createdAt: now,
		expires:   now.Add(offlineOfferTTL),
	}
	// Publish the in-memory offer before queueing so a recipient who connects
	// immediately can still accept it.
	s.filesState().addOffer(off)
	s.offlineMu.Lock()
	qerr := s.st.QueueOfflineFile(cp.targetUID, cp.senderBare, offer.Serialize(), store.OfflineFile{
		OfferID:   offerID,
		TargetUID: cp.targetUID,
		Path:      path,
		Size:      cp.size,
		Hash:      cp.hash,
		SID:       cp.sid,
		CreatedAt: now.UTC().Format(time.RFC3339),
		ExpiresAt: now.Add(offlineOfferTTL).UTC().Format(time.RFC3339),
	})
	s.releaseOfflineUpload(cp.targetUID, cp.size)
	released = true
	s.offlineMu.Unlock()
	if qerr != nil {
		s.filesState().deleteOffer(offerID)
	}
}

// startServerSend sends the requester a bytestream IQ with the relay
// streamhost and streams off.path as the sender side of the relay.
func (s *Server) startServerSend(c *Conn, self connSnapshot, off *serverOffer) {
	if off == nil {
		return
	}
	r := s.FileRelay()
	if r == nil || r.PlainPort() == 0 {
		removeFiles([]string{off.path})
		return
	}
	if _, err := os.Stat(off.path); err != nil {
		return
	}
	r.RegisterHash(off.hash, pendingRelayTTL, off.size)
	fromJID := "streamer." + s.cfg.Domain
	relayHost := c.relayHost()
	bsID := "bs_" + randomHex(8)
	iq := xmlstream.New("iq", "type", "set", "id", bsID, "from", fromJID, "to", self.fullJID)
	q := xmlstream.NewNS("query", nsByteStreams, "sid", off.sid)
	q.AddChild(xmlstream.NewNS("streamhost", nsByteStreams,
		"jid", fromJID, "host", relayHost, "port", strconv.Itoa(r.PlainPort())))
	if tp := r.TLSPort(); tp > 0 && s.getTLSConfig() != nil {
		q.AddChild(xmlstream.NewNS("streamhost", nsByteStreams,
			"jid", fromJID, "host", relayHost, "port", strconv.Itoa(tp), "ssl", "1"))
	}
	iq.AddChild(q)
	if err := c.writeNode(iq); err != nil {
		removeFiles([]string{off.path})
		return
	}
	go func() {
		defer removeFiles([]string{off.path})
		if err := s.streamFileAsSender(off.hash, off.path); err != nil {
			s.Log.Printf("file stream failed sid=%s: %v", off.sid, err)
		}
	}()
}
