package server

import (
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// beginRoomUpload intercepts the sender's bytestream IQ for a room transfer:
// it acknowledges the sender, arms a one-shot relay handler on the offer hash
// and buffers the uploaded bytes so every accepting member can download them
// independently afterwards.
func (s *Server) beginRoomUpload(c *Conn, n *xmlstream.Node, self connSnapshot, rt *roomTransfer) {
	if rt == nil || c == nil {
		return
	}
	if self.user.ID != rt.senderUID {
		c.replyFileIQError(n, rt.roomBare, "forbidden", "auth")
		return
	}
	if rt.senderFull != "" && self.fullJID != rt.senderFull {
		c.replyFileIQError(n, rt.roomBare, "forbidden", "auth")
		return
	}
	r := s.FileRelay()
	if r == nil {
		c.replyFileIQError(n, rt.roomBare, "service-unavailable", "cancel")
		return
	}
	rt.mu.Lock()
	if rt.uploadStarted || rt.uploadDone {
		rt.mu.Unlock()
		c.replyFileIQError(n, rt.roomBare, "not-acceptable", "cancel")
		return
	}
	rt.uploadStarted = true
	rt.mu.Unlock()
	r.RegisterHash(rt.hash, pendingRelayTTL, rt.size)
	if !r.HandleIncoming(rt.hash, func(nc net.Conn) {
		s.receiveRoomUpload(nc, rt)
	}) {
		rt.mu.Lock()
		rt.uploadStarted = false
		rt.mu.Unlock()
		c.replyFileIQError(n, rt.roomBare, "service-unavailable", "cancel")
		return
	}
	c.replyIQResult(n, nil)
}

func (s *Server) receiveRoomUpload(nc net.Conn, rt *roomTransfer) {
	defer nc.Close()
	if rt == nil || rt.size <= 0 {
		s.abortRoomTransfer(rt)
		return
	}
	if s.cfg.MaxFileBytes > 0 && rt.size > s.cfg.MaxFileBytes {
		s.abortRoomTransfer(rt)
		return
	}
	if !s.filesState().tryReserveRoomSpool(rt, rt.size) {
		s.abortRoomTransfer(rt)
		return
	}
	dir := s.offlineFilesDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.abortRoomTransfer(rt)
		return
	}
	var path string
	var f *os.File
	for attempt := 0; attempt < 4; attempt++ {
		candidate := filepath.Join(dir, "room-"+randomHex(16)+".bin")
		ff, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			path = candidate
			f = ff
			break
		}
	}
	if f == nil {
		s.abortRoomTransfer(rt)
		return
	}
	_ = nc.SetReadDeadline(time.Now().Add(5 * time.Minute))
	written, copyErr := io.CopyN(f, nc, rt.size)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil || written != rt.size {
		_ = os.Remove(path)
		s.abortRoomTransfer(rt)
		return
	}

	rt.mu.Lock()
	rt.blobPath = path
	rt.uploadDone = true
	rt.expires = time.Now().Add(pendingRelayTTL)
	uids := make([]int64, 0, len(rt.accepted))
	for uid := range rt.accepted {
		uids = append(uids, uid)
	}
	rt.mu.Unlock()

	r := s.FileRelay()
	if r == nil {
		return
	}
	r.RegisterHash(rt.hash, pendingRelayTTL, rt.size)
	if !r.HandleIncomingPersistent(rt.hash, func(conn net.Conn) {
		s.serveRoomBlob(conn, rt)
	}) {
		s.abortRoomTransfer(rt)
		return
	}
	for _, uid := range uids {
		if uid == rt.senderUID {
			continue
		}
		s.maybePushRoomBytestream(uid, rt)
	}
}

func (s *Server) serveRoomBlob(nc net.Conn, rt *roomTransfer) {
	if rt == nil {
		return
	}
	rt.mu.Lock()
	path := rt.blobPath
	rt.mu.Unlock()
	if path == "" {
		return
	}
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	_ = nc.SetWriteDeadline(time.Now().Add(5 * time.Minute))
	_, _ = io.Copy(nc, f)
}

func (s *Server) maybePushRoomBytestream(uid int64, rt *roomTransfer) {
	if rt == nil || uid <= 0 || uid == rt.senderUID {
		return
	}
	rt.mu.Lock()
	done := rt.uploadDone
	rt.mu.Unlock()
	if !done {
		return
	}
	r := s.FileRelay()
	if r == nil || r.PlainPort() == 0 {
		return
	}
	streamer := "streamer." + s.cfg.Domain
	for _, rc := range s.connsOfReady(uid) {
		snap := rc.snapshot()
		if snap.closed || !snap.hasUser || snap.fullJID == "" {
			continue
		}
		iq := xmlstream.New("iq",
			"type", "set",
			"id", "bs_"+randomHex(8),
			"from", streamer,
			"to", snap.fullJID,
			"enc", "0",
			"chatroom", "1",
		)
		relayHost := rc.relayHost()
		q := xmlstream.NewNS("query", nsByteStreams, "sid", rt.sid)
		q.AddChild(xmlstream.NewNS("streamhost", nsByteStreams,
			"jid", streamer,
			"host", relayHost,
			"port", strconv.Itoa(r.PlainPort()),
		))
		if tp := r.TLSPort(); tp > 0 && s.getTLSConfig() != nil {
			q.AddChild(xmlstream.NewNS("streamhost", nsByteStreams,
				"jid", streamer,
				"host", relayHost,
				"port", strconv.Itoa(tp), "ssl", "1",
			))
		}
		iq.AddChild(q)
		_ = rc.writeNode(iq)
	}
}

func (s *Server) abortRoomTransfer(rt *roomTransfer) {
	if rt == nil {
		return
	}
	rt.mu.Lock()
	path := rt.blobPath
	rt.blobPath = ""
	rt.mu.Unlock()
	removeFiles([]string{path})
	st := s.filesState()
	st.releaseRoomSpool(rt)
	if st.roomTransferBySID(rt.senderUID, rt.sid) == rt {
		st.deleteRoomTransfer(rt.senderUID, rt.sid)
	}
	if r := s.FileRelay(); r != nil {
		r.RemoveIncoming(rt.hash)
		r.UnregisterHash(rt.hash)
	}
}
