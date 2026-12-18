package server

import (
	"sort"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// SessionInfo describes one live authenticated XMPP client connection.
type SessionInfo struct {
	SessionID   string   `json:"sessionId"`
	UserID      int64    `json:"userId"`
	Username    string   `json:"username"`
	DisplayName string   `json:"displayName"`
	FullJID     string   `json:"fullJid"`
	Resource    string   `json:"resource"`
	Show        string   `json:"show"`
	Status      string   `json:"status"`
	Invisible   bool     `json:"invisible"`
	TLS         bool     `json:"tls"`
	RemoteAddr  string   `json:"remoteAddr"`
	ConnectedAt string   `json:"connectedAt"`
	JoinedRooms []string `json:"joinedRooms"`
}

// ListSessions returns active authenticated & bound sessions sorted by
// connection time descending (newest first).
func (s *Server) ListSessions() []SessionInfo {
	if s == nil {
		return []SessionInfo{}
	}
	conns := s.allConns()
	type item struct {
		info SessionInfo
		at   time.Time
	}
	items := make([]item, 0, len(conns))
	for _, c := range conns {
		c.stateMu.Lock()
		snap := c.snapshotLocked()
		at := c.connectedAt
		addr := c.peerAddr
		if addr == "" && c.nc != nil && c.nc.RemoteAddr() != nil {
			addr = c.nc.RemoteAddr().String()
		}
		rooms := make([]string, 0, len(c.joinedRooms))
		for rk := range c.joinedRooms {
			rooms = append(rooms, rk)
		}
		c.stateMu.Unlock()

		if snap.closed || !snap.authenticated || !snap.bound || !snap.hasUser {
			continue
		}
		sort.Strings(rooms)
		items = append(items, item{
			at: at,
			info: SessionInfo{
				SessionID:   snap.sessionID,
				UserID:      snap.user.ID,
				Username:    snap.user.Username,
				DisplayName: snap.user.DisplayName,
				FullJID:     snap.fullJID,
				Resource:    snap.resource,
				Show:        snap.show,
				Status:      snap.status,
				Invisible:   snap.invisible,
				TLS:         snap.tlsStarted,
				RemoteAddr:  addr,
				ConnectedAt: at.UTC().Format(time.RFC3339),
				JoinedRooms: rooms,
			},
		})
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].at.Equal(items[j].at) {
			return items[i].at.After(items[j].at)
		}
		return items[i].info.SessionID < items[j].info.SessionID
	})
	out := make([]SessionInfo, len(items))
	for i, it := range items {
		out[i] = it.info
	}
	return out
}

// DisconnectSession forcibly closes a live connection by session ID.
func (s *Server) DisconnectSession(sessionID string) bool {
	if s == nil || strings.TrimSpace(sessionID) == "" {
		return false
	}
	s.mu.Lock()
	var target *Conn
	for c := range s.allActive {
		if c.sessionID == sessionID {
			target = c
			break
		}
	}
	s.mu.Unlock()
	if target == nil {
		return false
	}
	target.Close()
	return true
}

// DisconnectUser forcibly closes all active sessions belonging to userID.
func (s *Server) DisconnectUser(userID int64) int {
	if s == nil || userID <= 0 {
		return 0
	}
	conns := s.connsOf(userID)
	closed := 0
	for _, c := range conns {
		if c.snapshot().closed {
			continue
		}
		c.Close()
		closed++
	}
	return closed
}

// RefreshUserSnapshot updates the cached user record (including Role,
// DisplayName, etc.) on all live XMPP connections for u.ID.
func (s *Server) RefreshUserSnapshot(u *store.User) {
	if s == nil || u == nil || u.ID <= 0 {
		return
	}
	s.updateUserSnapshot(u)
}

// TLSInfo inspects the server's active TLS configuration.
func (s *Server) TLSInfo() TLSInfo {
	if s == nil {
		return TLSInfo{Source: "disabled", DNSNames: []string{}, IPAddresses: []string{}, SANs: []string{}}
	}
	return InspectTLSConfig(s.cfg, s.getTLSConfig())
}

// NotifyRoomConfigChanged broadcasts an updated muc#owner roomconfig push to
// online room members and removes any online occupants no longer in the room.
func (s *Server) NotifyRoomConfigChanged(roomKey string) {
	if s == nil || s.st == nil {
		return
	}
	roomKey = strings.ToLower(strings.TrimSpace(roomKey))
	if roomKey == "" {
		return
	}
	room, err := s.st.GetRoom(roomKey)
	if err != nil || room == nil || !room.IsActive {
		return
	}
	members, err := s.st.ListRoomMembers(roomKey)
	if err != nil {
		return
	}
	activeSet := make(map[int64]bool, len(members))
	for _, m := range members {
		activeSet[m.UserID] = true
	}

	formQuery := s.mucRoomConfigQuery(*room, members, "submit")
	for _, m := range members {
		for _, cn := range s.mucOnlineConns(m.UserID) {
			cnSnap := cn.snapshot()
			if cnSnap.closed || cnSnap.fullJID == "" {
				continue
			}
			bcast := xmlstream.New("iq",
				"type", "set",
				"id", "rc_"+randomHex(6),
				"from", room.Key,
				"to", cnSnap.fullJID,
				"dt", room.UpdatedAt,
				"notify", "1",
				"adminonlychat", mucBit(room.AdminOnly),
				"leaveroom", mucBit(room.AllowLeave),
				"pkey", room.PhotoKey,
				"pinmsg", room.PinMessage,
			)
			bcast.AddChild(formQuery.Clone())
			_ = cn.writeNode(bcast)
		}
	}

	// Evict any online occupant who was removed from the room.
	occ := s.mucConnectionsInRoom(room.Key)
	removed := make(map[int64]bool)
	fallbackNick := make(map[int64]string)
	for _, oc := range occ {
		if !activeSet[oc.uid] {
			removed[oc.uid] = true
			if oc.nick != "" {
				fallbackNick[oc.uid] = oc.nick
			}
		}
	}
	if len(removed) > 0 {
		s.mucRemoveRoomOccupants(room.Key, removed, fallbackNick, s.cfg.Domain, "Removed")
	}
}

// NotifyRoomDeleted clears room occupancy and sends unavailable presence to
// online occupants after an admin deactivates a room.
func (s *Server) NotifyRoomDeleted(roomKey string) {
	if s == nil {
		return
	}
	roomKey = strings.ToLower(strings.TrimSpace(roomKey))
	if roomKey == "" {
		return
	}
	mucPresenceMu.Lock()
	defer mucPresenceMu.Unlock()
	occ := s.mucConnectionsInRoom(roomKey)
	for _, oc := range occ {
		oc.conn.stateMu.Lock()
		delete(oc.conn.joinedRooms, roomKey)
		oc.conn.stateMu.Unlock()
		if oc.closed || oc.full == "" {
			continue
		}
		nick := oc.nick
		if nick == "" {
			nick = "User"
		}
		p := xmlstream.New("presence", "from", roomKey+"/"+nick, "type", "unavailable", "to", oc.full)
		_ = oc.conn.writeNode(p)
	}
}
