package server

import "github.com/angelolandingin-dev/outpost-server/internal/xmlstream"

// Phase 5A scaffold — rooms / MUC. Full implementation lives in this file
// (plus internal/store/rooms.go). The hook signatures below are called from
// handlers.go / server.go and must be preserved.

// handleDirectedPresence handles a <presence> carrying a 'to' attribute:
// room joins/leaves (to=<room>@conference.<domain>/<nick>) and probes.
func (c *Conn) handleDirectedPresence(n *xmlstream.Node) {}

// handleMucIQ handles muc#owner (room config GET/SET) and muc#admin (kick)
// IQs addressed to a conference room. Returns true when handled.
func (c *Conn) handleMucIQ(n *xmlstream.Node, query *xmlstream.Node, typ string) bool {
	return false
}

// handleRoomMessage routes a groupchat stanza addressed to a conference room.
func (c *Conn) handleRoomMessage(n *xmlstream.Node, self connSnapshot) {}

// handleRoomCommand handles room-related custom-message commands:
// cmd 44 (room list pull), 86 (notify toggle), 112 (member list),
// 126 (last-seen / Seen-by), 142 (room pin). Returns true when consumed.
func (c *Conn) handleRoomCommand(n *xmlstream.Node, self connSnapshot, cmd string) bool {
	return false
}

// sendRoomList pushes the cmd="44" room list for the requester (login and
// on-demand cmd="44" pulls).
func (s *Server) sendRoomList(c *Conn) {}

// cleanupRoomPresence broadcasts unavailable room presence for rooms joined
// by a connection that is closing.
func (s *Server) cleanupRoomPresence(c *Conn, snap connSnapshot) {}
