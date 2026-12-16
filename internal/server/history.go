package server

import "github.com/angelolandingin-dev/outpost-server/internal/xmlstream"

// Phase 5B scaffold — history, pins, read state, settings sync. Full
// implementation lives in this file (plus internal/store/history.go). The hook
// signatures below are called from handlers.go and muc.go.

// recordDirectMessage persists a direct (1:1) message event: normal chat
// bodies, edits (<replace> with body), deletes (<replace> empty body),
// reactions (<x><reacted/>), acknowledgements (<x><acknowledge/> /
// <acknowledged/>), votes (vm attr). Ephemeral typing/receipt stanzas are
// ignored by the implementation.
func (s *Server) recordDirectMessage(self connSnapshot, n *xmlstream.Node, targetID int64, targetBare string) {
}

// recordRoomMessage persists a room groupchat event for convo_type="room".
// Called by handleRoomMessage after membership/authorization checks.
func (s *Server) recordRoomMessage(self connSnapshot, n *xmlstream.Node, roomKey string) {}

// handleHistoryCommand handles server-directed sync commands and personal
// star/pin/settings messages:
//   - mt="15" history/star log requests (mtype="star", synclog="1")
//   - cmd="151" DM pin sync (mode="GET") and live DM pins
//   - cmd="143" client settings GET/ADD sync
//   - cmd="74"/"89" read-state/activity-log pulls from the client
//   - type="star" star/unstar messages
//
// Returns true when the stanza was fully handled.
func (c *Conn) handleHistoryCommand(n *xmlstream.Node, self connSnapshot, cmd, mt string) bool {
	return false
}
