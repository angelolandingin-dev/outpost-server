package server

import (
	"context"

	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// Phase 5C scaffold — file relay, SI/bytestream IQ routing, profile and room
// photos. Full implementation lives in this file (plus internal/relay).

// StartFileRelay starts the plain and TLS relay listeners configured by the
// server config and attaches them to the server. It returns immediately after
// binding; listeners run until ctx is cancelled or the relay is closed.
func (s *Server) StartFileRelay(ctx context.Context) error { return nil }

// handleFileCommand handles server-directed file/photo commands:
// cmd 102 (user photo ZIP), cmd 115 (room photo ZIP), etc. Returns true when
// consumed.
func (c *Conn) handleFileCommand(n *xmlstream.Node, self connSnapshot, cmd, mt string) bool {
	return false
}

// handleSIQ handles a client IQ with a top-level <si xmlns='…/protocol/si'>
// child (SI file offer / accept). Returns true when handled.
func (c *Conn) handleSIQ(n, si *xmlstream.Node) bool { return false }

// handleByteStreamIQ handles IQ queries in the bytestreams namespace
// (streamhost discovery/relay). Returns true when handled.
func (c *Conn) handleByteStreamIQ(n, query *xmlstream.Node, typ string) bool { return false }

// handleDiscoItemsIQ handles disco#items get queries to the server domain or
// its child services. Returns true when handled.
func (c *Conn) handleDiscoItemsIQ(n, query *xmlstream.Node) bool { return false }

// handleStreamerDiscoInfo answers disco#info get queries addressed to
// streamer.<domain>. Returns true when handled.
func (s *Server) handleStreamerDiscoInfo(c *Conn, n *xmlstream.Node) bool { return false }
