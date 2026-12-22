package server

import (
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const minSelfServicePasswordLen = 8

// handlePasswordIQ handles self-service password change:
//
//	<iq type='set' id='...'><query xmlns='outpost:password' current='...' next='...'/></iq>
func (c *Conn) handlePasswordIQ(iq, q *xmlstream.Node, self connSnapshot) {
	if c.srv == nil || c.srv.st == nil {
		c.replyIQError(iq, "cancel", "internal-server-error")
		return
	}
	current := q.Get("current")
	next := q.Get("next")
	if len(next) < minSelfServicePasswordLen {
		c.replyIQError(iq, "modify", "not-acceptable")
		return
	}
	uidStr := strconv.FormatInt(self.user.ID, 10)
	if _, err := c.srv.st.VerifyPassword(uidStr, current); err != nil {
		c.replyIQError(iq, "auth", "not-authorized")
		return
	}
	if err := c.srv.st.SetPassword(uidStr, next); err != nil {
		c.replyIQError(iq, "cancel", "internal-server-error")
		return
	}
	res := xmlstream.NewNS("query", nsOutpostPassword, "ok", "1")
	c.replyIQResult(iq, res)
}

// handleSessionsIQ handles listing and revoking the authenticated user's own
// active sessions:
//
//	GET: <iq type='get' id='...'><query xmlns='outpost:sessions'/></iq>
//	SET: <iq type='set' id='...'><query xmlns='outpost:sessions' action='revoke' session_id='...'/></iq>
func (c *Conn) handleSessionsIQ(iq, q *xmlstream.Node, typ string, self connSnapshot) {
	if c.srv == nil {
		c.replyIQError(iq, "cancel", "internal-server-error")
		return
	}
	if typ == "get" {
		type sessRow struct {
			id          string
			resource    string
			remote      string
			connectedAt time.Time
			current     bool
		}
		conns := c.srv.connsOf(self.user.ID)
		rows := make([]sessRow, 0, len(conns))
		for _, cn := range conns {
			cn.stateMu.Lock()
			snap := cn.snapshotLocked()
			at := cn.connectedAt
			addr := cn.peerAddr
			if addr == "" && cn.nc != nil && cn.nc.RemoteAddr() != nil {
				addr = cn.nc.RemoteAddr().String()
			}
			cn.stateMu.Unlock()
			if snap.closed || !snap.authenticated || !snap.bound || !snap.hasUser {
				continue
			}
			rows = append(rows, sessRow{
				id:          snap.sessionID,
				resource:    snap.resource,
				remote:      addr,
				connectedAt: at,
				current:     cn == c,
			})
		}
		sort.Slice(rows, func(i, j int) bool {
			if !rows[i].connectedAt.Equal(rows[j].connectedAt) {
				return rows[i].connectedAt.After(rows[j].connectedAt)
			}
			return rows[i].id < rows[j].id
		})
		res := xmlstream.NewNS("query", nsOutpostSessions)
		for _, r := range rows {
			cur := "0"
			if r.current {
				cur = "1"
			}
			res.AddChild(xmlstream.NewNS("session", nsOutpostSessions,
				"id", r.id,
				"resource", r.resource,
				"remote", r.remote,
				"connected_at", r.connectedAt.UTC().Format(time.RFC3339),
				"current", cur,
			))
		}
		c.replyIQResult(iq, res)
		return
	}

	// typ == "set": revoke own session.
	action := strings.ToLower(strings.TrimSpace(q.Get("action")))
	targetID := strings.TrimSpace(q.Get("session_id"))
	if action != "revoke" || targetID == "" {
		c.replyIQError(iq, "modify", "bad-request")
		return
	}
	var target *Conn
	for _, cn := range c.srv.connsOf(self.user.ID) {
		if cn.sessionID == targetID && !cn.isClosed() {
			target = cn
			break
		}
	}
	if target == nil {
		c.replyIQError(iq, "cancel", "item-not-found")
		return
	}
	res := xmlstream.NewNS("query", nsOutpostSessions, "revoked", "1")
	if target == c {
		c.replyIQResult(iq, res)
		c.CloseAfterFlush()
		return
	}
	target.Close()
	c.replyIQResult(iq, res)
}
