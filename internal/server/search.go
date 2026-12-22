package server

import (
	"context"
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const searchQueryTimeout = 10 * time.Second

func (c *Conn) handleSearchIQ(iq, q *xmlstream.Node, self connSnapshot) {
	if c.srv == nil || c.srv.st == nil {
		c.replyIQError(iq, "cancel", "internal-server-error")
		return
	}
	limit := store.DefaultSearchLimit
	if raw := strings.TrimSpace(q.Get("limit")); raw != "" {
		if v, err := strconv.Atoi(raw); err == nil {
			limit = v
		}
	}
	filter := store.SearchFilter{
		Query:   strings.TrimSpace(q.Get("q")),
		From:    strings.TrimSpace(q.Get("from")),
		Convo:   strings.TrimSpace(q.Get("convo")),
		HasFile: fileTruthy(q.Get("has_file")),
		HasLink: fileTruthy(q.Get("has_link")),
		Before:  strings.TrimSpace(q.Get("before")),
		After:   strings.TrimSpace(q.Get("after")),
		Limit:   limit,
	}

	ctx, cancel := context.WithTimeout(context.Background(), searchQueryTimeout)
	defer cancel()

	rows, err := c.srv.st.SearchMessagesForUser(ctx, self.user.ID, filter)
	if err != nil {
		c.replyIQError(iq, "cancel", "internal-server-error")
		return
	}

	res := xmlstream.NewNS("query", nsOutpostSearch)
	for i := range rows {
		r := &rows[i]
		fromJID := c.srv.cfg.UserJID(r.SenderID)
		toJID := ""
		roomJID := ""
		if r.ConvoType == "room" {
			roomJID = r.ConvoKey
		} else {
			recipID := r.RecipientID
			if recipID <= 0 {
				if r.SenderID == self.user.ID {
					recipID = r.PeerID
				} else {
					recipID = self.user.ID
				}
			}
			if recipID > 0 {
				toJID = c.srv.cfg.UserJID(recipID)
			}
		}
		isFile := "0"
		if r.IsFile {
			isFile = "1"
		}
		item := xmlstream.NewNS("item", nsOutpostSearch,
			"mid", r.MsgID,
			"dt", r.CreatedAt,
			"from", fromJID,
			"to", toJID,
			"room", roomJID,
			"body", r.Body,
			"is_file", isFile,
			"file_name", r.FileName,
		)
		res.AddChild(item)
	}
	c.replyIQResult(iq, res)
}
