package server

import (
	"encoding/json"
	"strconv"
	"strings"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

func (s *Server) recordFileTransferHistory(convoType, convoKey string, senderUID, recipientID int64, msgID, fileName string, fileSize int64, hash, caption string) {
	if s.st == nil || senderUID <= 0 || strings.TrimSpace(msgID) == "" || strings.TrimSpace(convoKey) == "" {
		return
	}
	meta := map[string]string{
		"fname": strings.TrimSpace(fileName),
		"size":  strconv.FormatInt(fileSize, 10),
		"hash":  strings.TrimSpace(hash),
	}
	if capTrim := strings.TrimSpace(caption); capTrim != "" {
		meta["fdescription"] = capTrim
	}
	rawMeta, _ := json.Marshal(meta)
	body := strings.TrimSpace(fileName)
	if body == "" {
		body = "Attachment"
	}
	_, _ = s.st.InsertMessageIfAbsent(&store.StoredMessage{
		MsgID:       strings.TrimSpace(msgID),
		ConvoType:   convoType,
		ConvoKey:    convoKey,
		SenderID:    senderUID,
		RecipientID: recipientID,
		Body:        body,
		IsFile:      true,
		FileMeta:    string(rawMeta),
	}, nil)
}

func buildSIRecordedResult(iqID, from, to, hash, sid string, isRoom bool) *xmlstream.Node {
	res := xmlstream.New("iq", "type", "result", "id", iqID, "from", from, "to", to, "recorded", "1")
	if hash != "" {
		res.Set("hash", hash)
	}
	if isRoom {
		res.Set("chatroom", "1")
	}
	res.AddChild(xmlstream.NewNS("si", nsSI, "id", sid))
	return res
}

// handleFileFetchIQ handles <query xmlns='outpost:file-fetch' msg_id='...'/>:
// verifies the requester belongs to the message's conversation and, when the
// original sender is currently online, asks the sender's client to stream the
// file to the requester via the existing SOCKS5 relay (zero server disk storage).
func (c *Conn) handleFileFetchIQ(n, q *xmlstream.Node, snap connSnapshot) {
	msgID := strings.TrimSpace(q.Get("msg_id"))
	if msgID == "" || c.srv.st == nil {
		c.replyIQError(n, "modify", "bad-request")
		return
	}
	row, err := c.srv.st.FindMessageForUser(snap.user.ID, msgID)
	if err != nil || row == nil || !row.IsFile || row.IsDeleted || row.SenderID <= 0 {
		c.replyIQError(n, "cancel", "item-not-found")
		return
	}

	reply := xmlstream.NewNS("query", nsOutpostFileFetch, "msg_id", msgID)
	if row.SenderID == snap.user.ID {
		reply.Set("status", "self")
		c.replyIQResult(n, reply)
		return
	}

	senderConns := c.srv.connsOfReady(row.SenderID)
	if len(senderConns) == 0 {
		reply.Set("status", "sender-offline")
		c.replyIQResult(n, reply)
		return
	}

	isRoom := "0"
	roomKey := ""
	if row.ConvoType == "room" {
		isRoom = "1"
		roomKey = row.ConvoKey
	}

	sent := false
	for _, sc := range senderConns {
		scSnap := sc.snapshot()
		if scSnap.fullJID == "" {
			continue
		}
		reqNode := xmlstream.New("iq",
			"type", "set",
			"id", "ff_"+randomHex(6),
			"from", c.srv.cfg.Domain,
			"to", scSnap.fullJID,
		)
		serveQ := xmlstream.NewNS("query", nsOutpostFileFetch,
			"action", "serve",
			"msg_id", msgID,
			"requester", snap.fullJID,
			"is_room", isRoom,
		)
		if roomKey != "" {
			serveQ.Set("chatroomkey", roomKey)
		}
		reqNode.AddChild(serveQ)
		if err := sc.writeNode(reqNode); err == nil {
			sent = true
			break
		}
	}
	if !sent {
		reply.Set("status", "sender-offline")
		c.replyIQResult(n, reply)
		return
	}
	reply.Set("status", "requested")
	c.replyIQResult(n, reply)
}
