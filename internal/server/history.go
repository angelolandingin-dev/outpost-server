package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

// Phase 5B — server history, pins, read state, settings sync.
//
// Hook signatures called from handlers.go and muc.go are fixed:
//   - recordDirectMessage: persist a DM event after routing checks pass.
//   - recordRoomMessage: persist a room event (MUC module already authorized it).
//   - handleHistoryCommand: intercept star / mt=15 / cmd 151 / 143 / 74 / 89.
//
// Persistence follows the schema v4 tables in internal/store/history.go.
// Wire formats match outpost-phoenix/xmpp.go parsers and official Output
// Messenger stanzas where Phoenix has a parser.

const (
	nsMessageCorrect          = "urn:xmpp:message-correct:0"
	historyUTCLayout          = "2006-01-02 15:04:05"
	historyBacklogPageSize    = 1000
	historyMaxReceiptEntries  = 1000
	historyMaxDMDisplayedIDs  = 200
	historyMaxSettingsPerAdd  = 256
	historyMaxVotesBytes      = 4096
	historyStreamQueueTimeout = 2 * time.Second
)

func historyNowUTC() string {
	return time.Now().UTC().Format(historyUTCLayout)
}

// historyParseUTC accepts the UTC second format plus RFC3339 / ISO-without-zone
// and normalizes to the schema's "2006-01-02 15:04:05" UTC form.
func historyParseUTC(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if t, err := time.Parse(historyUTCLayout, raw); err == nil {
		return t.UTC().Format(historyUTCLayout), true
	}
	if t, err := time.Parse(time.RFC3339, raw); err == nil {
		return t.UTC().Format(historyUTCLayout), true
	}
	if t, err := time.Parse("2006-01-02T15:04:05", raw); err == nil {
		return t.UTC().Format(historyUTCLayout), true
	}
	return "", false
}

// historyNormalizeSince normalizes an optional client sync cursor; invalid
// cursors are treated as empty (full sync) rather than silently hiding rows.
func historyNormalizeSince(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if norm, ok := historyParseUTC(raw); ok {
		return norm
	}
	return ""
}

func historyDMKey(a, b int64) string {
	if a > b {
		a, b = b, a
	}
	return strconv.FormatInt(a, 10) + ":" + strconv.FormatInt(b, 10)
}

func historyParseDMKey(key string) (int64, int64, bool) {
	parts := strings.Split(strings.TrimSpace(key), ":")
	if len(parts) != 2 {
		return 0, 0, false
	}
	a, errA := strconv.ParseInt(parts[0], 10, 64)
	b, errB := strconv.ParseInt(parts[1], 10, 64)
	if errA != nil || errB != nil || a <= 0 || b <= 0 {
		return 0, 0, false
	}
	return a, b, true
}

func historyDisplayName(u store.User) string {
	if dn := strings.TrimSpace(u.DisplayName); dn != "" {
		return dn
	}
	if un := strings.TrimSpace(u.Username); un != "" {
		return un
	}
	return strconv.FormatInt(u.ID, 10)
}

// historySanitizeField protects '^' and '|' delimited bodies (cmd 74/89) and
// prevents ',' from splitting comma-separated entries.
func historySanitizeField(s string) string {
	s = presenceReplaceData(s)
	s = strings.ReplaceAll(s, ",", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func historyXEventID(x *xmlstream.Node) string {
	if x == nil {
		return ""
	}
	if id := x.Child("id"); id != nil {
		if v := strings.TrimSpace(id.Text); v != "" {
			return v
		}
	}
	return strings.TrimSpace(x.Get("id"))
}

func historyFileMeta(n *xmlstream.Node) string {
	meta := map[string]string{}
	for _, a := range n.Attrs {
		switch strings.ToLower(a.Local) {
		case "fdescription", "filename", "fname", "size", "fileid", "hash", "fdname":
			if a.Value != "" {
				meta[strings.ToLower(a.Local)] = a.Value
			}
		}
	}
	if len(meta) == 0 {
		return ""
	}
	raw, err := json.Marshal(meta)
	if err != nil {
		return ""
	}
	return string(raw)
}

func historyMessageTable(row *store.StoredMessage) string {
	if row == nil {
		return ""
	}
	c := strings.TrimSpace(row.CreatedAt)
	if len(c) >= 7 && c[4] == '-' {
		return "M" + c[0:4] + c[5:7]
	}
	return ""
}

func historyAckActors(row *store.StoredMessage) (int64, string) {
	if row == nil || strings.TrimSpace(row.AckedByJSON) == "" {
		return 0, ""
	}
	var acks map[string]string
	if err := json.Unmarshal([]byte(row.AckedByJSON), &acks); err != nil || len(acks) == 0 {
		return 0, ""
	}
	var bestUID int64
	var bestName string
	for k, v := range acks {
		uid, err := strconv.ParseInt(strings.TrimSpace(k), 10, 64)
		if err != nil || uid <= 0 {
			continue
		}
		if bestUID == 0 || uid < bestUID {
			bestUID = uid
			bestName = v
		}
	}
	return bestUID, bestName
}

func historyPeerBare(convoKey string, selfID int64, selfBare, domain string) string {
	if a, b, ok := historyParseDMKey(convoKey); ok {
		other := b
		if b == selfID {
			other = a
		}
		return fmt.Sprintf("%d@%s", other, domain)
	}
	ck := strings.TrimSpace(convoKey)
	if strings.Contains(ck, "@") {
		return ck
	}
	return selfBare
}

func historyOtherParty(row *store.StoredMessage, selfID int64) int64 {
	if row == nil {
		return 0
	}
	if row.SenderID == selfID {
		if row.RecipientID > 0 {
			return row.RecipientID
		}
	} else if row.SenderID > 0 {
		return row.SenderID
	}
	if a, b, ok := historyParseDMKey(row.ConvoKey); ok {
		if a == selfID {
			return b
		}
		if b == selfID {
			return a
		}
	}
	return 0
}

// writeHistoryNode enqueues a streamed reply stanza onto the connection's
// bounded writer queue without closing healthy clients during a 1000-row
// burst. If the queue stays full for historyStreamQueueTimeout the client is
// treated as stalled and closed.
func writeHistoryNode(c *Conn, n *xmlstream.Node) error {
	if n == nil {
		return nil
	}
	raw := n.Serialize()
	deadline := time.Now().Add(historyStreamQueueTimeout)
	for {
		c.stateMu.Lock()
		if c.closed || c.sendClosed || c.sendCh == nil {
			c.stateMu.Unlock()
			return ErrConnClosed
		}
		select {
		case c.sendCh <- raw:
			c.stateMu.Unlock()
			return nil
		default:
		}
		c.stateMu.Unlock()
		if time.Now().After(deadline) {
			c.Close()
			return ErrSendQueueFull
		}
		runtime.Gosched()
		time.Sleep(200 * time.Microsecond)
	}
}

func historyMatched(sent int) string {
	if sent > 0 {
		return "1"
	}
	return "0"
}

func historyOwnerForReceipt(row *store.StoredMessage) int64 {
	if row == nil {
		return 0
	}
	return row.SenderID
}

// recordDirectMessage persists a direct (1:1) message event: normal chat
// bodies, edits (<replace> with body), deletes (<replace> empty body),
// reactions (<x><reacted/>), acknowledgements (<x><acknowledge/> /
// <acknowledged/>), and read receipts (<x><displayed/>). Typing and
// delivered/serverdelivered receipts are transient and ignored; votes are not
// persisted (documented limitation).
func (s *Server) recordDirectMessage(self connSnapshot, n *xmlstream.Node, targetID int64, targetBare string) {
	if n == nil || s.st == nil || !self.hasUser || self.user.ID <= 0 || targetID <= 0 || targetID == self.user.ID {
		return
	}
	convoKey := historyDMKey(self.user.ID, targetID)
	s.recordMessageEvent(self, n, "dm", convoKey, targetID)
}

func roomReaderDisplayName(s string) string {
	s = strings.TrimSpace(historySanitizeField(s))
	if s == "" {
		s = "User"
	}
	if r := []rune(s); len(r) > 80 {
		s = string(r[:80])
	}
	return s
}

// recordRoomDisplayed persists per-reader room read receipts and returns the
// message ID -> owner user ID map for newly recorded readers (used to relay
// live seen-by receipts to the message author).
func (s *Server) recordRoomDisplayed(self connSnapshot, xEv *xmlstream.Node, roomKey string) map[string]int64 {
	st := s.st
	if st == nil || xEv == nil || self.user.ID <= 0 {
		return nil
	}
	idText := historyXEventID(xEv)
	if idText == "" {
		return nil
	}
	ids := make([]string, 0, 4)
	seen := make(map[string]struct{}, 4)
	for _, rawID := range strings.Split(idText, ",") {
		id := strings.TrimSpace(rawID)
		if id == "" {
			continue
		}
		if _, ok := seen[id]; ok {
			continue
		}
		if len(ids) >= 100 {
			break
		}
		seen[id] = struct{}{}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil
	}
	owners, err := st.RoomMessageOwners(roomKey, ids)
	if err != nil || len(owners) == 0 {
		return nil
	}
	readerName := roomReaderDisplayName(historyDisplayName(self.user))
	now := historyNowUTC()
	changedOwners := make(map[string]int64)
	for _, id := range ids {
		owner := owners[id]
		if owner <= 0 || owner == self.user.ID {
			continue
		}
		changed, err := st.UpsertRoomReader(owner, roomKey, id, self.user.ID, readerName, now)
		if err != nil || !changed {
			continue
		}
		changedOwners[id] = owner
	}
	return changedOwners
}

// recordRoomMessage persists a room groupchat event for convo_type="room".
// Called by handleRoomMessage after membership/authorization checks. For
// displayed receipts it returns the newly recorded message ID -> author map.
func (s *Server) recordRoomMessage(self connSnapshot, n *xmlstream.Node, roomKey string) map[string]int64 {
	if n == nil || s.st == nil || !self.hasUser || self.user.ID <= 0 {
		return nil
	}
	roomKey = strings.ToLower(bareOf(strings.TrimSpace(roomKey)))
	if roomKey == "" {
		return nil
	}
	if xEv := findXEvent(n); xEv != nil && xEv.Child("displayed") != nil {
		return s.recordRoomDisplayed(self, xEv, roomKey)
	}
	s.recordMessageEvent(self, n, "room", roomKey, 0)
	return nil
}

func replaceTargetID(n *xmlstream.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	rep := n.Child("replace")
	if rep == nil {
		return "", false
	}
	origID := strings.TrimSpace(rep.Get("id"))
	if origID == "" {
		origID = strings.TrimSpace(rep.Text)
	}
	return origID, true
}

func (s *Server) authorizeReplace(self connSnapshot, convoType, convoKey string, n *xmlstream.Node) bool {
	origID, isReplace := replaceTargetID(n)
	if !isReplace {
		return true
	}
	if origID == "" || s.st == nil || !self.hasUser || self.user.ID <= 0 {
		return false
	}
	row, err := s.st.FindMessage(convoType, convoKey, origID)
	if err != nil || row == nil {
		return false
	}
	return s.canModerateMessage(self, convoType, convoKey, row)
}

func (s *Server) canVoteOnMessage(self connSnapshot, convoType, convoKey string, row *store.StoredMessage) bool {
	if row == nil || row.IsDeleted || self.user.ID <= 0 {
		return false
	}
	if convoType == "dm" {
		if row.SenderID == self.user.ID || row.RecipientID == self.user.ID {
			return true
		}
		if a, b, ok := historyParseDMKey(convoKey); ok {
			return self.user.ID == a || self.user.ID == b
		}
		return false
	}
	if convoType == "room" && s.st != nil {
		ok, err := s.st.IsRoomMember(convoKey, self.user.ID)
		return err == nil && ok
	}
	return false
}

// authorizeMessageEvent checks ownership/membership permissions for <replace>,
// <acknowledge/>, and <voted/> stanzas before they are persisted, relayed live,
// or queued offline.
func (s *Server) authorizeMessageEvent(self connSnapshot, convoType, convoKey string, n *xmlstream.Node) bool {
	if n == nil {
		return true
	}
	if n.Child("replace") != nil {
		if !s.authorizeReplace(self, convoType, convoKey, n) {
			return false
		}
	}
	xEv := findXEvent(n)
	if xEv == nil {
		return true
	}
	if xEv.Child("acknowledge") != nil {
		id := historyXEventID(xEv)
		if id == "" || s.st == nil || !self.hasUser || self.user.ID <= 0 {
			return false
		}
		row, err := s.st.FindMessage(convoType, convoKey, id)
		if err != nil || row == nil || row.IsDeleted {
			return false
		}
		if !s.canModerateMessage(self, convoType, convoKey, row) {
			return false
		}
	}
	if xEv.Child("voted") != nil {
		id := historyXEventID(xEv)
		if id == "" || s.st == nil || !self.hasUser || self.user.ID <= 0 {
			return false
		}
		row, err := s.st.FindMessage(convoType, convoKey, id)
		if err != nil || row == nil || row.IsDeleted {
			return false
		}
		if !s.canVoteOnMessage(self, convoType, convoKey, row) {
			return false
		}
	}
	return true
}

func (s *Server) canModerateMessage(self connSnapshot, convoType, convoKey string, row *store.StoredMessage) bool {
	if row == nil || self.user.ID <= 0 {
		return false
	}
	if row.SenderID == self.user.ID {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(self.user.Role), "A") {
		return true
	}
	if convoType == "room" && s.st != nil {
		role, err := s.st.GetRoomMemberRole(convoKey, self.user.ID)
		if err == nil && (strings.EqualFold(role, "O") || strings.EqualFold(role, "A")) {
			return true
		}
	}
	return false
}

func (s *Server) recordMessageEvent(self connSnapshot, n *xmlstream.Node, convoType, convoKey string, recipientID int64) {
	st := s.st
	if st == nil {
		return
	}
	uid := self.user.ID
	display := historyDisplayName(self.user)
	now := historyNowUTC()
	msgType := strings.ToLower(strings.TrimSpace(n.Get("type")))
	if msgType == "star" {
		return
	}
	var body string
	if b := n.Child("body"); b != nil {
		body = b.Text
	}

	// Edits / deletes (XEP-0308 <replace id='orig'>, empty body = delete).
	if rep := n.Child("replace"); rep != nil {
		origID := strings.TrimSpace(rep.Get("id"))
		if origID == "" {
			origID = strings.TrimSpace(rep.Text)
		}
		if origID == "" {
			return
		}
		row, err := st.FindMessage(convoType, convoKey, origID)
		if err != nil || row == nil {
			return
		}
		if !s.canModerateMessage(self, convoType, convoKey, row) {
			return
		}
		if body == "" {
			_, _ = st.DeleteMessage(convoType, convoKey, origID)
		} else {
			_, _ = st.EditMessage(convoType, convoKey, origID, body)
		}
		return
	}

	if xEv := findXEvent(n); xEv != nil {
		if xEv.Child("reacted") != nil {
			emoji := strings.TrimSpace(n.Get("rm"))
			if id := historyXEventID(xEv); id != "" {
				_, _ = st.ToggleMessageReaction(convoType, convoKey, id, uid, display, emoji)
			}
		}
		if xEv.Child("acknowledge") != nil {
			if id := historyXEventID(xEv); id != "" {
				row, err := st.FindMessage(convoType, convoKey, id)
				if err == nil && row != nil && !row.IsDeleted && s.canModerateMessage(self, convoType, convoKey, row) {
					_, _ = st.SetMessageAckRequired(convoType, convoKey, id)
				}
			}
		}
		roomKeyForReceipt := ""
		if convoType == "room" {
			roomKeyForReceipt = convoKey
		}
		receiptFor := func(owner int64, id, rmtype string) *store.ReadReceipt {
			if owner <= 0 || owner == uid || strings.TrimSpace(id) == "" {
				return nil
			}
			return &store.ReadReceipt{
				UserID:    owner,
				MsgID:     id,
				RMType:    rmtype,
				RoomKey:   roomKeyForReceipt,
				ActorUID:  uid,
				ActorName: display,
				UpdatedAt: now,
			}
		}
		if xEv.Child("acknowledged") != nil {
			if id := historyXEventID(xEv); id != "" {
				row, _ := st.FindMessage(convoType, convoKey, id)
				if owner := historyOwnerForReceipt(row); owner > 0 {
					_, _ = st.AddMessageAck(convoType, convoKey, id, uid, display)
					rmtype := "A"
					if convoType == "room" {
						rmtype = "GA"
					}
					if r := receiptFor(owner, id, rmtype); r != nil {
						_ = st.UpsertReadReceipt(*r)
					}
				}
			}
		}
		if xEv.Child("displayed") != nil && convoType != "room" {
			if idText := historyXEventID(xEv); idText != "" {
				seen := make(map[string]struct{}, 4)
				for rest := idText; rest != ""; {
					rawID, after, found := strings.Cut(rest, ",")
					id := strings.TrimSpace(rawID)
					if id != "" {
						if _, dup := seen[id]; !dup {
							if len(seen) >= historyMaxDMDisplayedIDs {
								break
							}
							seen[id] = struct{}{}
							row, _ := st.FindMessage(convoType, convoKey, id)
							if owner := historyOwnerForReceipt(row); owner > 0 {
								if r := receiptFor(owner, id, "R"); r != nil {
									_ = st.UpsertReadReceipt(*r)
								}
							}
						}
					}
					if !found {
						break
					}
					rest = after
				}
			}
		}
		if xEv.Child("delivered") != nil || xEv.Child("serverdelivered") != nil {
			if id := historyXEventID(xEv); id != "" {
				row, _ := st.FindMessage(convoType, convoKey, id)
				if owner := historyOwnerForReceipt(row); owner > 0 {
					if r := receiptFor(owner, id, "DL"); r != nil {
						_ = st.UpsertReadReceipt(*r)
					}
				}
			}
		}
		if xEv.Child("voted") != nil {
			if id := historyXEventID(xEv); id != "" {
				if vm := strings.TrimSpace(n.Get("vm")); vm != "" && len(vm) <= historyMaxVotesBytes {
					row, err := st.FindMessage(convoType, convoKey, id)
					if err == nil && row != nil && !row.IsDeleted && s.canVoteOnMessage(self, convoType, convoKey, row) {
						_, _ = st.SetMessageVotes(convoType, convoKey, id, vm)
					}
				}
			}
		}
		if body == "" {
			return
		}
	}
	if body == "" {
		return
	}

	// Normal new message. Typing indicators are body-less stanzas and already
	// returned above.
	if convoType == "room" {
		if msgType != "groupchat" && !(msgType == "chat" && n.Get("chatroom") == "1") {
			return
		}
	} else if msgType != "chat" {
		return
	}
	msgID := strings.TrimSpace(n.Get("id"))
	if msgID == "" {
		return
	}
	replyTo := strings.TrimSpace(n.Get("rid"))
	if replyTo == "" {
		replyTo = strings.TrimSpace(n.Get("reply_message_id"))
	}
	m := &store.StoredMessage{
		MsgID:         msgID,
		ConvoType:     convoType,
		ConvoKey:      convoKey,
		SenderID:      uid,
		RecipientID:   recipientID,
		Body:          body,
		ReplyTo:       replyTo,
		IsFile:        n.Get("file") == "1",
		FileMeta:      historyFileMeta(n),
		AckRequired:   n.Get("ack") == "1",
		ReactionsJSON: "[]",
		AckedByJSON:   "{}",
		CreatedAt:     now,
	}
	var receipt *store.ReadReceipt
	if convoType == "dm" {
		// DM 'S' read-state activity row for the sender's own sync.
		receipt = &store.ReadReceipt{UserID: uid, MsgID: msgID, RMType: "S", UpdatedAt: now}
	}
	_, _ = st.InsertMessageIfAbsent(m, receipt)
}

// handleHistoryCommand handles server-directed sync commands and personal
// star/pin/settings messages. Returns true when the stanza was fully handled
// and must not reach generic DM/room routing.
func (c *Conn) handleHistoryCommand(n *xmlstream.Node, self connSnapshot, cmd, mt string) bool {
	if n == nil || c.srv == nil || c.srv.st == nil || !self.hasUser || self.user.ID <= 0 {
		return false
	}
	msgType := strings.ToLower(strings.TrimSpace(n.Get("type")))
	if msgType == "star" {
		c.handleStarMessage(n, self)
		return true
	}
	if strings.TrimSpace(mt) == "15" {
		if msgType == "custom" || msgType == "" {
			c.handleHistorySync(n, self)
			return true
		}
		return false
	}
	cmd = strings.TrimSpace(cmd)
	if cmd == "" {
		return false
	}
	if msgType != "custom" && msgType != "" {
		return false
	}
	switch cmd {
	case "151":
		c.handleDmPinCommand(n, self, n.Get("mode"))
		return true
	case "143":
		c.handleSettingsSyncCommand(n, self)
		return true
	case "74", "89":
		c.handleReadSyncCommand(n, self, cmd)
		return true
	}
	return false
}

// handleStarMessage persists a personal star/unstar entry and echoes the
// original stanza only to the sender's own other ready sessions. Stars are
// never relayed to the peer/room.
func (c *Conn) handleStarMessage(n *xmlstream.Node, self connSnapshot) {
	msgID := strings.TrimSpace(n.Get("id"))
	if msgID == "" {
		return
	}
	var body string
	if b := n.Child("body"); b != nil {
		body = b.Text
	}
	starred := strings.TrimSpace(body) != ""
	to := strings.TrimSpace(n.Get("to"))
	toBare := bareOf(to)
	isRoom := strings.EqualFold(strings.TrimSpace(n.Get("chatroom")), "1") ||
		strings.Contains(strings.ToLower(toBare), "@conference.")
	convoKey := ""
	if isRoom {
		convoKey = strings.ToLower(toBare)
	} else if toBare != "" {
		if peerID := numericUserID(toBare); peerID > 0 {
			convoKey = historyDMKey(self.user.ID, peerID)
		} else {
			convoKey = strings.ToLower(toBare)
		}
	}
	st := c.srv.st
	if st != nil {
		if !starred {
			_ = st.DeleteStarredMessage(self.user.ID, msgID)
			// SR sync entry lets the user's other sessions remove the star.
			_ = st.UpsertReadReceipt(store.ReadReceipt{
				UserID:    self.user.ID,
				MsgID:     msgID,
				RMType:    "SR",
				ActorUID:  self.user.ID,
				ActorName: historyDisplayName(self.user),
				UpdatedAt: historyNowUTC(),
			})
		} else {
			dt := historyNowUTC()
			if rawDT := strings.TrimSpace(n.Get("dt")); rawDT != "" {
				if norm, ok := historyParseUTC(rawDT); ok {
					dt = norm
				}
			}
			_ = st.UpsertStarredMessage(store.StarredMessage{
				UserID:    self.user.ID,
				MsgID:     msgID,
				ConvoKey:  convoKey,
				Body:      body,
				MType:     strings.TrimSpace(n.Get("mtype")),
				IsFile:    n.Get("fi") == "1" || n.Get("file") == "1",
				IsRoom:    isRoom,
				CreatedAt: dt,
			})
		}
	}
	base := n.Clone()
	base.Set("from", self.fullJID)
	for _, rc := range c.srv.connsOfReady(self.user.ID) {
		if rc == c {
			continue
		}
		_ = rc.writeNode(base.Clone())
	}
}

// handleHistorySync serves mt="15" requests:
//   - mtype="star" (or filter_type="star"): stream the user's starred_messages
//     as type="star" stanzas plus a cmd="61" end marker.
//   - synclog="1" (default backlog pull): stream DMs and active-member rooms
//     visible to the authenticated user since tdt (or now - mday days, clamped
//     1..90, default 3) as normal chat/groupchat stanzas plus cmd="61".
//
// Visibility is always scoped to the authenticated user id; client-supplied
// conversation keys/cursors cannot select another user's conversations.
func (c *Conn) handleHistorySync(n *xmlstream.Node, self connSnapshot) {
	st := c.srv.st
	if st == nil {
		return
	}
	mtype := strings.TrimSpace(n.Get("mtype"))
	filterType := strings.TrimSpace(n.Get("filter_type"))
	if strings.EqualFold(mtype, "star") || strings.EqualFold(filterType, "star") {
		since := historyNormalizeSince(n.Get("tdt"))
		rows, err := st.ListStarredMessages(self.user.ID, since)
		sent := 0
		if err == nil {
			for _, row := range rows {
				if strings.TrimSpace(row.MsgID) == "" || strings.TrimSpace(row.Body) == "" {
					continue
				}
				isRoom := row.IsRoom || strings.Contains(strings.ToLower(row.ConvoKey), "@conference.")
				from := ""
				if isRoom {
					from = row.ConvoKey
				} else {
					from = historyPeerBare(row.ConvoKey, self.user.ID, self.bareJID, c.srv.cfg.Domain)
				}
				msg := xmlstream.New("message",
					"type", "star",
					"from", from,
					"to", self.fullJID,
					"id", row.MsgID,
					"mtype", row.MType,
					"dt", row.CreatedAt,
				)
				if row.IsFile {
					msg.Set("fi", "1")
				}
				if isRoom {
					msg.Set("chatroom", "1")
				}
				b := xmlstream.New("body")
				b.Text = row.Body
				msg.AddChild(b)
				if err := writeHistoryNode(c, msg); err != nil {
					break
				}
				sent++
			}
		}
		marker := xmlstream.New("message",
			"type", "custom",
			"from", c.srv.cfg.Domain,
			"to", self.fullJID,
			"mt", "5",
			"cmd", "61",
			"tcnt", strconv.Itoa(sent),
			"matched", historyMatched(sent),
			"mtype", "star",
			"sid", self.sessionID,
		)
		_ = writeHistoryNode(c, marker)
		return
	}

	cutoff := ""
	hasTDT := false
	if norm, ok := historyParseUTC(n.Get("tdt")); ok {
		cutoff = norm
		hasTDT = true
	}
	if cutoff == "" {
		days := 3
		if raw := strings.TrimSpace(n.Get("mday")); raw != "" {
			if d, err := strconv.Atoi(raw); err == nil {
				days = d
			}
		}
		if days < 1 {
			days = 1
		}
		if days > 90 {
			days = 90
		}
		cutoff = time.Now().UTC().AddDate(0, 0, -days).Format(historyUTCLayout)
	}
	var afterID int64
	if rawAfter := strings.TrimSpace(n.Get("after_id")); rawAfter != "" {
		if parsed, perr := strconv.ParseInt(rawAfter, 10, 64); perr == nil && parsed > 0 {
			afterID = parsed
		}
	}
	pageSize := historyBacklogPageSize
	if rawLimit := strings.TrimSpace(n.Get("limit")); rawLimit != "" {
		if parsed, perr := strconv.Atoi(rawLimit); perr == nil && parsed > 0 {
			if parsed < pageSize {
				pageSize = parsed
			}
		}
	}
	includeDeleted := hasTDT || fileTruthy(n.Get("include_deleted")) || fileTruthy(n.Get("sync_edits"))
	rows, hasMore, err := st.ListMessagesForUserPage(self.user.ID, cutoff, afterID, includeDeleted, pageSize)
	sent := 0
	lastID := ""
	var lastRowID int64
	if err == nil {
		var outgoingRoomIDs []string
		for i := range rows {
			r := &rows[i]
			if r.ConvoType == "room" && r.SenderID == self.user.ID && !r.IsDeleted && strings.TrimSpace(r.MsgID) != "" {
				outgoingRoomIDs = append(outgoingRoomIDs, r.MsgID)
			}
		}
		readersByMsg := map[string][]string{}
		if len(outgoingRoomIDs) > 0 {
			if readers, rerr := st.RoomReadersForMessages(self.user.ID, outgoingRoomIDs); rerr == nil {
				readersByMsg = readers
			}
		}
		displayCache := map[int64]string{}
		roomNameCache := map[string]string{}
		lookupDisplay := func(uid int64) string {
			if dn, ok := displayCache[uid]; ok {
				return dn
			}
			dn := ""
			if uid > 0 {
				if u, err := st.GetUserByID(uid); err == nil && u != nil {
					dn = historyDisplayName(*u)
				}
			}
			displayCache[uid] = dn
			return dn
		}
		for i := range rows {
			row := &rows[i]
			if strings.TrimSpace(row.MsgID) == "" {
				continue
			}
			if row.IsDeleted && !includeDeleted {
				continue
			}
			var msg *xmlstream.Node
			if row.ConvoType == "room" {
				roomKey := strings.ToLower(row.ConvoKey)
				senderDisplay := lookupDisplay(row.SenderID)
				if senderDisplay == "" {
					senderDisplay = strconv.FormatInt(row.SenderID, 10)
				}
				senderDisplay = strings.NewReplacer("/", " ", "\n", " ", "\r", " ").Replace(senderDisplay)
				roomName, ok := roomNameCache[roomKey]
				if !ok {
					roomName, _ = st.GetRoomNameForSync(roomKey)
					roomNameCache[roomKey] = roomName
				}
				msg = xmlstream.New("message",
					"type", "groupchat",
					"from", roomKey+"/"+senderDisplay,
					"fu", strconv.FormatInt(row.SenderID, 10),
					"to", self.bareJID,
					"id", row.MsgID,
					"dt", row.CreatedAt,
					"offline", "true",
					"chatroom", "1",
				)
				if roomName != "" {
					msg.Set("rname", roomName)
				}
				if row.SenderID == self.user.ID && !row.IsDeleted {
					if readers := readersByMsg[row.MsgID]; len(readers) > 0 {
						msg.Set("readusers", strings.Join(readers, ", "))
					}
				}
			} else {
				other := historyOtherParty(row, self.user.ID)
				otherBare := self.bareJID
				if other > 0 {
					otherBare = fmt.Sprintf("%d@%s", other, c.srv.cfg.Domain)
				} else if strings.Contains(row.ConvoKey, "@") {
					otherBare = row.ConvoKey
				}
				from, to := otherBare, self.bareJID
				if row.SenderID == self.user.ID {
					from = self.bareJID
					to = otherBare
				}
				msg = xmlstream.New("message",
					"type", "chat",
					"from", from,
					"to", to,
					"id", row.MsgID,
					"dt", row.CreatedAt,
					"offline", "true",
				)
			}
			if row.ReplyTo != "" {
				msg.Set("rid", row.ReplyTo)
			}
			if row.AckRequired && !row.IsDeleted {
				msg.Set("ack", "1")
			}
			if row.IsFile && !row.IsDeleted {
				msg.Set("file", "1")
				if strings.TrimSpace(row.FileMeta) != "" {
					var fm map[string]string
					if json.Unmarshal([]byte(row.FileMeta), &fm) == nil {
						for _, k := range []string{"fname", "size", "hash", "fdescription"} {
							if v := strings.TrimSpace(fm[k]); v != "" {
								msg.Set(k, v)
							}
						}
					}
				}
			}
			if strings.TrimSpace(row.Votes) != "" && !row.IsDeleted {
				msg.Set("vm", row.Votes)
			}
			b := xmlstream.New("body")
			if !row.IsDeleted {
				b.Text = row.Body
			}
			msg.AddChild(b)
			if row.IsEdited || row.IsDeleted {
				msg.AddChild(xmlstream.NewNS("replace", nsMessageCorrect, "id", row.MsgID))
			}
			if err := writeHistoryNode(c, msg); err != nil {
				break
			}
			sent++
			lastID = row.MsgID
			lastRowID = row.ID
		}
	}
	marker := xmlstream.New("message",
		"type", "custom",
		"from", c.srv.cfg.Domain,
		"to", self.fullJID,
		"mt", "5",
		"cmd", "61",
		"tcnt", strconv.Itoa(sent),
		"matched", historyMatched(sent),
		"synclog", "1",
		"sid", self.sessionID,
	)
	if lastID != "" {
		marker.Set("lastmsgid", lastID)
	}
	if lastRowID > 0 {
		marker.Set("next_after_id", strconv.FormatInt(lastRowID, 10))
	}
	if hasMore {
		marker.Set("has_more", "1")
	}
	_ = writeHistoryNode(c, marker)
}

type historyPinItem struct {
	PinID        int64  `json:"pin_id"`
	UserID       int64  `json:"user_id"`
	PinUserID    int64  `json:"pin_user_id"`
	Message      string `json:"Message"`
	ModifiedDate string `json:"modified_date"`
}

// handleDmPinCommand implements cmd="151":
//   - GET (no `to`, mode="GET" or empty mode): reply with a JSON array body
//     [{"pin_id":peerID,"user_id":me,"pin_user_id":peerID,"Message":rawPinBody,
//     "modified_date":updated_at}, ...] plus syncdate. No pins -> "[]".
//   - Live pin/unpin (`to` = peer JID): persist the raw body text (JSON payload
//     from Phoenix, empty = unpin) as user_id=me, peer_id=target, and echo the
//     stanza (Type custom, mt=5, cmd=151, chatroom=0, mode=Add, syncdate,
//     body unchanged) only to the sender's other ready sessions. The peer
//     never receives DM pin traffic (pins are personal-only).
func (c *Conn) handleDmPinCommand(n *xmlstream.Node, self connSnapshot, mode string) {
	st := c.srv.st
	if st == nil {
		return
	}
	to := strings.TrimSpace(n.Get("to"))
	toBare := bareOf(to)
	modeUpper := strings.ToUpper(strings.TrimSpace(mode))
	var body string
	if b := n.Child("body"); b != nil {
		body = b.Text
	}
	if toBare == "" && (modeUpper == "GET" || modeUpper == "") {
		since := historyNormalizeSince(n.Get("syncdate"))
		pins, err := st.ListDmPins(self.user.ID, since)
		items := make([]historyPinItem, 0, len(pins))
		if err == nil {
			for _, p := range pins {
				items = append(items, historyPinItem{
					PinID:        p.PeerID,
					UserID:       self.user.ID,
					PinUserID:    p.PeerID,
					Message:      p.PinMessage,
					ModifiedDate: p.UpdatedAt,
				})
			}
		}
		payload, err := json.Marshal(items)
		if err != nil {
			payload = []byte("[]")
		}
		latest := historyNowUTC()
		for _, p := range pins {
			if p.UpdatedAt > latest {
				latest = p.UpdatedAt
			}
		}
		reply := xmlstream.New("message",
			"type", "custom",
			"from", self.bareJID,
			"to", self.fullJID,
			"mt", "5",
			"cmd", "151",
			"mode", "GET",
			"syncdate", latest,
		)
		b := xmlstream.New("body")
		b.Text = string(payload)
		reply.AddChild(b)
		_ = c.writeNode(reply)
		return
	}
	if toBare == "" || modeUpper == "GET" {
		return
	}
	targetID := numericUserID(toBare)
	if targetID <= 0 || targetID == self.user.ID {
		return
	}
	if _, err := st.GetActiveUserByID(targetID); err != nil {
		return
	}
	pinText := ""
	if strings.TrimSpace(body) != "" {
		pinText = body
	}
	now := historyNowUTC()
	_ = st.UpsertDmPin(store.DmPin{
		UserID:     self.user.ID,
		PeerID:     targetID,
		PinMessage: pinText,
		UpdatedAt:  now,
	})
	targetBare := c.srv.cfg.UserJID(targetID)
	for _, rc := range c.srv.connsOfReady(self.user.ID) {
		if rc == c {
			continue
		}
		echo := xmlstream.New("message",
			"type", "custom",
			"from", self.bareJID,
			"to", targetBare,
			"mt", "5",
			"cmd", "151",
			"chatroom", "0",
			"mode", "Add",
			"syncdate", now,
			"sessionid", self.sessionID,
		)
		if id := strings.TrimSpace(n.Get("id")); id != "" {
			echo.Set("id", id)
		}
		b := xmlstream.New("body")
		b.Text = pinText
		echo.AddChild(b)
		_ = rc.writeNode(echo)
	}
}

// handleSettingsSyncCommand implements cmd="143" generic per-user key/value
// settings sync on user_settings. Documented wire shape:
//
//	GET (mode starts with "GET" or empty):
//	  request:  <message type='custom' mt='5' cmd='143' mode='GET' [syncdate='..']/>
//	  reply:    <message type='custom' from='<bare>' to='<full>' mt='5' cmd='143'
//	            mode='<mode>' syncdate='<latest updated_at or empty>'>
//	              <body>{"key":<raw JSON value>,...}</body></message>
//	  The body is a full snapshot object mapping setting_key to the stored
//	  normalized JSON value; encoding/json sorts keys deterministically.
//
//	ADD / ADD* (mode starts with "ADD", e.g. ADD, ADDMULTIPLE, ...):
//	  request:  <message type='custom' mt='5' cmd='143' mode='ADD'>
//	              <body>{"theme":"dark","fontSize":14,"notif":{"sound":true}}</body></message>
//	  Each top-level member of the JSON object is stored as one setting key;
//	  the value is compacted JSON and preserved type-exact (string/number/
//	  bool/object/array/null). Up to 256 keys per request; malformed or
//	  non-object bodies are ignored. The server stores the rows with one UTC
//	  timestamp and echoes an empty-body result stanza to the sender's other
//	  ready sessions carrying mode, syncdate and sessionid.
//
// Official per-section modes (GETPRESETMESSAGES, ADDREACTEMOJI, ...) use the
// same GET*/ADD* prefix handling; Phoenix does not send cmd 143 yet.
func (c *Conn) handleSettingsSyncCommand(n *xmlstream.Node, self connSnapshot) {
	st := c.srv.st
	if st == nil {
		return
	}
	mode := strings.TrimSpace(n.Get("mode"))
	modeUpper := strings.ToUpper(mode)
	var body string
	if b := n.Child("body"); b != nil {
		body = b.Text
	}
	now := historyNowUTC()
	switch {
	case modeUpper == "" || strings.HasPrefix(modeUpper, "GET"):
		rows, err := st.ListUserSettings(self.user.ID)
		latest := ""
		obj := make(map[string]json.RawMessage, len(rows))
		if err == nil {
			for _, row := range rows {
				if row.UpdatedAt > latest {
					latest = row.UpdatedAt
				}
				raw := json.RawMessage(strings.TrimSpace(row.Value))
				if len(raw) == 0 || !json.Valid(raw) {
					b, _ := json.Marshal(row.Value)
					raw = json.RawMessage(b)
				}
				obj[row.Key] = raw
			}
		}
		payload, err := json.Marshal(obj)
		if err != nil {
			payload = []byte("{}")
		}
		replyMode := mode
		if replyMode == "" {
			replyMode = "GET"
		}
		reply := xmlstream.New("message",
			"type", "custom",
			"from", self.bareJID,
			"to", self.fullJID,
			"mt", "5",
			"cmd", "143",
			"mode", replyMode,
			"syncdate", latest,
		)
		b := xmlstream.New("body")
		b.Text = string(payload)
		reply.AddChild(b)
		_ = c.writeNode(reply)
	case strings.HasPrefix(modeUpper, "ADD"):
		kv := historyParseSettingsAdd(body)
		if len(kv) == 0 {
			return
		}
		if err := st.UpsertUserSettings(self.user.ID, kv, now); err != nil {
			return
		}
		for _, rc := range c.srv.connsOfReady(self.user.ID) {
			if rc == c {
				continue
			}
			rcSnap := rc.snapshot()
			echo := xmlstream.New("message",
				"type", "custom",
				"from", self.bareJID,
				"to", rcSnap.fullJID,
				"mt", "5",
				"cmd", "143",
				"mode", mode,
				"syncdate", now,
				"sessionid", c.sessionID,
			)
			_ = rc.writeNode(echo)
		}
	}
}

// historyParseSettingsAdd parses an ADD body JSON object into key -> compact
// raw JSON value. Returns nil for malformed, non-object, empty, or oversized
// bodies.
func historyParseSettingsAdd(body string) map[string]string {
	trimmed := strings.TrimSpace(body)
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(trimmed), &obj); err != nil || obj == nil || len(obj) == 0 || len(obj) > historyMaxSettingsPerAdd {
		return nil
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	kv := make(map[string]string, len(obj))
	for _, rawKey := range keys {
		key := strings.TrimSpace(rawKey)
		if key == "" {
			continue
		}
		var buf bytes.Buffer
		if err := json.Compact(&buf, obj[rawKey]); err != nil {
			continue
		}
		kv[key] = buf.String()
	}
	if len(kv) == 0 {
		return nil
	}
	return kv
}

type historyReceiptView struct {
	receipt   store.ReadReceipt
	msg       *store.StoredMessage
	isRoom    bool
	groupKey  string
	table     string
	actorUID  int64
	actorName string
}

func historyBuildReceiptViews(st *store.Store, self connSnapshot, receipts []store.ReadReceipt) []historyReceiptView {
	msgIDs := make([]string, 0, len(receipts))
	actorUIDs := make([]int64, 0, len(receipts))
	for _, r := range receipts {
		if id := strings.TrimSpace(r.MsgID); id != "" {
			msgIDs = append(msgIDs, id)
		}
		if r.ActorUID > 0 && r.ActorUID != self.user.ID && strings.TrimSpace(r.ActorName) == "" {
			actorUIDs = append(actorUIDs, r.ActorUID)
		}
	}
	msgsByID, _ := st.FindMessagesForUserBatch(self.user.ID, msgIDs)
	// Also collect any fallback ack actor UIDs from stored messages so display
	// names are resolved in one batched query instead of N+1 queries.
	for _, list := range msgsByID {
		for _, m := range list {
			if uid, name := historyAckActors(m); uid > 0 && uid != self.user.ID && strings.TrimSpace(name) == "" {
				actorUIDs = append(actorUIDs, uid)
			}
		}
	}
	usersByID, _ := st.GetUsersByIDs(actorUIDs)

	lookupName := func(uid int64) string {
		if uid <= 0 {
			return ""
		}
		if uid == self.user.ID {
			return historyDisplayName(self.user)
		}
		if u, ok := usersByID[uid]; ok {
			return historyDisplayName(u)
		}
		return ""
	}
	lookupMsg := func(r store.ReadReceipt) *store.StoredMessage {
		candidates := msgsByID[r.MsgID]
		if len(candidates) == 0 {
			return nil
		}
		rk := strings.ToLower(strings.TrimSpace(r.RoomKey))
		if rk != "" {
			for _, m := range candidates {
				if m.ConvoType == "room" && strings.EqualFold(m.ConvoKey, rk) {
					return m
				}
			}
			return nil
		}
		if r.ActorUID > 0 && r.ActorUID != self.user.ID {
			dmKey := historyDMKey(self.user.ID, r.ActorUID)
			for _, m := range candidates {
				if m.ConvoType == "dm" && m.ConvoKey == dmKey {
					return m
				}
			}
		}
		return candidates[0]
	}
	views := make([]historyReceiptView, 0, len(receipts))
	for _, r := range receipts {
		if strings.TrimSpace(r.MsgID) == "" || strings.TrimSpace(r.RMType) == "" {
			continue
		}
		msg := lookupMsg(r)
		v := historyReceiptView{receipt: r, msg: msg}
		if msg != nil {
			v.isRoom = msg.ConvoType == "room"
			if v.isRoom {
				v.groupKey = msg.ConvoKey
			}
			v.table = historyMessageTable(msg)
		}
		if rk := strings.TrimSpace(r.RoomKey); rk != "" {
			v.isRoom = true
			v.groupKey = rk
		}
		if strings.EqualFold(strings.TrimSpace(r.RMType), "SR") {
			v.isRoom = false
			v.groupKey = ""
		}
		actorUID, actorName := r.ActorUID, strings.TrimSpace(r.ActorName)
		if actorUID <= 0 {
			actorUID, actorName = historyAckActors(msg)
		}
		if actorUID <= 0 {
			actorUID = r.UserID
		}
		if actorName == "" {
			actorName = lookupName(actorUID)
		}
		v.actorUID = actorUID
		v.actorName = actorName
		views = append(views, v)
	}
	return views
}

// historyDMEntries89 builds cmd="89" DM activity entries:
//
//	code|msgID|ownerUID|groupKey|tableName
//
// Phoenix cmd89 switch: S/R -> field[1], A -> field[1] + field[3] (acker UID)
// + field[4] (table), GA -> field[1] + field[3] + field[5], DL/SR -> field[1].
func historyDMEntries89(views []historyReceiptView, selfID int64) (string, string) {
	uidStr := strconv.FormatInt(selfID, 10)
	entries := make([]string, 0, len(views))
	lastID := ""
	for _, v := range views {
		if v.isRoom {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(v.receipt.RMType))
		id := historySanitizeField(v.receipt.MsgID)
		if id == "" {
			continue
		}
		actorStr := strconv.FormatInt(v.actorUID, 10)
		table := historySanitizeField(v.table)
		var fields []string
		switch code {
		case "S", "R":
			fields = []string{code, id, uidStr, "", table}
		case "A":
			fields = []string{"A", id, uidStr, actorStr, table}
		case "GA":
			fields = []string{"GA", id, uidStr, actorStr, historySanitizeField(v.groupKey), table}
		case "DL", "SR":
			fields = []string{code, id}
		default:
			continue
		}
		entries = append(entries, strings.Join(fields, "|"))
		lastID = v.receipt.MsgID
	}
	return strings.Join(entries, ","), lastID
}

// historyRoomEntries builds chatroom-mode cmd="74"/"89" entries understood by
// Phoenix applyRoom: code|msgID|updated|actorUID|roomKey|table|displayName
// (applyRoom reads fields 1, 3, 5, 6; code "RE" is skipped by Phoenix).
func historyRoomEntries(views []historyReceiptView, fallbackRoomKey string) (string, string) {
	entries := make([]string, 0, len(views))
	lastID := ""
	for _, v := range views {
		if !v.isRoom {
			continue
		}
		code := strings.ToUpper(strings.TrimSpace(v.receipt.RMType))
		if code == "" {
			code = "R"
		}
		id := historySanitizeField(v.receipt.MsgID)
		if id == "" {
			continue
		}
		roomKey := v.groupKey
		if roomKey == "" {
			roomKey = fallbackRoomKey
		}
		fields := []string{
			code,
			id,
			historySanitizeField(v.receipt.UpdatedAt),
			strconv.FormatInt(v.actorUID, 10),
			historySanitizeField(roomKey),
			historySanitizeField(v.table),
			historySanitizeField(v.actorName),
		}
		entries = append(entries, strings.Join(fields, "|"))
		lastID = v.receipt.MsgID
	}
	return strings.Join(entries, ","), lastID
}

// historyDMEntries74 builds legacy cmd="74" entries (no leading code; field 0
// is always the message ID because Phoenix reads field[0] as msgID for S/R/A/GA):
//
//	S/R: msgID|updated|ownerUID                          (Phoenix reads field[0])
//	A:   msgID|updated|actorUID||table                   (applyAck: 0,2,4)
//	GA:  msgID|updated|actorUID|groupKey||table          (GA branch: 0,2,5)
func historyDMEntries74(views []historyReceiptView, rmtype string, selfID int64) string {
	entries := make([]string, 0, len(views))
	for _, v := range views {
		code := strings.ToUpper(strings.TrimSpace(v.receipt.RMType))
		id := historySanitizeField(v.receipt.MsgID)
		if id == "" {
			continue
		}
		updated := historySanitizeField(v.receipt.UpdatedAt)
		actorStr := strconv.FormatInt(v.actorUID, 10)
		table := historySanitizeField(v.table)
		var fields []string
		switch rmtype {
		case "GA":
			if !v.isRoom {
				continue
			}
			fields = []string{id, updated, actorStr, historySanitizeField(v.groupKey), "", table}
		case "A":
			if v.isRoom || !strings.EqualFold(code, "A") {
				continue
			}
			fields = []string{id, updated, actorStr, "", table}
		default:
			if v.isRoom || !strings.EqualFold(code, rmtype) {
				continue
			}
			fields = []string{id, updated, strconv.FormatInt(selfID, 10)}
		}
		entries = append(entries, strings.Join(fields, "|"))
	}
	return strings.Join(entries, ",")
}

// handleReadSyncCommand serves cmd="74" and cmd="89" read-state/ack pulls from
// persisted read_receipts owned by the authenticated user. Rows are filtered
// to updated_at > dt (when dt is a valid UTC timestamp) or returned in full,
// and filtered by DM vs room and rmtype BEFORE applying the 1000-row slice
// limit so one receipt type cannot starve another. Every reply sets matched="1".
func (c *Conn) handleReadSyncCommand(n *xmlstream.Node, self connSnapshot, cmd string) {
	st := c.srv.st
	if st == nil {
		return
	}
	since := historyNormalizeSince(n.Get("dt"))

	var (
		wantRoom      bool
		filterRMType  string
		typ           string
		fallbackGroup string
		reqChatroom   = strings.TrimSpace(n.Get("chatroom")) == "1"
		rmtype        = strings.ToUpper(strings.TrimSpace(n.Get("rmtype")))
	)
	switch cmd {
	case "89":
		mid := strings.TrimSpace(n.Get("mid"))
		midFields := strings.Split(mid, "|")
		if len(midFields) > 0 {
			typ = strings.ToUpper(strings.TrimSpace(midFields[0]))
		}
		if len(midFields) > 3 {
			fallbackGroup = strings.TrimSpace(midFields[3])
		}
		wantRoom = typ == "GA" || reqChatroom
	case "74":
		if reqChatroom || rmtype == "GA" {
			wantRoom = true
		} else {
			filterRMType = rmtype
			if filterRMType == "" {
				filterRMType = "S"
			}
		}
	default:
		return
	}

	rawReceipts, err := st.ListReadReceiptsSince(self.user.ID, since)
	if err != nil {
		rawReceipts = nil
	}
	receipts := make([]store.ReadReceipt, 0, len(rawReceipts))
	for _, r := range rawReceipts {
		rk := strings.TrimSpace(r.RoomKey)
		code := strings.ToUpper(strings.TrimSpace(r.RMType))
		if wantRoom {
			if code == "SR" {
				continue
			}
			receipts = append(receipts, r)
		} else {
			if rk != "" || code == "GA" {
				continue
			}
			if filterRMType != "" && code != filterRMType {
				continue
			}
			receipts = append(receipts, r)
		}
	}
	if wantRoom {
		if readers, rerr := st.ListRoomReadersSince(self.user.ID, since); rerr == nil {
			for _, rr := range readers {
				receipts = append(receipts, store.ReadReceipt{
					UserID:    rr.OwnerUID,
					MsgID:     rr.MsgID,
					RMType:    "R",
					RoomKey:   rr.RoomKey,
					ActorUID:  rr.ReaderUID,
					ActorName: rr.ReaderName,
					UpdatedAt: rr.SeenAt,
				})
			}
		}
	}
	sort.Slice(receipts, func(i, j int) bool {
		if receipts[i].UpdatedAt != receipts[j].UpdatedAt {
			return receipts[i].UpdatedAt < receipts[j].UpdatedAt
		}
		if receipts[i].MsgID != receipts[j].MsgID {
			return receipts[i].MsgID < receipts[j].MsgID
		}
		if receipts[i].RMType != receipts[j].RMType {
			return receipts[i].RMType < receipts[j].RMType
		}
		return receipts[i].ActorUID < receipts[j].ActorUID
	})

	allViews := historyBuildReceiptViews(st, self, receipts)
	views := make([]historyReceiptView, 0, min(len(allViews), historyMaxReceiptEntries))
	for _, v := range allViews {
		if wantRoom && !v.isRoom {
			continue
		}
		if !wantRoom && v.isRoom {
			continue
		}
		views = append(views, v)
		if len(views) >= historyMaxReceiptEntries {
			break
		}
	}

	switch cmd {
	case "89":
		if wantRoom {
			body, lastID := historyRoomEntries(views, fallbackGroup)
			reply := xmlstream.New("message",
				"type", "custom",
				"from", self.bareJID,
				"to", self.fullJID,
				"mt", "5",
				"cmd", "89",
				"matched", "1",
				"chatroom", "1",
			)
			if lastID != "" {
				t := typ
				if t == "" {
					t = "GA"
				}
				reply.Set("lastsyncid", historySanitizeField(t)+"|"+historySanitizeField(lastID))
			}
			b := xmlstream.New("body")
			b.Text = body
			reply.AddChild(b)
			_ = c.writeNode(reply)
			return
		}
		body, lastID := historyDMEntries89(views, self.user.ID)
		reply := xmlstream.New("message",
			"type", "custom",
			"from", self.bareJID,
			"to", self.fullJID,
			"mt", "5",
			"cmd", "89",
			"matched", "1",
		)
		if lastID != "" && typ != "" {
			reply.Set("lastsyncid", historySanitizeField(typ)+"|"+historySanitizeField(lastID))
		}
		b := xmlstream.New("body")
		b.Text = body
		reply.AddChild(b)
		_ = c.writeNode(reply)
	case "74":
		if reqChatroom {
			repType := rmtype
			if repType == "" {
				repType = "GA"
			}
			body, _ := historyRoomEntries(views, "")
			reply := xmlstream.New("message",
				"type", "custom",
				"from", self.bareJID,
				"to", self.fullJID,
				"mt", "5",
				"cmd", "74",
				"rmtype", repType,
				"matched", "1",
				"chatroom", "1",
			)
			b := xmlstream.New("body")
			b.Text = body
			reply.AddChild(b)
			_ = c.writeNode(reply)
			return
		}
		repType := rmtype
		if repType == "" {
			repType = "S"
		}
		body := historyDMEntries74(views, repType, self.user.ID)
		reply := xmlstream.New("message",
			"type", "custom",
			"from", self.bareJID,
			"to", self.fullJID,
			"mt", "5",
			"cmd", "74",
			"rmtype", repType,
			"matched", "1",
		)
		b := xmlstream.New("body")
		b.Text = body
		reply.AddChild(b)
		_ = c.writeNode(reply)
	}
}
