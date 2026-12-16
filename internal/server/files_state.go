package server

import (
	"archive/zip"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/relay"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const (
	nsFeatureNeg   = "http://jabber.org/protocol/feature-neg"
	nsDataForm     = "jabber:x:data"
	nsFileTransfer = "http://jabber.org/protocol/si/profile/file-transfer"

	maxFileCmdList      = 100
	pendingRelayTTL     = 10 * time.Minute
	pendingUploadTTL    = 10 * time.Minute
	pendingCaptureTTL   = 10 * time.Minute
	zipOfferTTL         = 10 * time.Minute
	offlineOfferTTL     = 24 * time.Hour
	offlineStorageQuota = int64(1 << 30) // 1 GiB cap for stored offline files
	orphanOfflineGrace  = 15 * time.Minute
)

// offlineUserStorageQuota caps stored offline files per recipient user.
var offlineUserStorageQuota = int64(128 << 20)

var errNoPhotos = errors.New("no photos to send")

// pendingRelay tracks an online SI offer forwarded to another user or room so
// that the receiver's accept/decline IQ result can be routed back to the
// originating sender session.
type pendingRelay struct {
	offerID         string
	senderUID       int64
	senderSessionID string
	senderFull      string
	roomKey         string
	roomSID         string
	isRoom          bool
	createdAt       time.Time
}

// roomTransfer tracks a server-buffered room file broadcast: one upload from
// the sender is spooled to a blob that every accepting member downloads
// independently through the persistent relay handler.
type roomTransfer struct {
	sid        string
	offerID    string
	hash       string
	senderUID  int64
	senderFull string
	roomKey    string
	roomBare   string
	fileName   string
	size       int64
	createdAt  time.Time

	mu            sync.Mutex
	expires       time.Time
	accepted      map[int64]bool
	offered       map[int64]bool
	uploadStarted bool
	uploadDone    bool
	blobPath      string
}

func (rt *roomTransfer) isExpired(now time.Time) bool {
	if rt == nil {
		return true
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return !rt.expires.IsZero() && now.After(rt.expires)
}

func (rt *roomTransfer) markAccepted(uid int64) bool {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if rt.accepted == nil {
		rt.accepted = map[int64]bool{}
	}
	if rt.accepted[uid] {
		return false
	}
	rt.accepted[uid] = true
	return true
}

func (rt *roomTransfer) acceptedSnapshot() (uploadDone bool, blobPath string, uids []int64) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	uids = make([]int64, 0, len(rt.accepted))
	for uid := range rt.accepted {
		uids = append(uids, uid)
	}
	return rt.uploadDone, rt.blobPath, uids
}

func (rt *roomTransfer) acceptedUIDSnapshot() []int64 {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	uids := make([]int64, 0, len(rt.accepted))
	for uid := range rt.accepted {
		uids = append(uids, uid)
	}
	return uids
}

// pendingUpload tracks an accepted profile/room photo SI upload until the
// sender's bytestream IQ arrives and arms the relay incoming handler.
type pendingUpload struct {
	sid             string
	hash            string
	senderFull      string
	senderSessionID string
	senderUID       int64
	kind            string // "user" or "room"
	roomKey         string
	fileKey         string
	fileName        string
	size            int64
	createdAt       time.Time
}

// offlineCapture tracks an accepted offline-file SI offer until the sender's
// bytestream IQ arrives and arms the relay incoming handler.
type offlineCapture struct {
	sid             string
	hash            string
	senderUID       int64
	senderFull      string
	senderSessionID string
	senderBare      string
	targetUID       int64
	targetBare      string
	fileName        string
	orgName         string
	size            int64
	offerNode       *xmlstream.Node
	createdAt       time.Time
}

// serverOffer tracks a server-originated SI offer (photo ZIP or stored offline
// file) awaiting the recipient's accept IQ result.
type serverOffer struct {
	id        string
	kind      string // "zipUsers", "zipRooms", "offlineFile"
	targetUID int64
	path      string
	size      int64
	hash      string
	sid       string
	createdAt time.Time
	expires   time.Time
}

type fileState struct {
	mu        sync.Mutex
	relays    map[string]*pendingRelay
	uploads   map[string]*pendingUpload
	captures  map[string]*offlineCapture
	offers    map[string]*serverOffer
	roomXfers map[string]*roomTransfer
}

var serverFileStates sync.Map // *Server -> *fileState

func (s *Server) filesState() *fileState {
	if v, ok := serverFileStates.Load(s); ok {
		return v.(*fileState)
	}
	fresh := &fileState{
		relays:    make(map[string]*pendingRelay),
		uploads:   make(map[string]*pendingUpload),
		captures:  make(map[string]*offlineCapture),
		offers:    make(map[string]*serverOffer),
		roomXfers: make(map[string]*roomTransfer),
	}
	v, _ := serverFileStates.LoadOrStore(s, fresh)
	return v.(*fileState)
}

func (st *fileState) cleanupLocked(now time.Time) ([]*serverOffer, []*roomTransfer) {
	var expired []*serverOffer
	var expiredRooms []*roomTransfer
	for id, p := range st.relays {
		if now.Sub(p.createdAt) > pendingRelayTTL {
			delete(st.relays, id)
		}
	}
	for sid, u := range st.uploads {
		if now.Sub(u.createdAt) > pendingUploadTTL {
			delete(st.uploads, sid)
		}
	}
	for sid, cp := range st.captures {
		if now.Sub(cp.createdAt) > pendingCaptureTTL {
			delete(st.captures, sid)
		}
	}
	for id, o := range st.offers {
		if !o.expires.IsZero() && now.After(o.expires) {
			delete(st.offers, id)
			expired = append(expired, o)
		}
	}
	for sid, rt := range st.roomXfers {
		if rt.isExpired(now) {
			delete(st.roomXfers, sid)
			expiredRooms = append(expiredRooms, rt)
		}
	}
	return expired, expiredRooms
}

func removeFiles(paths []string) {
	for _, p := range paths {
		if p != "" {
			_ = os.Remove(p)
		}
	}
}

// cleanupAll drops every pending entry and removes transient photo ZIP files.
// Persisted offline file payloads and their records are left in place so they
// survive a server restart.
func (st *fileState) cleanupAll() {
	st.mu.Lock()
	var paths []string
	for _, o := range st.offers {
		if o.kind != "offlineFile" && o.path != "" {
			paths = append(paths, o.path)
		}
	}
	for _, rt := range st.roomXfers {
		rt.mu.Lock()
		if rt.blobPath != "" {
			paths = append(paths, rt.blobPath)
		}
		rt.mu.Unlock()
	}
	st.relays = make(map[string]*pendingRelay)
	st.uploads = make(map[string]*pendingUpload)
	st.captures = make(map[string]*offlineCapture)
	st.offers = make(map[string]*serverOffer)
	st.roomXfers = make(map[string]*roomTransfer)
	st.mu.Unlock()
	removeFiles(paths)
}

func (st *fileState) addRoomTransfer(rt *roomTransfer) {
	if rt == nil || strings.TrimSpace(rt.sid) == "" {
		return
	}
	st.mu.Lock()
	st.roomXfers[rt.sid] = rt
	st.mu.Unlock()
}

func (st *fileState) roomTransferBySID(sid string) *roomTransfer {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return nil
	}
	st.mu.Lock()
	rt := st.roomXfers[sid]
	st.mu.Unlock()
	return rt
}

func (st *fileState) roomTransferByOfferID(offerID string) *roomTransfer {
	offerID = strings.TrimSpace(offerID)
	if offerID == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	for _, rt := range st.roomXfers {
		if rt.offerID == offerID {
			return rt
		}
	}
	return nil
}

func (st *fileState) deleteRoomTransfer(sid string) *roomTransfer {
	sid = strings.TrimSpace(sid)
	if sid == "" {
		return nil
	}
	st.mu.Lock()
	rt := st.roomXfers[sid]
	delete(st.roomXfers, sid)
	st.mu.Unlock()
	return rt
}

func (st *fileState) addRelay(pr *pendingRelay) {
	if pr == nil || strings.TrimSpace(pr.offerID) == "" {
		return
	}
	st.mu.Lock()
	st.relays[pr.offerID] = pr
	st.mu.Unlock()
}

func (st *fileState) relayByOffer(offerID string) *pendingRelay {
	if offerID == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	p := st.relays[offerID]
	if p == nil || time.Since(p.createdAt) > pendingRelayTTL {
		return nil
	}
	cp := *p
	return &cp
}

func (st *fileState) deleteRelay(offerID string) {
	st.mu.Lock()
	delete(st.relays, offerID)
	st.mu.Unlock()
}

func (st *fileState) addUpload(up *pendingUpload) {
	if up == nil || up.sid == "" {
		return
	}
	st.mu.Lock()
	st.uploads[up.sid] = up
	st.mu.Unlock()
}

func (st *fileState) takeUpload(sid string, senderUID int64) *pendingUpload {
	if sid == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	u := st.uploads[sid]
	if u == nil || u.senderUID != senderUID || time.Since(u.createdAt) > pendingUploadTTL {
		return nil
	}
	delete(st.uploads, sid)
	cp := *u
	return &cp
}

func (st *fileState) addCapture(cp *offlineCapture) {
	if cp == nil || cp.sid == "" {
		return
	}
	st.mu.Lock()
	st.captures[cp.sid] = cp
	st.mu.Unlock()
}

func (st *fileState) takeCapture(sid string, senderUID int64) *offlineCapture {
	if sid == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	cp := st.captures[sid]
	if cp == nil || cp.senderUID != senderUID || time.Since(cp.createdAt) > pendingCaptureTTL {
		return nil
	}
	delete(st.captures, sid)
	out := *cp
	return &out
}

func (st *fileState) addOffer(o *serverOffer) {
	if o == nil || o.id == "" {
		return
	}
	st.mu.Lock()
	st.offers[o.id] = o
	st.mu.Unlock()
}

// takeOfferFor atomically removes and returns the offer id when it belongs to
// targetUID. Mismatched callers leave the offer untouched.
func (st *fileState) takeOfferFor(id string, targetUID int64) *serverOffer {
	if id == "" {
		return nil
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	o := st.offers[id]
	if o == nil || o.targetUID != targetUID {
		return nil
	}
	delete(st.offers, id)
	cp := *o
	return &cp
}

func (st *fileState) deleteOffer(id string) {
	st.mu.Lock()
	o := st.offers[id]
	delete(st.offers, id)
	st.mu.Unlock()
	if o != nil && o.path != "" {
		_ = os.Remove(o.path)
	}
}

// discardServerOffer removes a server-originated offer together with its
// persisted offline-file record and stored payload.
func (s *Server) discardServerOffer(off *serverOffer) {
	if off == nil {
		return
	}
	if off.kind == "offlineFile" {
		_, _, _ = s.st.DeleteOfflineFile(off.id)
	}
	removeFiles([]string{off.path})
}

// forgetOfflineOfferRecord drops the DB record/queued stanza for a consumed
// offline file offer while leaving the payload for the active stream.
func (s *Server) forgetOfflineOfferRecord(off *serverOffer) {
	if off != nil && off.kind == "offlineFile" {
		_, _, _ = s.st.DeleteOfflineFile(off.id)
	}
}

// offlineQuotaAllows reports whether addSize more bytes fit within both the
// global offline storage cap and the recipient's per-user cap.
func (s *Server) offlineQuotaAllows(targetUID, addSize int64) bool {
	if addSize <= 0 {
		return true
	}
	total, err := s.st.OfflineFileBytesTotal()
	if err != nil || total+addSize > offlineStorageQuota {
		return false
	}
	if offlineUserStorageQuota > 0 {
		userBytes, err := s.st.OfflineFileBytesForUser(targetUID)
		if err != nil || userBytes+addSize > offlineUserStorageQuota {
			return false
		}
	}
	return true
}

// loadOfflineFileOffers restores persisted offline file offers at startup,
// dropping expired/missing records, then sweeps orphaned payload files.
func (s *Server) loadOfflineFileOffers() {
	files, err := s.st.ListOfflineFiles()
	if err != nil {
		s.Log.Printf("offline files: load failed: %v", err)
		return
	}
	now := time.Now()
	st := s.filesState()
	for _, f := range files {
		created, cerr := time.Parse(time.RFC3339, f.CreatedAt)
		if cerr != nil {
			created = now
		}
		expires, perr := time.Parse(time.RFC3339, f.ExpiresAt)
		if perr != nil || !expires.After(now) {
			s.discardServerOffer(&serverOffer{id: f.OfferID, kind: "offlineFile", path: f.Path})
			continue
		}
		if fi, err := os.Stat(f.Path); err != nil || fi.IsDir() || fi.Size() <= 0 {
			s.discardServerOffer(&serverOffer{id: f.OfferID, kind: "offlineFile", path: f.Path})
			continue
		}
		st.addOffer(&serverOffer{
			id:        f.OfferID,
			kind:      "offlineFile",
			targetUID: f.TargetUID,
			path:      f.Path,
			size:      f.Size,
			hash:      f.Hash,
			sid:       f.SID,
			createdAt: created,
			expires:   expires,
		})
	}
	s.sweepOrphanOfflineFiles(0)
}

// cleanupExpiredFiles expires in-memory offers (and their DB records/files)
// and removes unreferenced payload files older than the grace period.
func (s *Server) cleanupExpiredFiles() {
	st := s.filesState()
	st.mu.Lock()
	expired, expiredRooms := st.cleanupLocked(time.Now())
	st.mu.Unlock()
	for _, o := range expired {
		s.discardServerOffer(o)
	}
	for _, rt := range expiredRooms {
		rt.mu.Lock()
		path := rt.blobPath
		rt.mu.Unlock()
		if r := s.FileRelay(); r != nil {
			r.RemoveIncoming(rt.hash)
			r.UnregisterHash(rt.hash)
		}
		removeFiles([]string{path})
	}
	s.sweepOrphanOfflineFiles(orphanOfflineGrace)
}

// sweepOrphanOfflineFiles deletes .bin payload files not referenced by any
// offline_files row. A zero grace removes every orphan immediately.
func (s *Server) sweepOrphanOfflineFiles(grace time.Duration) {
	rows, err := s.st.ListOfflineFiles()
	if err != nil {
		return
	}
	referenced := make(map[string]struct{}, len(rows))
	for _, f := range rows {
		referenced[filepath.Clean(f.Path)] = struct{}{}
	}
	dir := s.offlineFilesDir()
	entries, err := os.ReadDir(dir)
	if err != nil {
		return
	}
	cutoff := time.Now().Add(-grace)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".bin") {
			continue
		}
		path := filepath.Join(dir, e.Name())
		if _, ok := referenced[filepath.Clean(path)]; ok {
			continue
		}
		if grace > 0 {
			info, err := e.Info()
			if err != nil || info.ModTime().After(cutoff) {
				continue
			}
		}
		_ = os.Remove(path)
	}
}

// --- data directory helpers -------------------------------------------------

func (s *Server) userPhotosDir() string {
	return filepath.Join(s.cfg.ResolveDataDir(), "photos", "users")
}

func (s *Server) roomPhotosDir() string {
	return filepath.Join(s.cfg.ResolveDataDir(), "photos", "rooms")
}

func (s *Server) offlineFilesDir() string {
	return filepath.Join(s.cfg.ResolveDataDir(), "files")
}

func (s *Server) userPhotoPath(uid int64) string {
	return filepath.Join(s.userPhotosDir(), strconv.FormatInt(uid, 10)+".jpg")
}

func (s *Server) roomPhotoPath(roomKey string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(roomKey))))
	return filepath.Join(s.roomPhotosDir(), hex.EncodeToString(sum[:])+".jpg")
}

func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmp)
		}
	}()
	_ = f.Chmod(0o600)
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}

// --- validation helpers -----------------------------------------------------

func fileTruthy(v string) bool {
	v = strings.TrimSpace(v)
	return v == "1" || strings.EqualFold(v, "true")
}

func fileHashToken(sid, from, to string) string {
	sum := sha1.Sum([]byte(sid + from + to))
	return hex.EncodeToString(sum[:])
}

func validPhotoBytes(data []byte) bool {
	if len(data) >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF {
		return true
	}
	if len(data) >= 4 && data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47 {
		return true
	}
	return false
}

func validSafeComponent(name string) bool {
	if name == "" || len(name) > 160 || strings.Contains(name, "..") || strings.HasPrefix(name, ".") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-'
		if !ok {
			return false
		}
	}
	return true
}

// userPhotoKeyFromName validates a client-supplied user photo filename and
// derives the stored photo key (the filename without its image extension).
// Client paths/traversal attempts are rejected.
func userPhotoKeyFromName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || len(name) > 160 || strings.ContainsAny(name, `/\`) || strings.Contains(name, "..") || strings.HasPrefix(name, ".") {
		return "", false
	}
	base := name
	lower := strings.ToLower(base)
	for _, ext := range []string{".jpeg", ".jpg", ".png"} {
		if strings.HasSuffix(lower, ext) {
			base = base[:len(base)-len(ext)]
			break
		}
	}
	if !validSafeComponent(base) {
		return "", false
	}
	return base, true
}

// roomPhotoKeyFromName validates a client-supplied room photo filename. The
// key keeps its extension (Phoenix stores and requests C<uid><time>.jpg as the
// room photo key).
func roomPhotoKeyFromName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if strings.ContainsAny(name, `/\`) || !validSafeComponent(name) {
		return "", false
	}
	return name, true
}

func validZipEntryName(name string) bool {
	if name == "" || len(name) > 220 || strings.Contains(name, "..") || strings.ContainsAny(name, `/\`) || strings.HasPrefix(name, ".") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '.' || c == '_' || c == '-' || c == '@'
		if !ok {
			return false
		}
	}
	return true
}

func parseFileSizeAttr(v string) (int64, error) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, errors.New("missing size")
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0, errors.New("invalid size")
	}
	return n, nil
}

func fileDisplayNameOf(snap connSnapshot) string {
	if d := strings.TrimSpace(snap.user.DisplayName); d != "" {
		return d
	}
	if u := strings.TrimSpace(snap.user.Username); u != "" {
		return u
	}
	if snap.resource != "" {
		return snap.resource
	}
	return strconv.FormatInt(snap.user.ID, 10)
}

func isFileConferenceDomain(domain, serverDomain string) bool {
	return strings.EqualFold(strings.TrimSpace(domain), "conference."+strings.TrimSpace(serverDomain))
}

// --- zip helpers ------------------------------------------------------------

type zipEntry struct {
	name string
	path string
}

func (s *Server) buildPhotoZip(entries []zipEntry) (string, int64, error) {
	if len(entries) == 0 {
		return "", 0, errNoPhotos
	}
	dir := filepath.Join(s.cfg.ResolveDataDir(), "tmp")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", 0, err
	}
	f, err := os.CreateTemp(dir, "photos-*.zip")
	if err != nil {
		return "", 0, err
	}
	tmp := f.Name()
	fail := func() (string, int64, error) {
		_ = f.Close()
		_ = os.Remove(tmp)
		return "", 0, errors.New("build photo zip failed")
	}
	zw := zip.NewWriter(f)
	count := 0
	for _, e := range entries {
		if !validZipEntryName(e.name) {
			continue
		}
		src, err := os.Open(e.path)
		if err != nil {
			continue
		}
		info, statErr := src.Stat()
		if statErr != nil || info.IsDir() {
			_ = src.Close()
			continue
		}
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		hdr.Modified = time.Now().UTC()
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = src.Close()
			_ = zw.Close()
			return fail()
		}
		_, copyErr := io.Copy(w, io.LimitReader(src, 64<<20))
		_ = src.Close()
		if copyErr != nil {
			_ = zw.Close()
			return fail()
		}
		count++
	}
	if err := zw.Close(); err != nil {
		return fail()
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	if count == 0 {
		_ = os.Remove(tmp)
		return "", 0, errNoPhotos
	}
	info, err := os.Stat(tmp)
	if err != nil {
		_ = os.Remove(tmp)
		return "", 0, err
	}
	return tmp, info.Size(), nil
}

// --- relay send helpers -----------------------------------------------------

func (s *Server) relayLocalAddr(port int) string {
	host := "127.0.0.1"
	if h, _, err := net.SplitHostPort(strings.TrimSpace(s.cfg.RelayListen)); err == nil {
		h = strings.TrimSpace(h)
		if h != "" && h != "0.0.0.0" && h != "::" && h != "[::]" {
			host = h
		}
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func (s *Server) relayPlainAddr() (string, bool) {
	r := s.FileRelay()
	if r == nil || r.PlainPort() == 0 {
		return "", false
	}
	return s.relayLocalAddr(r.PlainPort()), true
}

// streamFileAsSender dials the local relay with the plain routing hash (server
// as sender), streams path, then waits briefly for the receiver to close.
func (s *Server) streamFileAsSender(hash, path string) error {
	addr, ok := s.relayPlainAddr()
	if !ok {
		return errors.New("file relay unavailable")
	}
	nc, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return err
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(90 * time.Second))
	if err := relay.ClientConnect(nc, hash); err != nil {
		return err
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	_ = nc.SetWriteDeadline(time.Now().Add(5 * time.Minute))
	_, copyErr := io.Copy(nc, f)
	_ = f.Close()
	if copyErr != nil {
		return copyErr
	}
	_ = nc.SetReadDeadline(time.Now().Add(10 * time.Second))
	_ = nc.SetWriteDeadline(time.Time{})
	_, _ = io.Copy(io.Discard, nc)
	return nil
}

func (c *Conn) replyFileIQError(n *xmlstream.Node, from, condition, errType string) {
	snap := c.snapshot()
	if strings.TrimSpace(from) == "" {
		from = c.srv.cfg.Domain
	}
	e := xmlstream.New("iq", "type", "error", "id", n.Get("id"), "from", from)
	if snap.fullJID != "" {
		e.Set("to", snap.fullJID)
	}
	errNode := xmlstream.New("error", "type", errType)
	errNode.AddChild(xmlstream.NewNS(condition, nsStanzas))
	e.AddChild(errNode)
	_ = c.writeNode(e)
}
