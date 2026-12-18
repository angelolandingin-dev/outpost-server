// Package admin serves Outpost Server's embedded Web Admin API and UI.
package admin

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/server"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/updater"
	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const (
	sessionCookieName   = "outpost_admin_session"
	sessionTTL          = 24 * time.Hour
	csrfHeaderName      = "X-Requested-With"
	csrfHeaderValue     = "outpost-admin"
	desktopHeaderName   = "X-Outpost-Desktop-Token"
	maxJSONBodyBytes    = 1 << 20
	rateLimitMax        = 10
	rateLimitWindow     = 5 * time.Minute
	rateLimitMaxEntries = 4096
	maxActiveSessions   = 1024
	minAdminPasswordLen = 8
	adminCSP            = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
)

// Options configures the embedded admin HTTP handler.
type Options struct {
	Version      string
	Controller   *server.Controller
	DesktopToken string
	Updater      *updater.Client
	ApplyUpdate  func(ctx context.Context, downloadURL string, onProgress func(updater.Progress)) error
}

type adminSession struct {
	userID    int64
	expiresAt time.Time
}

type handler struct {
	version      string
	ctrl         *server.Controller
	desktopToken string
	updater      *updater.Client
	applyUpdate  func(ctx context.Context, downloadURL string, onProgress func(updater.Progress)) error
	secret       []byte
	limiter      *loginRateLimiter
	mux          *http.ServeMux

	setupMu sync.Mutex

	sessionMu sync.Mutex
	sessions  map[string]adminSession

	updateMu       sync.Mutex
	updateProgress updater.Progress
	lastUpdateInfo updater.Info
}

type authUserDTO struct {
	ID          int64  `json:"id"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Role        string `json:"role"`
	JID         string `json:"jid"`
}

type userDTO struct {
	ID              int64  `json:"id"`
	Username        string `json:"username"`
	JID             string `json:"jid"`
	DisplayName     string `json:"displayName"`
	GroupName       string `json:"groupName"`
	Role            string `json:"role"`
	Email           string `json:"email"`
	Phone           string `json:"phone"`
	Title           string `json:"title"`
	PersonalMessage string `json:"personalMessage"`
	IsActive        bool   `json:"isActive"`
	CreatedAt       string `json:"createdAt"`
	Online          bool   `json:"online"`
	SessionCount    int    `json:"sessionCount"`
}

type roomDTO struct {
	Key         string `json:"key"`
	Name        string `json:"name"`
	PhotoKey    string `json:"photoKey"`
	PinMessage  string `json:"pinMessage"`
	AdminOnly   bool   `json:"adminOnly"`
	AllowLeave  bool   `json:"allowLeave"`
	CreatedBy   int64  `json:"createdBy"`
	UpdatedAt   string `json:"updatedAt"`
	IsActive    bool   `json:"isActive"`
	MemberCount int    `json:"memberCount"`
}

type roomMemberDTO struct {
	UserID      int64  `json:"userId"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	JID         string `json:"jid"`
	Role        string `json:"role"`
	Notify      bool   `json:"notify"`
	IsActive    bool   `json:"isActive"`
}

type diskUsageDTO struct {
	DBBytes     int64 `json:"dbBytes"`
	FilesBytes  int64 `json:"filesBytes"`
	PhotosBytes int64 `json:"photosBytes"`
	TmpBytes    int64 `json:"tmpBytes"`
	TmpFiles    int   `json:"tmpFiles"`
	TotalBytes  int64 `json:"totalBytes"`
}

type offlineFileDTO struct {
	ID            string `json:"id"`
	OfferID       string `json:"offerId"`
	FileName      string `json:"fileName"`
	SenderUID     int64  `json:"senderUid"`
	SenderName    string `json:"senderName"`
	TargetUID     int64  `json:"targetUid"`
	TargetName    string `json:"targetName"`
	RecipientName string `json:"recipientName"`
	Size          int64  `json:"size"`
	CreatedAt     string `json:"createdAt"`
	ExpiresAt     string `json:"expiresAt"`
}

// NewHandler returns an http.Handler serving the Admin REST API and embedded UI.
func NewHandler(opts Options) http.Handler {
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		panic("admin session secret: " + err.Error())
	}
	ver := strings.TrimSpace(opts.Version)
	if ver == "" {
		ver = config.Version
	}
	upd := opts.Updater
	if upd == nil {
		upd = updater.NewClient()
	}
	h := &handler{
		version:        ver,
		ctrl:           opts.Controller,
		desktopToken:   opts.DesktopToken,
		updater:        upd,
		applyUpdate:    opts.ApplyUpdate,
		secret:         secret,
		limiter:        newLoginRateLimiter(rateLimitMax, rateLimitWindow),
		mux:            http.NewServeMux(),
		sessions:       make(map[string]adminSession),
		updateProgress: updater.Progress{Stage: "idle"},
	}
	h.registerRoutes()
	return h
}

// StartHTTPServer binds listenAddr and serves handler over plain HTTP until
// ctx is cancelled or the returned *http.Server is shut down.
func StartHTTPServer(ctx context.Context, listenAddr string, h http.Handler) (net.Listener, *http.Server, error) {
	return StartHTTPServerWithTLS(ctx, listenAddr, h, nil)
}

// StartHTTPServerWithTLS binds listenAddr and serves handler over HTTPS when
// tlsCfg is non-nil, or plain HTTP otherwise, until ctx is cancelled or the
// returned *http.Server is shut down.
func StartHTTPServerWithTLS(ctx context.Context, listenAddr string, h http.Handler, tlsCfg *tls.Config) (net.Listener, *http.Server, error) {
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, nil, err
	}
	srv := &http.Server{
		Handler:           h,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      60 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	if tlsCfg != nil {
		cloned := tlsCfg.Clone()
		if cloned.MinVersion < tls.VersionTLS12 {
			cloned.MinVersion = tls.VersionTLS12
		}
		srv.TLSConfig = cloned
	}
	go func() {
		var serveErr error
		if srv.TLSConfig != nil {
			serveErr = srv.ServeTLS(ln, "", "")
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			// Listener closed or fatal accept error; caller owns lifecycle logging.
		}
	}()
	if ctx != nil {
		go func() {
			<-ctx.Done()
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = srv.Shutdown(shutCtx)
		}()
	}
	return ln, srv, nil
}

func (h *handler) registerRoutes() {
	// Auth endpoints (public, CSRF-checked on state changes).
	h.mux.HandleFunc("GET /api/auth/state", h.handleAuthState)
	h.mux.HandleFunc("POST /api/auth/setup", h.handleAuthSetup)
	h.mux.HandleFunc("POST /api/auth/login", h.handleAuthLogin)
	h.mux.HandleFunc("POST /api/auth/logout", h.handleAuthLogout)

	// Authenticated API endpoints.
	h.mux.HandleFunc("GET /api/status", h.requireAuth(h.handleStatus))
	h.mux.HandleFunc("POST /api/server/start", h.requireAuth(h.handleServerStart))
	h.mux.HandleFunc("POST /api/server/stop", h.requireAuth(h.handleServerStop))
	h.mux.HandleFunc("POST /api/server/restart", h.requireAuth(h.handleServerRestart))
	h.mux.HandleFunc("GET /api/logs", h.requireAuth(h.handleLogs))

	h.mux.HandleFunc("GET /api/users", h.requireAuth(h.handleListUsers))
	h.mux.HandleFunc("POST /api/users", h.requireAuth(h.handleCreateUser))
	h.mux.HandleFunc("PUT /api/users/{id}", h.requireAuth(h.handleUpdateUser))
	h.mux.HandleFunc("POST /api/users/{id}/password", h.requireAuth(h.handleResetPassword))
	h.mux.HandleFunc("POST /api/users/{id}/kick", h.requireAuth(h.handleKickUser))
	h.mux.HandleFunc("POST /api/users/{id}/clear-offline-messages", h.requireAuth(h.handleClearUserOfflineMessages))
	h.mux.HandleFunc("DELETE /api/users/{id}", h.requireAuth(h.handleDeleteUser))

	h.mux.HandleFunc("GET /api/rooms", h.requireAuth(h.handleListRooms))
	h.mux.HandleFunc("POST /api/rooms", h.requireAuth(h.handleCreateRoom))
	h.mux.HandleFunc("GET /api/rooms/{key}", h.requireAuth(h.handleGetRoom))
	h.mux.HandleFunc("PUT /api/rooms/{key}", h.requireAuth(h.handleUpdateRoom))
	h.mux.HandleFunc("POST /api/rooms/{key}/unarchive", h.requireAuth(h.handleUnarchiveRoom))
	h.mux.HandleFunc("DELETE /api/rooms/{key}", h.requireAuth(h.handleDeleteRoom))

	h.mux.HandleFunc("GET /api/sessions", h.requireAuth(h.handleListSessions))
	h.mux.HandleFunc("DELETE /api/sessions/{sid}", h.requireAuth(h.handleDeleteSession))

	h.mux.HandleFunc("GET /api/storage", h.requireAuth(h.handleStorage))
	h.mux.HandleFunc("POST /api/storage/purge-offline-files", h.requireAuth(h.handlePurgeOfflineFiles))
	h.mux.HandleFunc("DELETE /api/storage/offline-files/{id}", h.requireAuth(h.handleDeleteOfflineFile))
	h.mux.HandleFunc("POST /api/storage/clear-offline-messages", h.requireAuth(h.handleClearOfflineMessages))

	h.mux.HandleFunc("GET /api/config", h.requireAuth(h.handleGetConfig))
	h.mux.HandleFunc("PUT /api/config", h.requireAuth(h.handleUpdateConfig))
	h.mux.HandleFunc("POST /api/tls/regenerate", h.requireAuth(h.handleRegenerateTLS))

	h.mux.HandleFunc("GET /api/updates", h.requireAuth(h.handleGetUpdates))
	h.mux.HandleFunc("GET /api/updates/progress", h.requireAuth(h.handleGetUpdateProgress))
	h.mux.HandleFunc("POST /api/updates/apply", h.requireAuth(h.handleApplyUpdate))

	// Fallback for unknown /api/* paths so they return JSON 404 instead of static UI.
	h.mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "endpoint not found")
	})

	// Embedded static UI assets.
	fileServer := http.FileServer(http.FS(uiSubFS()))
	h.mux.Handle("/", fileServer)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Security-Policy", adminCSP)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")

	isAPI := strings.HasPrefix(r.URL.Path, "/api/")
	if isAPI {
		w.Header().Set("Cache-Control", "no-store")
		if isMutatingMethod(r.Method) && !h.hasValidCSRF(r) {
			writeError(w, http.StatusForbidden, "missing or invalid CSRF header")
			return
		}
	}
	h.mux.ServeHTTP(w, r)
}

func isMutatingMethod(method string) bool {
	switch method {
	case http.MethodPost, http.MethodPut, http.MethodDelete, http.MethodPatch:
		return true
	default:
		return false
	}
}

func (h *handler) isDesktopRequest(r *http.Request) bool {
	if h.desktopToken == "" {
		return false
	}
	got := r.Header.Get(desktopHeaderName)
	if len(got) != len(h.desktopToken) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(h.desktopToken)) == 1
}

func (h *handler) hasValidCSRF(r *http.Request) bool {
	if h.isDesktopRequest(r) {
		return true
	}
	return r.Header.Get(csrfHeaderName) == csrfHeaderValue
}

func (h *handler) resolveAuth(r *http.Request) (user *store.User, desktopMode bool, needsSetup bool, err error) {
	st := h.ctrl.Store()
	hasAdmin, err := st.HasAdminUser()
	if err != nil {
		return nil, false, false, err
	}
	desktopMode = h.isDesktopRequest(r)
	if !hasAdmin {
		return nil, desktopMode, true, nil
	}
	if desktopMode {
		adminUser, err := st.FirstActiveAdmin()
		if err != nil {
			return nil, true, false, err
		}
		return adminUser, true, false, nil
	}
	uid, _, ok := h.verifySessionCookie(r)
	if !ok {
		return nil, false, false, nil
	}
	u, err := st.GetActiveUserByID(uid)
	if err != nil {
		return nil, false, false, nil
	}
	if !strings.EqualFold(strings.TrimSpace(u.Role), "A") {
		return nil, false, false, nil
	}
	return u, false, false, nil
}

type authedHandlerFunc func(w http.ResponseWriter, r *http.Request, adminUser *store.User)

func (h *handler) requireAuth(next authedHandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, _, needsSetup, err := h.resolveAuth(r)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "authentication check failed")
			return
		}
		if needsSetup || u == nil {
			writeError(w, http.StatusUnauthorized, "authentication required")
			return
		}
		next(w, r, u)
	}
}

func (h *handler) issueSessionCookie(w http.ResponseWriter, r *http.Request, uid int64) {
	now := time.Now().UTC()
	exp := now.Add(sessionTTL)
	sidBytes := make([]byte, 16)
	if _, err := rand.Read(sidBytes); err != nil {
		panic("admin session id: " + err.Error())
	}
	sid := hex.EncodeToString(sidBytes)

	h.sessionMu.Lock()
	h.pruneSessionsLocked(now)
	if len(h.sessions) >= maxActiveSessions {
		var oldestSID string
		var oldestExp time.Time
		for k, s := range h.sessions {
			if oldestSID == "" || s.expiresAt.Before(oldestExp) {
				oldestSID = k
				oldestExp = s.expiresAt
			}
		}
		if oldestSID != "" {
			delete(h.sessions, oldestSID)
		}
	}
	h.sessions[sid] = adminSession{userID: uid, expiresAt: exp}
	h.sessionMu.Unlock()

	payload := strconv.FormatInt(uid, 10) + "|" + strconv.FormatInt(exp.Unix(), 10) + "|" + sid
	encPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
	mac := h.signPayload(encPayload)
	val := encPayload + "." + base64.RawURLEncoding.EncodeToString(mac)
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    val,
		Path:     "/",
		HttpOnly: true,
		Secure:   r != nil && r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   int(sessionTTL.Seconds()),
	})
}

func (h *handler) pruneSessionsLocked(now time.Time) {
	for k, s := range h.sessions {
		if !now.Before(s.expiresAt) {
			delete(h.sessions, k)
		}
	}
}

func (h *handler) revokeSession(sid string) {
	if sid == "" {
		return
	}
	h.sessionMu.Lock()
	delete(h.sessions, sid)
	h.sessionMu.Unlock()
}

func (h *handler) revokeUserSessions(uid int64) {
	if uid <= 0 {
		return
	}
	h.sessionMu.Lock()
	for k, s := range h.sessions {
		if s.userID == uid {
			delete(h.sessions, k)
		}
	}
	h.sessionMu.Unlock()
}

func (h *handler) clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     sessionCookieName,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r != nil && r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   -1,
	})
}

func (h *handler) signPayload(encPayload string) []byte {
	mac := hmac.New(sha256.New, h.secret)
	_, _ = mac.Write([]byte(encPayload))
	return mac.Sum(nil)
}

func (h *handler) verifySessionCookie(r *http.Request) (int64, string, bool) {
	c, err := r.Cookie(sessionCookieName)
	if err != nil || c == nil || c.Value == "" {
		return 0, "", false
	}
	encPayload, encSig, ok := strings.Cut(c.Value, ".")
	if !ok || encPayload == "" || encSig == "" {
		return 0, "", false
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(encSig)
	if err != nil {
		return 0, "", false
	}
	wantSig := h.signPayload(encPayload)
	if !hmac.Equal(gotSig, wantSig) {
		return 0, "", false
	}
	rawPayload, err := base64.RawURLEncoding.DecodeString(encPayload)
	if err != nil {
		return 0, "", false
	}
	parts := strings.Split(string(rawPayload), "|")
	if len(parts) != 3 {
		return 0, "", false
	}
	uid, err := strconv.ParseInt(parts[0], 10, 64)
	if err != nil || uid <= 0 {
		return 0, "", false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	now := time.Now().UTC()
	if err != nil || now.Unix() >= exp {
		return 0, "", false
	}
	sid := parts[2]
	if sid == "" {
		return 0, "", false
	}
	h.sessionMu.Lock()
	sess, exists := h.sessions[sid]
	if !exists || sess.userID != uid || !now.Before(sess.expiresAt) {
		if exists && !now.Before(sess.expiresAt) {
			delete(h.sessions, sid)
		}
		h.sessionMu.Unlock()
		return 0, "", false
	}
	h.sessionMu.Unlock()
	return uid, sid, true
}

func (h *handler) audit(actor *store.User, format string, args ...any) {
	who := "system"
	if actor != nil {
		who = actor.Username + "(" + strconv.FormatInt(actor.ID, 10) + ")"
	}
	allArgs := make([]any, 0, len(args)+1)
	allArgs = append(allArgs, who)
	allArgs = append(allArgs, args...)
	h.ctrl.Logf("audit", "[audit] actor=%s "+format, allArgs...)
}

func (h *handler) toAuthUserDTO(u *store.User) *authUserDTO {
	if u == nil {
		return nil
	}
	cfg := h.ctrl.Config()
	return &authUserDTO{
		ID:          u.ID,
		Username:    u.Username,
		DisplayName: u.DisplayName,
		Role:        u.Role,
		JID:         cfg.UserJID(u.ID),
	}
}

// --- Auth handlers ---

func (h *handler) handleAuthState(w http.ResponseWriter, r *http.Request) {
	u, desktopMode, needsSetup, err := h.resolveAuth(r)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	resp := map[string]any{
		"needsSetup":    needsSetup,
		"authenticated": u != nil,
		"desktopMode":   desktopMode,
		"version":       h.version,
	}
	if u != nil {
		resp["user"] = h.toAuthUserDTO(u)
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleAuthSetup(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Username    string `json:"username"`
		DisplayName string `json:"displayName"`
		Password    string `json:"password"`
		CompanyName string `json:"companyName"`
		GroupName   string `json:"groupName"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	h.setupMu.Lock()
	defer h.setupMu.Unlock()

	st := h.ctrl.Store()
	hasAdmin, err := st.HasAdminUser()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if hasAdmin {
		writeError(w, http.StatusConflict, "administrator account already configured")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" {
		writeError(w, http.StatusBadRequest, "username is required")
		return
	}
	if len(req.Password) < minAdminPasswordLen {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	displayName := strings.TrimSpace(req.DisplayName)
	if displayName == "" {
		displayName = req.Username
	}
	id, err := st.CreateUser(store.User{
		Username:    req.Username,
		DisplayName: displayName,
		GroupName:   strings.TrimSpace(req.GroupName),
		Role:        "A",
	}, req.Password)
	if err != nil {
		if errors.Is(err, store.ErrUserExists) {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if company := strings.TrimSpace(req.CompanyName); company != "" {
		cur := h.ctrl.Config()
		if company != cur.CompanyName {
			cur.CompanyName = company
			_, _ = h.ctrl.UpdateConfig(cur)
		}
	}
	u, err := st.GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.issueSessionCookie(w, r, u.ID)
	h.audit(u, "setup initial administrator %q", u.Username)
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":   true,
		"user": h.toAuthUserDTO(u),
	})
}

func (h *handler) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !h.limiter.allow(ip) {
		writeError(w, http.StatusTooManyRequests, "too many failed login attempts; try again later")
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if strings.TrimSpace(req.Username) == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}
	u, err := h.ctrl.Store().VerifyPassword(req.Username, req.Password)
	if err != nil || u == nil || !u.IsActive || !strings.EqualFold(strings.TrimSpace(u.Role), "A") {
		h.limiter.recordFailure(ip)
		writeError(w, http.StatusUnauthorized, "invalid administrator credentials")
		return
	}
	h.limiter.reset(ip)
	h.issueSessionCookie(w, r, u.ID)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"user": h.toAuthUserDTO(u),
	})
}

func (h *handler) handleAuthLogout(w http.ResponseWriter, r *http.Request) {
	if _, sid, ok := h.verifySessionCookie(r); ok {
		h.revokeSession(sid)
	}
	h.clearSessionCookie(w, r)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Status & lifecycle handlers ---

func (h *handler) buildStatusResponse() (map[string]any, error) {
	cfg := h.ctrl.Config()
	stats, err := h.ctrl.Store().Stats()
	if err != nil {
		return nil, err
	}
	running := h.ctrl.Running()
	srv := h.ctrl.Server()
	var (
		uptimeSec int64
		startedAt string
		sessions  []server.SessionInfo
	)
	if running && srv != nil {
		uptimeSec = int64(srv.Uptime().Seconds())
		if uptimeSec < 0 {
			uptimeSec = 0
		}
		startedAt = srv.StartedAt().UTC().Format(time.RFC3339)
		sessions = srv.ListSessions()
	}
	xmppListen := h.ctrl.ListenAddr()
	connectAddresses := config.DetectConnectAddresses(xmppListen, cfg.PublicHost)
	connectHost := xmppListen
	if len(connectAddresses) > 0 {
		connectHost = connectAddresses[0].Address
	}
	disk := measureDiskUsage(cfg)
	groups := stats.Groups
	if groups == nil {
		groups = []string{}
	}
	adminAvailable := !cfg.NoAdmin && strings.TrimSpace(cfg.AdminListen) != ""
	adminURL := ""
	if adminAvailable {
		addr := strings.TrimSpace(cfg.AdminListen)
		if strings.HasPrefix(addr, ":") {
			addr = "127.0.0.1" + addr
		} else if strings.HasPrefix(addr, "0.0.0.0:") {
			addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
		}
		scheme := "http"
		if cfg.AdminTLS {
			scheme = "https"
		}
		adminURL = scheme + "://" + addr + "/"
	}
	return map[string]any{
		"version":             h.version,
		"companyName":         cfg.CompanyName,
		"domain":              cfg.Domain,
		"running":             running,
		"canControl":          true,
		"restartRequired":     h.ctrl.RestartRequired(),
		"fullRestartRequired": h.ctrl.FullRestartRequired(),
		"xmppListen":          xmppListen,
		"connectHost":         connectHost,
		"connectAddresses":    connectAddresses,
		"adminListen":         cfg.AdminListen,
		"adminTls":            cfg.AdminTLS,
		"adminTLS":            cfg.AdminTLS,
		"noAdmin":             cfg.NoAdmin,
		"adminDisabled":       cfg.NoAdmin,
		"adminAvailable":      adminAvailable,
		"adminUrl":            adminURL,
		"relayEnabled":        !cfg.NoRelay,
		"relayListen":         cfg.RelayListen,
		"relayTlsListen":      cfg.RelayTLSListen,
		"uptimeSeconds":       uptimeSec,
		"startedAt":           startedAt,
		"tls":                 h.ctrl.TLSInfo(),
		"stats": map[string]any{
			"totalUsers":       stats.TotalUsers,
			"activeUsers":      stats.ActiveUsers,
			"adminUsers":       stats.AdminUsers,
			"activeRooms":      stats.ActiveRooms,
			"totalRooms":       stats.TotalRooms,
			"totalMessages":    stats.TotalMessages,
			"offlineMessages":  stats.OfflineMessages,
			"offlineFiles":     stats.OfflineFiles,
			"offlineFileBytes": stats.OfflineFileBytes,
			"activeSessions":   len(sessions),
			"groups":           groups,
		},
		"disk": disk,
	}, nil
}

func (h *handler) handleStatus(w http.ResponseWriter, r *http.Request, _ *store.User) {
	resp, err := h.buildStatusResponse()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleServerStart(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	if err := h.ctrl.Start(); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.audit(adminUser, "server start")
	resp, err := h.buildStatusResponse()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleServerStop(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := h.ctrl.Stop(ctx); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "server stop")
	resp, err := h.buildStatusResponse()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleServerRestart(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	if err := h.ctrl.Restart(ctx); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.audit(adminUser, "server restart")
	resp, err := h.buildStatusResponse()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *handler) handleLogs(w http.ResponseWriter, r *http.Request, _ *store.User) {
	lines := h.ctrl.Logs()
	if lines == nil {
		lines = []server.LogEntry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": lines})
}

// --- Users handlers ---

func (h *handler) userSessionCounts() map[int64]int {
	counts := make(map[int64]int)
	if srv := h.ctrl.Server(); srv != nil {
		for _, s := range srv.ListSessions() {
			counts[s.UserID]++
		}
	}
	return counts
}

func (h *handler) toUserDTO(u store.User, sessCount int) userDTO {
	cfg := h.ctrl.Config()
	return userDTO{
		ID:              u.ID,
		Username:        u.Username,
		JID:             cfg.UserJID(u.ID),
		DisplayName:     u.DisplayName,
		GroupName:       u.GroupName,
		Role:            u.Role,
		Email:           u.Email,
		Phone:           u.Phone,
		Title:           u.Title,
		PersonalMessage: u.PersonalMessage,
		IsActive:        u.IsActive,
		CreatedAt:       u.CreatedAt,
		Online:          sessCount > 0,
		SessionCount:    sessCount,
	}
}

func (h *handler) handleListUsers(w http.ResponseWriter, r *http.Request, _ *store.User) {
	users, err := h.ctrl.Store().ListUsers()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	counts := h.userSessionCounts()
	out := make([]userDTO, 0, len(users))
	for _, u := range users {
		out = append(out, h.toUserDTO(u, counts[u.ID]))
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": out})
}

func (h *handler) handleCreateUser(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	var req struct {
		Username        string `json:"username"`
		DisplayName     string `json:"displayName"`
		Password        string `json:"password"`
		GroupName       string `json:"groupName"`
		Role            string `json:"role"`
		Email           string `json:"email"`
		Phone           string `json:"phone"`
		Title           string `json:"title"`
		PersonalMessage string `json:"personalMessage"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	role := strings.ToUpper(strings.TrimSpace(req.Role))
	if role != "" && role != "M" && role != "A" {
		writeError(w, http.StatusBadRequest, "invalid role: must be empty, M, or A")
		return
	}
	if role == "A" && len(req.Password) < minAdminPasswordLen {
		writeError(w, http.StatusBadRequest, "administrator password must be at least 8 characters")
		return
	}
	id, err := h.ctrl.Store().CreateUser(store.User{
		Username:        req.Username,
		DisplayName:     req.DisplayName,
		GroupName:       req.GroupName,
		Role:            role,
		Email:           req.Email,
		Phone:           req.Phone,
		Title:           req.Title,
		PersonalMessage: req.PersonalMessage,
	}, req.Password)
	if err != nil {
		if errors.Is(err, store.ErrUserExists) {
			writeError(w, http.StatusConflict, "user already exists")
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := h.ctrl.Store().GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "create user id=%d username=%q role=%q", u.ID, u.Username, u.Role)
	writeJSON(w, http.StatusCreated, map[string]any{"user": h.toUserDTO(*u, 0)})
}

func (h *handler) handleUpdateUser(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req struct {
		DisplayName     string `json:"displayName"`
		GroupName       string `json:"groupName"`
		Role            string `json:"role"`
		Email           string `json:"email"`
		Phone           string `json:"phone"`
		Title           string `json:"title"`
		PersonalMessage string `json:"personalMessage"`
		IsActive        *bool  `json:"isActive"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	existing, err := h.ctrl.Store().GetUserByID(id)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	active := existing.IsActive
	if req.IsActive != nil {
		active = *req.IsActive
	}
	if err := h.ctrl.Store().UpdateUserAdmin(store.User{
		ID:              id,
		DisplayName:     req.DisplayName,
		GroupName:       req.GroupName,
		Role:            req.Role,
		Email:           req.Email,
		Phone:           req.Phone,
		Title:           req.Title,
		PersonalMessage: req.PersonalMessage,
		IsActive:        active,
	}); err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		if strings.Contains(err.Error(), "last active admin") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !active {
		h.revokeUserSessions(id)
		if srv := h.ctrl.Server(); srv != nil {
			srv.DisconnectUser(id)
		}
	}
	updated, err := h.ctrl.Store().GetUserByID(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if active {
		if srv := h.ctrl.Server(); srv != nil {
			srv.RefreshUserSnapshot(updated)
		}
	}
	if !strings.EqualFold(strings.TrimSpace(updated.Role), "A") {
		h.revokeUserSessions(id)
	}
	h.audit(adminUser, "update user id=%d username=%q role=%q active=%v", updated.ID, updated.Username, updated.Role, updated.IsActive)
	counts := h.userSessionCounts()
	writeJSON(w, http.StatusOK, map[string]any{"user": h.toUserDTO(*updated, counts[id])})
}

func (h *handler) handleResetPassword(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if len(req.Password) < minAdminPasswordLen {
		writeError(w, http.StatusBadRequest, "password must be at least 8 characters")
		return
	}
	u, err := h.ctrl.Store().GetUserByID(id)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.ctrl.Store().SetPassword(u.Username, req.Password); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.revokeUserSessions(id)
	if srv := h.ctrl.Server(); srv != nil {
		srv.DisconnectUser(id)
	}
	h.audit(adminUser, "reset password user id=%d username=%q", u.ID, u.Username)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (h *handler) handleKickUser(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	u, err := h.ctrl.Store().GetUserByID(id)
	if err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	disconnected := 0
	if srv := h.ctrl.Server(); srv != nil {
		disconnected = srv.DisconnectUser(id)
	}
	h.audit(adminUser, "kick user id=%d username=%q disconnected=%d", u.ID, u.Username, disconnected)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "disconnected": disconnected})
}

func (h *handler) handleClearUserOfflineMessages(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	if _, err := h.ctrl.Store().GetUserByID(id); err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	removed, err := h.ctrl.Store().ClearOfflineMessages(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "clear offline messages userId=%d removed=%d", id, removed)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
	})
}

func (h *handler) handleDeleteUser(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeError(w, http.StatusBadRequest, "invalid user id")
		return
	}
	var diskPaths []string
	var offerIDs []string
	if files, err := h.ctrl.Store().ListOfflineFiles(); err == nil {
		for _, f := range files {
			if f.TargetUID == id {
				if f.Path != "" {
					diskPaths = append(diskPaths, f.Path)
				}
				if f.OfferID != "" {
					offerIDs = append(offerIDs, f.OfferID)
				}
			}
		}
	}
	if err := h.ctrl.Store().DeleteUser(id); err != nil {
		if errors.Is(err, store.ErrUserNotFound) {
			writeError(w, http.StatusNotFound, "user not found")
			return
		}
		if strings.Contains(err.Error(), "last active admin") {
			writeError(w, http.StatusConflict, err.Error())
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.revokeUserSessions(id)
	if srv := h.ctrl.Server(); srv != nil {
		srv.DisconnectUser(id)
		for _, oid := range offerIDs {
			srv.DeleteOfflineOffer(oid)
		}
	}
	for _, p := range diskPaths {
		_ = os.Remove(p)
	}
	photoPath := filepath.Join(h.ctrl.Config().ResolveDataDir(), "photos", "users", strconv.FormatInt(id, 10)+".jpg")
	_ = os.Remove(photoPath)
	h.audit(adminUser, "delete user id=%d", id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Rooms handlers ---

func toRoomDTO(r store.Room, memberCount int) roomDTO {
	return roomDTO{
		Key:         r.Key,
		Name:        r.Name,
		PhotoKey:    r.PhotoKey,
		PinMessage:  r.PinMessage,
		AdminOnly:   r.AdminOnly,
		AllowLeave:  r.AllowLeave,
		CreatedBy:   r.CreatedBy,
		UpdatedAt:   r.UpdatedAt,
		IsActive:    r.IsActive,
		MemberCount: memberCount,
	}
}

func (h *handler) toRoomMemberDTOs(members []store.RoomMember) []roomMemberDTO {
	cfg := h.ctrl.Config()
	users, _ := h.ctrl.Store().ListUsers()
	byID := make(map[int64]store.User, len(users))
	for _, u := range users {
		byID[u.ID] = u
	}
	out := make([]roomMemberDTO, 0, len(members))
	for _, m := range members {
		u := byID[m.UserID]
		dn := m.DisplayName
		if dn == "" {
			dn = u.DisplayName
		}
		out = append(out, roomMemberDTO{
			UserID:      m.UserID,
			Username:    u.Username,
			DisplayName: dn,
			JID:         cfg.UserJID(m.UserID),
			Role:        m.Role,
			Notify:      m.Notify,
			IsActive:    m.IsActive,
		})
	}
	return out
}

func (h *handler) handleListRooms(w http.ResponseWriter, r *http.Request, _ *store.User) {
	rooms, err := h.ctrl.Store().ListAllRooms()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]roomDTO, 0, len(rooms))
	for _, rs := range rooms {
		out = append(out, toRoomDTO(rs.Room, rs.MemberCount))
	}
	writeJSON(w, http.StatusOK, map[string]any{"rooms": out})
}

func slugifyRoomLocal(name string) string {
	var b strings.Builder
	lastDash := false
	for _, r := range strings.ToLower(strings.TrimSpace(name)) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			lastDash = false
		} else if (r == ' ' || r == '-' || r == '_') && b.Len() > 0 && !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		buf := make([]byte, 4)
		_, _ = rand.Read(buf)
		slug = "room-" + hex.EncodeToString(buf)
	}
	return slug
}

func (h *handler) handleCreateRoom(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	var req struct {
		Key        string `json:"key"`
		Name       string `json:"name"`
		OwnerID    int64  `json:"ownerId"`
		AdminOnly  bool   `json:"adminOnly"`
		AllowLeave *bool  `json:"allowLeave"`
		PinMessage string `json:"pinMessage"`
		Members    []struct {
			UserID int64  `json:"userId"`
			Role   string `json:"role"`
		} `json:"members"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeError(w, http.StatusBadRequest, "room name is required")
		return
	}
	cfg := h.ctrl.Config()
	confDomain := "conference." + strings.TrimSpace(cfg.Domain)
	key := strings.ToLower(strings.TrimSpace(req.Key))
	if key == "" {
		baseSlug := slugifyRoomLocal(name)
		key = baseSlug + "@" + confDomain
		if existing, err := h.ctrl.Store().GetRoom(key); err == nil && existing != nil && existing.IsActive {
			buf := make([]byte, 3)
			_, _ = rand.Read(buf)
			key = baseSlug + "-" + hex.EncodeToString(buf) + "@" + confDomain
		}
	} else if !strings.Contains(key, "@") {
		key = key + "@" + confDomain
	}
	if strings.ContainsAny(key, ",|^ \t\r\n/") {
		writeError(w, http.StatusBadRequest, "invalid room key")
		return
	}

	ownerID := req.OwnerID
	if ownerID <= 0 && adminUser != nil {
		ownerID = adminUser.ID
	}
	if _, err := h.ctrl.Store().GetActiveUserByID(ownerID); err != nil {
		writeError(w, http.StatusBadRequest, "owner must be an active user")
		return
	}

	allowLeave := true
	if req.AllowLeave != nil {
		allowLeave = *req.AllowLeave
	}
	now := time.Now().UTC().Format("2006-01-02 15:04:05")
	room := store.Room{
		Key:        key,
		Name:       name,
		PinMessage: req.PinMessage,
		AdminOnly:  req.AdminOnly,
		AllowLeave: allowLeave,
		CreatedBy:  ownerID,
		UpdatedAt:  now,
		IsActive:   true,
	}
	if err := h.ctrl.Store().CreateRoom(room, ownerID); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}

	memberList := []store.RoomMember{{RoomKey: key, UserID: ownerID, Role: "O", IsActive: true}}
	seen := map[int64]bool{ownerID: true}
	for _, m := range req.Members {
		if m.UserID <= 0 || seen[m.UserID] {
			continue
		}
		if _, err := h.ctrl.Store().GetActiveUserByID(m.UserID); err != nil {
			continue
		}
		seen[m.UserID] = true
		role := strings.ToUpper(strings.TrimSpace(m.Role))
		if role != "O" && role != "A" && role != "M" {
			role = "M"
		}
		memberList = append(memberList, store.RoomMember{RoomKey: key, UserID: m.UserID, Role: role, IsActive: true})
	}
	if err := h.ctrl.Store().SaveRoomConfig(room, memberList); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if srv := h.ctrl.Server(); srv != nil {
		srv.NotifyRoomConfigChanged(key)
	}
	created, err := h.ctrl.Store().GetRoom(key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	members, err := h.ctrl.Store().ListRoomMembers(key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "create room key=%q name=%q members=%d", created.Key, created.Name, len(members))
	writeJSON(w, http.StatusCreated, map[string]any{
		"room":    toRoomDTO(*created, len(members)),
		"members": h.toRoomMemberDTOs(members),
	})
}

func (h *handler) handleGetRoom(w http.ResponseWriter, r *http.Request, _ *store.User) {
	key := strings.ToLower(strings.TrimSpace(r.PathValue("key")))
	if key == "" {
		writeError(w, http.StatusBadRequest, "room key is required")
		return
	}
	room, err := h.ctrl.Store().GetRoom(key)
	if err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeError(w, http.StatusNotFound, "room not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	members, err := h.ctrl.Store().ListRoomMembers(room.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"room":    toRoomDTO(*room, len(members)),
		"members": h.toRoomMemberDTOs(members),
	})
}

func (h *handler) handleUpdateRoom(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	key := strings.ToLower(strings.TrimSpace(r.PathValue("key")))
	if key == "" {
		writeError(w, http.StatusBadRequest, "room key is required")
		return
	}
	existing, err := h.ctrl.Store().GetRoom(key)
	if err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeError(w, http.StatusNotFound, "room not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}

	var req struct {
		Name       string `json:"name"`
		PinMessage string `json:"pinMessage"`
		AdminOnly  *bool  `json:"adminOnly"`
		AllowLeave *bool  `json:"allowLeave"`
		Archived   *bool  `json:"archived"`
		Members    []struct {
			UserID int64  `json:"userId"`
			Role   string `json:"role"`
		} `json:"members"`
	}
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	if !existing.IsActive {
		if req.Archived != nil && !*req.Archived {
			fallbackOwner := int64(0)
			if adminUser != nil {
				fallbackOwner = adminUser.ID
			}
			if err := h.ctrl.Store().UnarchiveRoom(existing.Key, fallbackOwner); err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
			existing, err = h.ctrl.Store().GetRoom(existing.Key)
			if err != nil {
				writeError(w, http.StatusInternalServerError, err.Error())
				return
			}
		} else {
			writeError(w, http.StatusBadRequest, "cannot modify an archived room")
			return
		}
	}
	next := *existing
	if name := strings.TrimSpace(req.Name); name != "" {
		next.Name = name
	}
	next.PinMessage = req.PinMessage
	if req.AdminOnly != nil {
		next.AdminOnly = *req.AdminOnly
	}
	if req.AllowLeave != nil {
		next.AllowLeave = *req.AllowLeave
	}
	next.UpdatedAt = time.Now().UTC().Format("2006-01-02 15:04:05")

	var finalMembers []store.RoomMember
	if req.Members != nil {
		seen := make(map[int64]bool, len(req.Members))
		ownerCount := 0
		for _, m := range req.Members {
			if m.UserID <= 0 || seen[m.UserID] {
				continue
			}
			if _, err := h.ctrl.Store().GetActiveUserByID(m.UserID); err != nil {
				writeError(w, http.StatusBadRequest, "member must be an active user")
				return
			}
			seen[m.UserID] = true
			role := strings.ToUpper(strings.TrimSpace(m.Role))
			if role != "O" && role != "A" && role != "M" {
				role = "M"
			}
			if role == "O" {
				ownerCount++
			}
			finalMembers = append(finalMembers, store.RoomMember{
				RoomKey:  existing.Key,
				UserID:   m.UserID,
				Role:     role,
				IsActive: true,
			})
		}
		if len(finalMembers) == 0 {
			writeError(w, http.StatusBadRequest, "room must have at least one member")
			return
		}
		if ownerCount == 0 {
			writeError(w, http.StatusBadRequest, "room must have at least one owner")
			return
		}
	} else {
		curMembers, err := h.ctrl.Store().ListRoomMembers(existing.Key)
		if err != nil {
			writeError(w, http.StatusInternalServerError, err.Error())
			return
		}
		finalMembers = curMembers
	}

	if err := h.ctrl.Store().SaveRoomConfig(next, finalMembers); err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeError(w, http.StatusNotFound, "room not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if srv := h.ctrl.Server(); srv != nil {
		srv.NotifyRoomConfigChanged(existing.Key)
	}
	updated, err := h.ctrl.Store().GetRoom(existing.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	members, err := h.ctrl.Store().ListRoomMembers(existing.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "update room key=%q name=%q members=%d", updated.Key, updated.Name, len(members))
	writeJSON(w, http.StatusOK, map[string]any{
		"room":    toRoomDTO(*updated, len(members)),
		"members": h.toRoomMemberDTOs(members),
	})
}

func (h *handler) handleUnarchiveRoom(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	key := strings.ToLower(strings.TrimSpace(r.PathValue("key")))
	if key == "" {
		writeError(w, http.StatusBadRequest, "room key is required")
		return
	}
	room, err := h.ctrl.Store().GetRoom(key)
	if err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeError(w, http.StatusNotFound, "room not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	fallbackOwner := int64(0)
	if adminUser != nil {
		fallbackOwner = adminUser.ID
	}
	if err := h.ctrl.Store().UnarchiveRoom(room.Key, fallbackOwner); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if srv := h.ctrl.Server(); srv != nil {
		srv.NotifyRoomConfigChanged(room.Key)
	}
	updated, err := h.ctrl.Store().GetRoom(room.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	members, err := h.ctrl.Store().ListRoomMembers(room.Key)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "unarchive room key=%q", updated.Key)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"room":    toRoomDTO(*updated, len(members)),
		"members": h.toRoomMemberDTOs(members),
	})
}

func (h *handler) handleDeleteRoom(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	key := strings.ToLower(strings.TrimSpace(r.PathValue("key")))
	if key == "" {
		writeError(w, http.StatusBadRequest, "room key is required")
		return
	}
	room, err := h.ctrl.Store().GetRoom(key)
	if err != nil {
		if errors.Is(err, store.ErrRoomNotFound) {
			writeError(w, http.StatusNotFound, "room not found")
			return
		}
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := h.ctrl.Store().DeleteRoom(room.Key); err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if srv := h.ctrl.Server(); srv != nil {
		srv.NotifyRoomDeleted(room.Key)
	}
	h.audit(adminUser, "archive room key=%q", room.Key)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Sessions handlers ---

func (h *handler) handleListSessions(w http.ResponseWriter, r *http.Request, _ *store.User) {
	sessions := []server.SessionInfo{}
	if srv := h.ctrl.Server(); srv != nil {
		sessions = srv.ListSessions()
	}
	writeJSON(w, http.StatusOK, map[string]any{"sessions": sessions})
}

func (h *handler) handleDeleteSession(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	sid := strings.TrimSpace(r.PathValue("sid"))
	if sid == "" {
		writeError(w, http.StatusBadRequest, "session id is required")
		return
	}
	srv := h.ctrl.Server()
	if srv == nil || !srv.DisconnectSession(sid) {
		writeError(w, http.StatusNotFound, "session not found")
		return
	}
	h.audit(adminUser, "disconnect session sid=%q", sid)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// --- Storage handlers ---

func parseOfflineFileMeta(f store.OfflineFile, userNames map[int64]string) (senderUID int64, senderName, fileName string) {
	if from := strings.TrimSpace(f.FromJID); from != "" {
		local := from
		if idx := strings.IndexByte(local, '/'); idx >= 0 {
			local = local[:idx]
		}
		if idx := strings.IndexByte(local, '@'); idx >= 0 {
			local = local[:idx]
		}
		if uid, err := strconv.ParseInt(local, 10, 64); err == nil && uid > 0 {
			senderUID = uid
			senderName = userNames[uid]
		}
		if senderName == "" {
			senderName = from
		}
	}
	if strings.TrimSpace(f.Stanza) != "" {
		if node, err := xmlstream.Parse(f.Stanza); err == nil && node != nil {
			if si := node.Child("si"); si != nil {
				if fn := si.Child("file"); fn != nil {
					fileName = strings.TrimSpace(fn.Get("name"))
					if fileName == "" {
						fileName = strings.TrimSpace(fn.Get("orgname"))
					}
				}
			}
		}
	}
	return senderUID, senderName, fileName
}

func (h *handler) handleStorage(w http.ResponseWriter, r *http.Request, _ *store.User) {
	cfg := h.ctrl.Config()
	stats, err := h.ctrl.Store().Stats()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	files, err := h.ctrl.Store().ListOfflineFiles()
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	users, _ := h.ctrl.Store().ListUsers()
	userNames := make(map[int64]string, len(users))
	for _, u := range users {
		name := u.DisplayName
		if name == "" {
			name = u.Username
		}
		userNames[u.ID] = name
	}
	fileDTOs := make([]offlineFileDTO, 0, len(files))
	for _, f := range files {
		senderUID, senderName, fileName := parseOfflineFileMeta(f, userNames)
		targetName := userNames[f.TargetUID]
		fileDTOs = append(fileDTOs, offlineFileDTO{
			ID:            f.OfferID,
			OfferID:       f.OfferID,
			FileName:      fileName,
			SenderUID:     senderUID,
			SenderName:    senderName,
			TargetUID:     f.TargetUID,
			TargetName:    targetName,
			RecipientName: targetName,
			Size:          f.Size,
			CreatedAt:     f.CreatedAt,
			ExpiresAt:     f.ExpiresAt,
		})
	}
	disk := measureDiskUsage(cfg)
	writeJSON(w, http.StatusOK, map[string]any{
		"disk":             disk,
		"tmpBytes":         disk.TmpBytes,
		"tmpFiles":         disk.TmpFiles,
		"offlineMessages":  stats.OfflineMessages,
		"offlineFiles":     fileDTOs,
		"offlineFileBytes": stats.OfflineFileBytes,
		"dataDir":          cfg.ResolveDataDir(),
	})
}

func (h *handler) handlePurgeOfflineFiles(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	var req struct {
		All bool `json:"all"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	deleted, err := h.ctrl.Store().PurgeOfflineFiles(req.All)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	srv := h.ctrl.Server()
	var freedBytes int64
	for _, f := range deleted {
		freedBytes += f.Size
		if f.Path != "" {
			_ = os.Remove(f.Path)
		}
		if srv != nil && f.OfferID != "" {
			srv.DeleteOfflineOffer(f.OfferID)
		}
	}
	h.audit(adminUser, "purge offline files count=%d bytes=%d all=%v", len(deleted), freedBytes, req.All)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"removed":    len(deleted),
		"freedBytes": freedBytes,
	})
}

func (h *handler) handleDeleteOfflineFile(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	id := strings.TrimSpace(r.PathValue("id"))
	if id == "" {
		writeError(w, http.StatusBadRequest, "offline file id is required")
		return
	}
	removed, found, err := h.ctrl.Store().DeleteOfflineFile(id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !found {
		writeError(w, http.StatusNotFound, "offline file not found")
		return
	}
	if removed.Path != "" {
		_ = os.Remove(removed.Path)
	}
	if srv := h.ctrl.Server(); srv != nil {
		srv.DeleteOfflineOffer(removed.OfferID)
	}
	h.audit(adminUser, "delete offline file id=%q bytes=%d", removed.OfferID, removed.Size)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"removed":    1,
		"freedBytes": removed.Size,
	})
}

func (h *handler) handleClearOfflineMessages(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	var req struct {
		UserID int64 `json:"userId"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	removed, err := h.ctrl.Store().ClearOfflineMessages(req.UserID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, err.Error())
		return
	}
	h.audit(adminUser, "clear offline messages userId=%d removed=%d", req.UserID, removed)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"removed": removed,
	})
}

// --- Config & TLS handlers ---

func (h *handler) handleGetConfig(w http.ResponseWriter, r *http.Request, _ *store.User) {
	cfg := h.ctrl.Config()
	writeJSON(w, http.StatusOK, map[string]any{
		"config":              cfg,
		"configPath":          h.ctrl.ConfigPath(),
		"dataDir":             cfg.ResolveDataDir(),
		"restartRequired":     h.ctrl.RestartRequired(),
		"fullRestartRequired": h.ctrl.FullRestartRequired(),
		"tls":                 h.ctrl.TLSInfo(),
	})
}

func (h *handler) handleUpdateConfig(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	var next config.Config
	if err := json.Unmarshal(raw, &next); err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	// Accept camelCase "adminTLS"/"noTLS"/"requireTLS" aliases alongside config.json keys.
	var alias struct {
		AdminTLS   *bool `json:"adminTLS"`
		AdminTls   *bool `json:"adminTls"`
		NoTLS      *bool `json:"noTLS"`
		NoTls      *bool `json:"noTls"`
		RequireTLS *bool `json:"requireTLS"`
		RequireTls *bool `json:"requireTls"`
	}
	if err := json.Unmarshal(raw, &alias); err == nil {
		if alias.AdminTls == nil && alias.AdminTLS != nil {
			next.AdminTLS = *alias.AdminTLS
		}
		if alias.NoTls == nil && alias.NoTLS != nil {
			next.NoTLS = *alias.NoTLS
		}
		if alias.RequireTls == nil && alias.RequireTLS != nil {
			next.RequireTLS = *alias.RequireTLS
		}
	}

	cur := h.ctrl.Config()
	if strings.TrimSpace(next.DataDir) == "" && cur.DataDir != "" {
		next.DataDir = cur.DataDir
	}
	if strings.TrimSpace(next.ServerVersion) == "" {
		next.ServerVersion = cur.ServerVersion
	}
	rr, err := h.ctrl.UpdateConfig(next)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	fr := h.ctrl.FullRestartRequired()
	h.audit(adminUser, "update config restartRequired=%v fullRestartRequired=%v", rr, fr)
	writeJSON(w, http.StatusOK, map[string]any{
		"config":              h.ctrl.Config(),
		"restartRequired":     rr,
		"fullRestartRequired": fr,
		"tls":                 h.ctrl.TLSInfo(),
	})
}

func (h *handler) handleRegenerateTLS(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	info, err := h.ctrl.RegenerateTLS()
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	h.audit(adminUser, "regenerate TLS certificate fingerprint=%q", info.Fingerprint)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":  true,
		"tls": info,
	})
}

// --- Release updater handlers ---

func (h *handler) handleGetUpdates(w http.ResponseWriter, r *http.Request, _ *store.User) {
	q := r.URL.Query()
	force := q.Get("force") == "1" || strings.EqualFold(q.Get("force"), "true")
	includePre := h.ctrl.Config().IncludePrereleases
	if raw := strings.TrimSpace(q.Get("prerelease")); raw != "" {
		includePre = raw == "1" || strings.EqualFold(raw, "true")
	}

	info := h.updater.Check(r.Context(), h.version, includePre, force)
	info.CanApply = h.applyUpdate != nil && info.DownloadURL != ""

	h.updateMu.Lock()
	if info.Error == "" && info.DownloadURL != "" && h.updater.IsAllowedDownloadURL(info.DownloadURL) {
		h.lastUpdateInfo = info
	}
	prog := h.updateProgress
	h.updateMu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{
		"info":     info,
		"progress": prog,
	})
}

func (h *handler) handleGetUpdateProgress(w http.ResponseWriter, _ *http.Request, _ *store.User) {
	h.updateMu.Lock()
	prog := h.updateProgress
	h.updateMu.Unlock()
	writeJSON(w, http.StatusOK, prog)
}

func (h *handler) handleApplyUpdate(w http.ResponseWriter, r *http.Request, adminUser *store.User) {
	if h.applyUpdate == nil {
		writeError(w, http.StatusBadRequest, "in-place updates are only available inside Outpost Server Manager")
		return
	}
	var req struct {
		DownloadURL string `json:"downloadUrl"`
	}
	if err := decodeOptionalJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	requestedURL := strings.TrimSpace(req.DownloadURL)

	h.updateMu.Lock()
	verifiedInfo := h.lastUpdateInfo
	h.updateMu.Unlock()

	if verifiedInfo.DownloadURL == "" {
		checked := h.updater.Check(r.Context(), h.version, h.ctrl.Config().IncludePrereleases, false)
		if checked.Error == "" && checked.DownloadURL != "" && h.updater.IsAllowedDownloadURL(checked.DownloadURL) {
			h.updateMu.Lock()
			h.lastUpdateInfo = checked
			verifiedInfo = checked
			h.updateMu.Unlock()
		}
	}

	dlURL := strings.TrimSpace(verifiedInfo.DownloadURL)
	if dlURL == "" || !h.updater.IsAllowedDownloadURL(dlURL) {
		writeError(w, http.StatusBadRequest, "no verified release download available; check for updates first")
		return
	}
	if requestedURL != "" && requestedURL != dlURL {
		writeError(w, http.StatusBadRequest, "downloadUrl does not match verified release")
		return
	}

	h.updateMu.Lock()
	if h.updateProgress.Active {
		prog := h.updateProgress
		h.updateMu.Unlock()
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":    "an update is already in progress",
			"progress": prog,
		})
		return
	}
	h.updateProgress = updater.Progress{Active: true, Stage: "downloading"}
	prog := h.updateProgress
	h.updateMu.Unlock()

	h.audit(adminUser, "apply update url=%q", dlURL)
	h.ctrl.Logf("info", "starting self-update from %s", dlURL)
	go func() {
		err := h.applyUpdate(context.Background(), dlURL, func(p updater.Progress) {
			h.updateMu.Lock()
			h.updateProgress = p
			h.updateMu.Unlock()
		})
		if err != nil {
			h.ctrl.Logf("error", "self-update failed: %v", err)
			h.updateMu.Lock()
			h.updateProgress = updater.Progress{
				Active: false,
				Stage:  "error",
				Error:  err.Error(),
			}
			h.updateMu.Unlock()
		}
	}()

	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok":       true,
		"progress": prog,
	})
}

// --- Disk usage & helpers ---

func measureDiskUsage(cfg config.Config) diskUsageDTO {
	dbBase := cfg.DBPath()
	var dbBytes int64
	for _, p := range []string{dbBase, dbBase + "-wal", dbBase + "-shm"} {
		if fi, err := os.Stat(p); err == nil && !fi.IsDir() {
			dbBytes += fi.Size()
		}
	}
	dataDir := cfg.ResolveDataDir()
	filesBytes, _ := dirStats(filepath.Join(dataDir, "files"))
	photosBytes, _ := dirStats(filepath.Join(dataDir, "photos"))
	tmpBytes, tmpFiles := dirStats(filepath.Join(dataDir, "tmp"))
	return diskUsageDTO{
		DBBytes:     dbBytes,
		FilesBytes:  filesBytes,
		PhotosBytes: photosBytes,
		TmpBytes:    tmpBytes,
		TmpFiles:    tmpFiles,
		TotalBytes:  dbBytes + filesBytes + photosBytes + tmpBytes,
	}
}

func dirStats(root string) (int64, int) {
	var total int64
	var count int
	_ = filepath.WalkDir(root, func(_ string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if fi, err := d.Info(); err == nil {
			total += fi.Size()
			count++
		}
		return nil
	})
	return total, count
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		return errors.New("invalid JSON request body")
	}
	return nil
}

func decodeOptionalJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	if r.Body == nil {
		return nil
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return nil
		}
		return errors.New("invalid JSON request body")
	}
	return nil
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func clientIP(r *http.Request) string {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr)); err == nil && host != "" {
		return host
	}
	return strings.TrimSpace(r.RemoteAddr)
}

// loginRateLimiter tracks per-IP failed login timestamps within a sliding window.
type loginRateLimiter struct {
	mu         sync.Mutex
	maxFails   int
	window     time.Duration
	maxEntries int
	lastPrune  time.Time
	failures   map[string][]time.Time
}

func newLoginRateLimiter(maxFails int, window time.Duration) *loginRateLimiter {
	return &loginRateLimiter{
		maxFails:   maxFails,
		window:     window,
		maxEntries: rateLimitMaxEntries,
		failures:   make(map[string][]time.Time),
	}
}

func (l *loginRateLimiter) pruneLocked(ip string, now time.Time) []time.Time {
	cutoff := now.Add(-l.window)
	list := l.failures[ip]
	kept := list[:0]
	for _, ts := range list {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(l.failures, ip)
		return nil
	}
	l.failures[ip] = kept
	return kept
}

func (l *loginRateLimiter) pruneAllLocked(now time.Time) {
	cutoff := now.Add(-l.window)
	for ip, list := range l.failures {
		kept := list[:0]
		for _, ts := range list {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(l.failures, ip)
		} else {
			l.failures[ip] = kept
		}
	}
	l.lastPrune = now
}

func (l *loginRateLimiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.window > 0 && len(l.failures) > 0 && now.Sub(l.lastPrune) >= l.window {
		l.pruneAllLocked(now)
	}
	return len(l.pruneLocked(ip, now)) < l.maxFails
}

func (l *loginRateLimiter) recordFailure(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	if l.window > 0 && len(l.failures) > 0 && now.Sub(l.lastPrune) >= l.window {
		l.pruneAllLocked(now)
	}
	kept := l.pruneLocked(ip, now)
	if _, exists := l.failures[ip]; !exists && l.maxEntries > 0 && len(l.failures) >= l.maxEntries {
		l.pruneAllLocked(now)
		if len(l.failures) >= l.maxEntries {
			var victim string
			var oldest time.Time
			for k, list := range l.failures {
				latest := list[len(list)-1]
				if victim == "" || latest.Before(oldest) {
					victim = k
					oldest = latest
				}
			}
			if victim != "" {
				delete(l.failures, victim)
			}
		}
	}
	if len(kept) >= l.maxFails {
		kept = kept[len(kept)-l.maxFails+1:]
	}
	l.failures[ip] = append(kept, now)
}

func (l *loginRateLimiter) reset(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.failures, ip)
}
