package admin_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/admin"
	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/server"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
	"github.com/angelolandingin-dev/outpost-server/internal/updater"
)

type testEnv struct {
	t            *testing.T
	dir          string
	st           *store.Store
	ctrl         *server.Controller
	handler      http.Handler
	desktopToken string
	cookies      []*http.Cookie
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.NoRelay = true

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	ctrl := server.NewController(cfgPath, cfg, st, nil)
	if err := ctrl.Start(); err != nil {
		_ = st.Close()
		t.Fatalf("ctrl.Start: %v", err)
	}
	token := "desktop-test-secret-token"
	h := admin.NewHandler(admin.Options{
		Version:      "0.4.0",
		Controller:   ctrl,
		DesktopToken: token,
	})
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ctrl.Stop(ctx)
		_ = st.Close()
	})
	return &testEnv{
		t:            t,
		dir:          dir,
		st:           st,
		ctrl:         ctrl,
		handler:      h,
		desktopToken: token,
	}
}

func (e *testEnv) doReq(method, path string, body any, headers map[string]string, useCookies bool) *httptest.ResponseRecorder {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			e.t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req := httptest.NewRequest(method, path, rdr)
	req.RemoteAddr = "127.0.0.1:54321"
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if useCookies {
		for _, c := range e.cookies {
			req.AddCookie(c)
		}
	}
	rr := httptest.NewRecorder()
	e.handler.ServeHTTP(rr, req)
	return rr
}

func (e *testEnv) api(method, path string, body any) *httptest.ResponseRecorder {
	return e.doReq(method, path, body, map[string]string{"X-Requested-With": "outpost-admin"}, true)
}

func decodeMap(t *testing.T, rr *httptest.ResponseRecorder) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(rr.Body.Bytes(), &m); err != nil {
		t.Fatalf("decode JSON (status=%d body=%q): %v", rr.Code, rr.Body.String(), err)
	}
	return m
}

func TestAuthSetupLoginCSRFDesktopAndRateLimit(t *testing.T) {
	env := newTestEnv(t)

	// Static UI serves index.html with security headers.
	uiResp := env.doReq("GET", "/", nil, nil, false)
	if uiResp.Code != http.StatusOK || !strings.Contains(uiResp.Body.String(), "Outpost Server") {
		t.Fatalf("GET / = %d, body len=%d", uiResp.Code, uiResp.Body.Len())
	}
	if uiResp.Header().Get("X-Content-Type-Options") != "nosniff" || uiResp.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("missing security headers: %+v", uiResp.Header())
	}

	// First-run: needsSetup=true even with desktop token.
	stResp := env.doReq("GET", "/api/auth/state", nil, map[string]string{"X-Outpost-Desktop-Token": env.desktopToken}, false)
	stData := decodeMap(t, stResp)
	if stData["needsSetup"] != true || stData["authenticated"] != false || stData["desktopMode"] != true {
		t.Fatalf("unexpected first-run desktop auth state: %+v", stData)
	}
	if stResp.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on API, got %q", stResp.Header().Get("Cache-Control"))
	}

	// CSRF guard rejects POST without X-Requested-With.
	noCSRF := env.doReq("POST", "/api/auth/setup", map[string]any{"username": "admin", "password": "pw"}, nil, false)
	if noCSRF.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without CSRF header, got %d", noCSRF.Code)
	}

	// Complete first-run setup.
	setupResp := env.api("POST", "/api/auth/setup", map[string]any{
		"username":    "admin",
		"displayName": "Root Admin",
		"password":    "admin-secret",
		"companyName": "Acme Chat",
		"groupName":   "Ops",
	})
	if setupResp.Code != http.StatusCreated {
		t.Fatalf("setup = %d (%s), want 201", setupResp.Code, setupResp.Body.String())
	}
	env.cookies = setupResp.Result().Cookies()
	if len(env.cookies) == 0 {
		t.Fatal("expected session cookie after setup")
	}

	// Duplicate setup rejected with 409.
	dupResp := env.api("POST", "/api/auth/setup", map[string]any{"username": "admin2", "password": "pw"})
	if dupResp.Code != http.StatusConflict {
		t.Fatalf("duplicate setup = %d, want 409", dupResp.Code)
	}

	// Authenticated state with cookie.
	authState := decodeMap(t, env.api("GET", "/api/auth/state", nil))
	if authState["needsSetup"] != false || authState["authenticated"] != true {
		t.Fatalf("expected authenticated state, got %+v", authState)
	}

	// Logout clears access.
	if out := env.api("POST", "/api/auth/logout", nil); out.Code != http.StatusOK {
		t.Fatalf("logout = %d", out.Code)
	}
	env.cookies = nil
	if unauth := env.api("GET", "/api/status", nil); unauth.Code != http.StatusUnauthorized {
		t.Fatalf("status after logout = %d, want 401", unauth.Code)
	}

	// Desktop token authenticates automatically once an admin exists.
	deskStatus := env.doReq("GET", "/api/status", nil, map[string]string{"X-Outpost-Desktop-Token": env.desktopToken}, false)
	if deskStatus.Code != http.StatusOK {
		t.Fatalf("desktop token status = %d (%s), want 200", deskStatus.Code, deskStatus.Body.String())
	}

	// Rate limiting: 10 failed logins from one IP -> 11th returns 429.
	for i := 0; i < 10; i++ {
		req := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"wrong"}`))
		req.RemoteAddr = "198.51.100.77:1234"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Requested-With", "outpost-admin")
		rr := httptest.NewRecorder()
		env.handler.ServeHTTP(rr, req)
		if rr.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d = %d, want 401", i+1, rr.Code)
		}
	}
	req11 := httptest.NewRequest("POST", "/api/auth/login", strings.NewReader(`{"username":"admin","password":"admin-secret"}`))
	req11.RemoteAddr = "198.51.100.77:1235"
	req11.Header.Set("Content-Type", "application/json")
	req11.Header.Set("X-Requested-With", "outpost-admin")
	rr11 := httptest.NewRecorder()
	env.handler.ServeHTTP(rr11, req11)
	if rr11.Code != http.StatusTooManyRequests {
		t.Fatalf("11th attempt = %d, want 429", rr11.Code)
	}

	// Valid login from a clean IP succeeds.
	loginResp := env.api("POST", "/api/auth/login", map[string]any{"username": "admin", "password": "admin-secret"})
	if loginResp.Code != http.StatusOK {
		t.Fatalf("login = %d (%s), want 200", loginResp.Code, loginResp.Body.String())
	}
	env.cookies = loginResp.Result().Cookies()
	if st := env.api("GET", "/api/status", nil); st.Code != http.StatusOK {
		t.Fatalf("status after login = %d, want 200", st.Code)
	}
}

func dialAndBindXMPP(t *testing.T, addr, user, pass, resource string) net.Conn {
	t.Helper()
	nc, err := net.DialTimeout("tcp", addr, 3*time.Second)
	if err != nil {
		t.Fatalf("dial XMPP: %v", err)
	}
	t.Cleanup(func() { _ = nc.Close() })
	br := bufio.NewReader(nc)
	readUntil := func(sub string) string {
		_ = nc.SetReadDeadline(time.Now().Add(5 * time.Second))
		var sb strings.Builder
		for {
			b, err := br.ReadByte()
			if err != nil {
				t.Fatalf("readUntil(%q) after %q: %v", sub, sb.String(), err)
			}
			sb.WriteByte(b)
			if strings.Contains(sb.String(), sub) {
				return sb.String()
			}
		}
	}
	send := func(s string) {
		if _, err := io.WriteString(nc, s); err != nil {
			t.Fatalf("send: %v", err)
		}
	}
	send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	readUntil("</stream:features>")
	authPayload := base64.StdEncoding.EncodeToString([]byte("\x00" + user + "\x00" + pass))
	send(fmt.Sprintf(`<auth xmlns='urn:ietf:params:xml:ns:xmpp-sasl' mechanism='PLAIN'>%s</auth>`, authPayload))
	readUntil("<success")
	send(`<stream:stream to='a' xmlns='jabber:client' xmlns:stream='http://etherx.jabber.org/streams' version='1.0'>`)
	readUntil("</stream:features>")
	send(fmt.Sprintf(`<iq type='set' id='b1'><bind xmlns='urn:ietf:params:xml:ns:xmpp-bind'><resource>%s</resource></bind></iq>`, resource))
	readUntil("</iq>")
	send(`<iq type='set' id='s1'><session xmlns='urn:ietf:params:xml:ns:xmpp-session'/></iq>`)
	readUntil("/>")
	send(`<presence/>`)
	return nc
}

func TestUsersRoomsSessionsStorageConfigAndLifecycle(t *testing.T) {
	env := newTestEnv(t)

	// Setup admin & authenticate.
	setupResp := env.api("POST", "/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "admin-secret",
	})
	if setupResp.Code != http.StatusCreated {
		t.Fatalf("setup = %d", setupResp.Code)
	}
	env.cookies = setupResp.Result().Cookies()

	// Create regular user bob.
	createBob := env.api("POST", "/api/users", map[string]any{
		"username":    "bob",
		"displayName": "Bob Jones",
		"password":    "bob-pass",
		"groupName":   "Engineering",
		"role":        "",
		"email":       "bob@example.com",
	})
	if createBob.Code != http.StatusCreated {
		t.Fatalf("create bob = %d (%s)", createBob.Code, createBob.Body.String())
	}
	bobID := int64(decodeMap(t, createBob)["user"].(map[string]any)["id"].(float64))

	// Last-admin protection on admin (id=1).
	if r := env.api("PUT", "/api/users/1", map[string]any{"displayName": "Admin", "role": "", "isActive": true}); r.Code != http.StatusConflict {
		t.Fatalf("demoting last admin = %d, want 409", r.Code)
	}
	if r := env.api("DELETE", "/api/users/1", nil); r.Code != http.StatusConflict {
		t.Fatalf("deleting last admin = %d, want 409", r.Code)
	}

	// Edit bob & reset password.
	if r := env.api("PUT", fmt.Sprintf("/api/users/%d", bobID), map[string]any{
		"displayName": "Robert Jones",
		"groupName":   "Platform",
		"role":        "M",
		"isActive":    true,
	}); r.Code != http.StatusOK {
		t.Fatalf("update bob = %d (%s)", r.Code, r.Body.String())
	}
	if r := env.api("POST", fmt.Sprintf("/api/users/%d/password", bobID), map[string]any{"password": "bob-pass-2"}); r.Code != http.StatusOK {
		t.Fatalf("reset password = %d", r.Code)
	}

	// Rooms CRUD with URL-encoded general%40conference.a key.
	createRoom := env.api("POST", "/api/rooms", map[string]any{
		"key":        "general@conference.a",
		"name":       "General",
		"ownerId":    1,
		"adminOnly":  false,
		"allowLeave": true,
		"members":    []map[string]any{{"userId": bobID, "role": "M"}},
	})
	if createRoom.Code != http.StatusCreated {
		t.Fatalf("create room = %d (%s)", createRoom.Code, createRoom.Body.String())
	}
	getRoom := env.api("GET", "/api/rooms/general%40conference.a", nil)
	if getRoom.Code != http.StatusOK {
		t.Fatalf("GET encoded room = %d (%s)", getRoom.Code, getRoom.Body.String())
	}
	roomData := decodeMap(t, getRoom)
	if len(roomData["members"].([]any)) != 2 {
		t.Fatalf("expected 2 room members, got %+v", roomData["members"])
	}
	putRoom := env.api("PUT", "/api/rooms/general%40conference.a", map[string]any{
		"name":       "General Chat",
		"pinMessage": "Welcome",
		"adminOnly":  true,
		"allowLeave": false,
		"members":    []map[string]any{{"userId": 1, "role": "O"}, {"userId": bobID, "role": "A"}},
	})
	if putRoom.Code != http.StatusOK {
		t.Fatalf("PUT room = %d (%s)", putRoom.Code, putRoom.Body.String())
	}
	delRoom := env.api("DELETE", "/api/rooms/general%40conference.a", nil)
	if delRoom.Code != http.StatusOK {
		t.Fatalf("DELETE room = %d (%s)", delRoom.Code, delRoom.Body.String())
	}

	// Live XMPP sessions: connect bob with updated password, list, disconnect.
	c1 := dialAndBindXMPP(t, env.ctrl.ListenAddr(), "bob", "bob-pass-2", "client1")
	c2 := dialAndBindXMPP(t, env.ctrl.ListenAddr(), "bob", "bob-pass-2", "client2")
	_ = c1
	_ = c2

	sessResp := decodeMap(t, env.api("GET", "/api/sessions", nil))
	sessions := sessResp["sessions"].([]any)
	if len(sessions) != 2 {
		t.Fatalf("GET /api/sessions len = %d, want 2", len(sessions))
	}
	sid0 := sessions[0].(map[string]any)["sessionId"].(string)
	if r := env.api("DELETE", "/api/sessions/"+sid0, nil); r.Code != http.StatusOK {
		t.Fatalf("DELETE session = %d", r.Code)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		sr := decodeMap(t, env.api("GET", "/api/sessions", nil))
		if len(sr["sessions"].([]any)) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	kickResp := env.api("POST", fmt.Sprintf("/api/users/%d/kick", bobID), nil)
	if kickResp.Code != http.StatusOK {
		t.Fatalf("kick user = %d", kickResp.Code)
	}
	if got := decodeMap(t, kickResp)["disconnected"].(float64); got != 1 {
		t.Fatalf("disconnected = %v, want 1", got)
	}

	// Storage stats, purge offline files, clear offline messages.
	if err := env.st.QueueOffline(bobID, "1@a", "<message>hi</message>"); err != nil {
		t.Fatalf("QueueOffline: %v", err)
	}
	offPath := filepath.Join(env.dir, "files", "test.bin")
	_ = os.MkdirAll(filepath.Dir(offPath), 0o700)
	_ = os.WriteFile(offPath, []byte("hello world"), 0o600)
	if err := env.st.QueueOfflineFile(bobID, "1@a", "<iq id='o1'/>", store.OfflineFile{
		OfferID:   "o1",
		TargetUID: bobID,
		Path:      offPath,
		Size:      11,
		Hash:      "abc",
		SID:       "sid1",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		ExpiresAt: time.Now().UTC().Add(time.Hour).Format(time.RFC3339),
	}); err != nil {
		t.Fatalf("QueueOfflineFile: %v", err)
	}
	stor := decodeMap(t, env.api("GET", "/api/storage", nil))
	if len(stor["offlineFiles"].([]any)) != 1 {
		t.Fatalf("expected 1 offline file, got %+v", stor["offlineFiles"])
	}
	clearMsgs := decodeMap(t, env.api("POST", "/api/storage/clear-offline-messages", map[string]any{"userId": 0}))
	if clearMsgs["removed"].(float64) != 1 {
		t.Fatalf("clear offline messages = %+v", clearMsgs)
	}
	purge := decodeMap(t, env.api("POST", "/api/storage/purge-offline-files", map[string]any{"all": true}))
	if purge["removed"].(float64) != 1 || purge["freedBytes"].(float64) != 11 {
		t.Fatalf("purge offline files = %+v", purge)
	}
	if _, err := os.Stat(offPath); !os.IsNotExist(err) {
		t.Fatalf("expected offline file removed from disk, stat err=%v", err)
	}

	// Delete bob cleanly.
	if r := env.api("DELETE", fmt.Sprintf("/api/users/%d", bobID), nil); r.Code != http.StatusOK {
		t.Fatalf("DELETE bob = %d (%s)", r.Code, r.Body.String())
	}

	// Config update -> includePrereleases does not require restart, companyName/publicHost does.
	cfgData := decodeMap(t, env.api("GET", "/api/config", nil))
	cfgObj := cfgData["config"].(map[string]any)
	fpBefore := cfgData["tls"].(map[string]any)["fingerprint"].(string)
	cfgObj["includePrereleases"] = true
	putLive := env.api("PUT", "/api/config", cfgObj)
	if putLive.Code != http.StatusOK {
		t.Fatalf("PUT /api/config (live) = %d (%s)", putLive.Code, putLive.Body.String())
	}
	if decodeMap(t, putLive)["restartRequired"] != false {
		t.Fatal("expected includePrereleases-only update to keep restartRequired=false")
	}

	cfgObj["companyName"] = "Updated Corp"
	cfgObj["publicHost"] = "outpost.local"
	putCfg := env.api("PUT", "/api/config", cfgObj)
	if putCfg.Code != http.StatusOK {
		t.Fatalf("PUT /api/config = %d (%s)", putCfg.Code, putCfg.Body.String())
	}
	if decodeMap(t, putCfg)["restartRequired"] != true {
		t.Fatal("expected restartRequired=true")
	}

	restartResp := env.api("POST", "/api/server/restart", nil)
	if restartResp.Code != http.StatusOK {
		t.Fatalf("restart = %d (%s)", restartResp.Code, restartResp.Body.String())
	}
	restartData := decodeMap(t, restartResp)
	if restartData["running"] != true || restartData["restartRequired"] != false {
		t.Fatalf("unexpected restart status: %+v", restartData)
	}

	stopResp := env.api("POST", "/api/server/stop", nil)
	if stopResp.Code != http.StatusOK || decodeMap(t, stopResp)["running"] != false {
		t.Fatalf("stop = %d (%s)", stopResp.Code, stopResp.Body.String())
	}
	// Status and logs remain accessible while XMPP server is stopped.
	if r := env.api("GET", "/api/status", nil); r.Code != http.StatusOK {
		t.Fatalf("status while stopped = %d", r.Code)
	}
	if r := env.api("GET", "/api/logs", nil); r.Code != http.StatusOK {
		t.Fatalf("logs while stopped = %d", r.Code)
	}

	startResp := env.api("POST", "/api/server/start", nil)
	if startResp.Code != http.StatusOK || decodeMap(t, startResp)["running"] != true {
		t.Fatalf("start = %d (%s)", startResp.Code, startResp.Body.String())
	}

	regenResp := env.api("POST", "/api/tls/regenerate", nil)
	if regenResp.Code != http.StatusOK {
		t.Fatalf("tls regenerate = %d (%s)", regenResp.Code, regenResp.Body.String())
	}
	fpAfter := decodeMap(t, regenResp)["tls"].(map[string]any)["fingerprint"].(string)
	if fpAfter == "" || fpAfter == fpBefore {
		t.Fatalf("TLS fingerprint did not change: before=%q after=%q", fpBefore, fpAfter)
	}
}

func TestUpdatesCheckAndApplyEndpoints(t *testing.T) {
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"tag_name": "v0.4.2",
			"body":     "## New\n- Test release",
			"html_url": "https://github.com/angelolandingin-dev/outpost-server/releases/tag/v0.4.2",
			"assets": []map[string]any{
				{
					"name":                 updater.ManagerAssetName,
					"size":                 12345,
					"browser_download_url": "https://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/" + updater.ManagerAssetName,
				},
			},
		})
	}))
	defer apiSrv.Close()

	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.NoRelay = true

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	ctrl := server.NewController(cfgPath, cfg, st, nil)
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = ctrl.Stop(ctx)
		_ = st.Close()
	})
	if _, err := st.CreateUser(store.User{Username: "admin", DisplayName: "Admin", Role: "A", IsActive: true}, "pw"); err != nil {
		t.Fatal(err)
	}

	upd := updater.NewClient()
	upd.APIBaseURL = apiSrv.URL
	upd.HTTPClient = apiSrv.Client()

	applied := make(chan string, 1)
	token := "upd-desktop-token"
	h := admin.NewHandler(admin.Options{
		Version:      "0.4.1",
		Controller:   ctrl,
		DesktopToken: token,
		Updater:      upd,
		ApplyUpdate: func(_ context.Context, dlURL string, onProgress func(updater.Progress)) error {
			onProgress(updater.Progress{Active: true, Stage: "downloading", Percent: 50})
			onProgress(updater.Progress{Active: false, Stage: "restarting", Percent: 100})
			applied <- dlURL
			return nil
		},
	})

	req := httptest.NewRequest("GET", "/api/updates?force=1", nil)
	req.Header.Set("X-Outpost-Desktop-Token", token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/updates = %d (%s)", rec.Code, rec.Body.String())
	}
	got := decodeMap(t, rec)
	info := got["info"].(map[string]any)
	if info["hasUpdate"] != true || info["canApply"] != true || info["latestVersion"] != "0.4.2" {
		t.Fatalf("unexpected update info: %+v", info)
	}

	// Reject untrusted/mismatched client-supplied downloadUrl.
	badBody, _ := json.Marshal(map[string]string{"downloadUrl": "https://evil.example/payload.exe"})
	badReq := httptest.NewRequest("POST", "/api/updates/apply", bytes.NewReader(badBody))
	badReq.Header.Set("X-Outpost-Desktop-Token", token)
	badReq.Header.Set("Content-Type", "application/json")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("POST /api/updates/apply untrusted url = %d, want 400", badRec.Code)
	}

	// Empty body still applies the backend's verified release download URL.
	emptyReq := httptest.NewRequest("POST", "/api/updates/apply", nil)
	emptyReq.Header.Set("X-Outpost-Desktop-Token", token)
	emptyRec := httptest.NewRecorder()
	h.ServeHTTP(emptyRec, emptyReq)
	if emptyRec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/updates/apply empty body = %d (%s), want 202", emptyRec.Code, emptyRec.Body.String())
	}

	select {
	case dl := <-applied:
		if dl != info["downloadUrl"].(string) {
			t.Fatalf("unexpected download url: got %q, want %q", dl, info["downloadUrl"])
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ApplyUpdate callback")
	}
}

func TestAdminSecurityCSPHTTPSConditionalSecureCookieAndSessionRevocation(t *testing.T) {
	env := newTestEnv(t)

	// CSP and security headers on UI and API responses.
	uiResp := env.doReq("GET", "/", nil, nil, false)
	csp := uiResp.Header().Get("Content-Security-Policy")
	if !strings.Contains(csp, "default-src 'self'") || !strings.Contains(csp, "script-src 'self'") {
		t.Fatalf("unexpected CSP header: %q", csp)
	}

	// Setup rejects < 8-char password.
	shortSetup := env.api("POST", "/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "short",
	})
	if shortSetup.Code != http.StatusBadRequest {
		t.Fatalf("short setup password = %d, want 400", shortSetup.Code)
	}

	// Concurrent setup requests are serialized: exactly one succeeds (201), rest 409.
	const workers = 6
	codes := make([]int, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			rr := env.doReq("POST", "/api/auth/setup", map[string]any{
				"username": fmt.Sprintf("admin%d", idx),
				"password": "strong-password-123",
			}, map[string]string{"X-Requested-With": "outpost-admin"}, false)
			codes[idx] = rr.Code
		}(i)
	}
	wg.Wait()
	createdCount, conflictCount := 0, 0
	for _, c := range codes {
		if c == http.StatusCreated {
			createdCount++
		} else if c == http.StatusConflict {
			conflictCount++
		}
	}
	if createdCount != 1 || conflictCount != workers-1 {
		t.Fatalf("concurrent setup codes = %v, want 1x201 and %dx409", codes, workers-1)
	}

	adminUser, err := env.st.FirstActiveAdmin()
	if err != nil || adminUser == nil {
		t.Fatalf("FirstActiveAdmin: %v", err)
	}

	// Plain HTTP login sets Secure=false so loopback HTTP works.
	loginHTTP := env.api("POST", "/api/auth/login", map[string]any{
		"username": adminUser.Username,
		"password": "strong-password-123",
	})
	if loginHTTP.Code != http.StatusOK {
		t.Fatalf("HTTP login = %d (%s)", loginHTTP.Code, loginHTTP.Body.String())
	}
	httpCookies := loginHTTP.Result().Cookies()
	if len(httpCookies) == 0 || httpCookies[0].Secure {
		t.Fatalf("expected non-Secure cookie over plain HTTP: %+v", httpCookies)
	}

	// Server-side revocation on logout: replaying the old cookie must return 401.
	env.cookies = httpCookies
	if r := env.api("GET", "/api/status", nil); r.Code != http.StatusOK {
		t.Fatalf("status before logout = %d", r.Code)
	}
	if r := env.api("POST", "/api/auth/logout", nil); r.Code != http.StatusOK {
		t.Fatalf("logout = %d", r.Code)
	}
	// Replay the SAME old cookie after logout.
	if r := env.api("GET", "/api/status", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("replayed cookie after logout = %d, want 401", r.Code)
	}

	// Server-side revocation on password reset (and min 8-char password enforcement).
	login2 := env.api("POST", "/api/auth/login", map[string]any{
		"username": adminUser.Username,
		"password": "strong-password-123",
	})
	if login2.Code != http.StatusOK {
		t.Fatalf("re-login = %d", login2.Code)
	}
	env.cookies = login2.Result().Cookies()
	if r := env.api("POST", fmt.Sprintf("/api/users/%d/password", adminUser.ID), map[string]any{"password": "1234567"}); r.Code != http.StatusBadRequest {
		t.Fatalf("short reset password = %d, want 400", r.Code)
	}
	if r := env.api("POST", fmt.Sprintf("/api/users/%d/password", adminUser.ID), map[string]any{"password": "new-strong-password"}); r.Code != http.StatusOK {
		t.Fatalf("reset password = %d (%s)", r.Code, r.Body.String())
	}
	// Old cookie is immediately invalidated after password reset.
	if r := env.api("GET", "/api/status", nil); r.Code != http.StatusUnauthorized {
		t.Fatalf("cookie after password reset = %d, want 401", r.Code)
	}

	// Server-side revocation on user disable (survives re-enable).
	login3 := env.api("POST", "/api/auth/login", map[string]any{
		"username": adminUser.Username,
		"password": "new-strong-password",
	})
	env.cookies = login3.Result().Cookies()
	createAdmin2 := env.api("POST", "/api/users", map[string]any{
		"username": "second-admin",
		"password": "admin2-password",
		"role":     "A",
	})
	if createAdmin2.Code != http.StatusCreated {
		t.Fatalf("create second-admin = %d (%s)", createAdmin2.Code, createAdmin2.Body.String())
	}
	admin2ID := int64(decodeMap(t, createAdmin2)["user"].(map[string]any)["id"].(float64))
	loginAdmin2 := env.doReq("POST", "/api/auth/login", map[string]any{
		"username": "second-admin",
		"password": "admin2-password",
	}, map[string]string{"X-Requested-With": "outpost-admin"}, false)
	if loginAdmin2.Code != http.StatusOK {
		t.Fatalf("login admin2 = %d", loginAdmin2.Code)
	}
	admin2Cookies := loginAdmin2.Result().Cookies()

	// Disable admin2, then re-enable admin2.
	if r := env.api("PUT", fmt.Sprintf("/api/users/%d", admin2ID), map[string]any{
		"displayName": "Admin 2",
		"role":        "A",
		"isActive":    false,
	}); r.Code != http.StatusOK {
		t.Fatalf("disable admin2 = %d", r.Code)
	}
	if r := env.api("PUT", fmt.Sprintf("/api/users/%d", admin2ID), map[string]any{
		"displayName": "Admin 2",
		"role":        "A",
		"isActive":    true,
	}); r.Code != http.StatusOK {
		t.Fatalf("re-enable admin2 = %d", r.Code)
	}
	// Old admin2 cookie remains revoked even after re-enable.
	reqCheck := httptest.NewRequest("GET", "/api/status", nil)
	for _, ck := range admin2Cookies {
		reqCheck.AddCookie(ck)
	}
	recCheck := httptest.NewRecorder()
	env.handler.ServeHTTP(recCheck, reqCheck)
	if recCheck.Code != http.StatusUnauthorized {
		t.Fatalf("admin2 old cookie after disable+reenable = %d, want 401", recCheck.Code)
	}

	// Admin HTTPS server: verifies timeouts, TLS handshake, and Secure=true cookie.
	tlsCfg, err := env.ctrl.TLSConfig()
	if err != nil || tlsCfg == nil {
		t.Fatalf("ctrl.TLSConfig: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ln, srv, err := admin.StartHTTPServerWithTLS(ctx, "127.0.0.1:0", env.handler, tlsCfg)
	if err != nil {
		t.Fatalf("StartHTTPServerWithTLS: %v", err)
	}
	defer func() { _ = srv.Close() }()
	if srv.ReadHeaderTimeout <= 0 || srv.ReadTimeout <= 0 || srv.WriteTimeout <= 0 || srv.IdleTimeout <= 0 {
		t.Fatalf("expected all HTTP server timeouts set, got %+v", srv)
	}

	httpsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		},
	}
	loginBody, _ := json.Marshal(map[string]any{
		"username": adminUser.Username,
		"password": "new-strong-password",
	})
	httpsReq, err := http.NewRequest("POST", "https://"+ln.Addr().String()+"/api/auth/login", bytes.NewReader(loginBody))
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	httpsReq.Header.Set("Content-Type", "application/json")
	httpsReq.Header.Set("X-Requested-With", "outpost-admin")
	httpsResp, err := httpsClient.Do(httpsReq)
	if err != nil {
		t.Fatalf("HTTPS login request: %v", err)
	}
	defer httpsResp.Body.Close()
	if httpsResp.StatusCode != http.StatusOK {
		t.Fatalf("HTTPS login status = %d", httpsResp.StatusCode)
	}
	tlsCookies := httpsResp.Cookies()
	if len(tlsCookies) == 0 || !tlsCookies[0].Secure {
		t.Fatalf("expected Secure=true cookie over HTTPS: %+v", tlsCookies)
	}
}

func TestAdminSetupConcurrencyAndPasswordMinLength(t *testing.T) {
	env := newTestEnv(t)

	// Password shorter than 8 characters is rejected.
	shortResp := env.api("POST", "/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "short",
	})
	if shortResp.Code != http.StatusBadRequest {
		t.Fatalf("short setup password status = %d, want 400", shortResp.Code)
	}
	if csp := shortResp.Header().Get("Content-Security-Policy"); csp == "" {
		t.Fatal("missing Content-Security-Policy header on admin response")
	}

	// Concurrent setup requests: exactly one succeeds (201), others get 409 Conflict.
	const workers = 5
	codes := make(chan int, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			r := env.api("POST", "/api/auth/setup", map[string]any{
				"username": fmt.Sprintf("admin%d", idx),
				"password": "strong-password-123",
			})
			codes <- r.Code
		}(i)
	}
	wg.Wait()
	close(codes)

	created := 0
	conflicts := 0
	for code := range codes {
		switch code {
		case http.StatusCreated:
			created++
		case http.StatusConflict:
			conflicts++
		default:
			t.Fatalf("unexpected concurrent setup status %d", code)
		}
	}
	if created != 1 || conflicts != workers-1 {
		t.Fatalf("concurrent setup results: created=%d conflicts=%d, want 1 and %d", created, conflicts, workers-1)
	}
}

func TestAdminLiveSessionInvalidationStorageRoomValidationAndAudit(t *testing.T) {
	env := newTestEnv(t)

	setupResp := env.api("POST", "/api/auth/setup", map[string]any{
		"username": "admin",
		"password": "admin-password-123",
	})
	if setupResp.Code != http.StatusCreated {
		t.Fatalf("setup = %d", setupResp.Code)
	}
	env.cookies = setupResp.Result().Cookies()

	// Create two users: bob (admin) and carol (regular, will be disabled).
	bobResp := env.api("POST", "/api/users", map[string]any{
		"username":    "bob",
		"displayName": "Bob",
		"password":    "bob-password-123",
		"role":        "A",
	})
	if bobResp.Code != http.StatusCreated {
		t.Fatalf("create bob = %d (%s)", bobResp.Code, bobResp.Body.String())
	}
	bobID := int64(decodeMap(t, bobResp)["user"].(map[string]any)["id"].(float64))

	carolResp := env.api("POST", "/api/users", map[string]any{
		"username":    "carol",
		"displayName": "Carol",
		"password":    "carol-pass-123",
		"role":        "",
	})
	if carolResp.Code != http.StatusCreated {
		t.Fatalf("create carol = %d", carolResp.Code)
	}
	carolID := int64(decodeMap(t, carolResp)["user"].(map[string]any)["id"].(float64))

	// Connect Bob over XMPP, then demote Bob via PUT /api/users/{id} and verify live snapshot updates,
	// then reset Bob's password and verify his live XMPP session is disconnected.
	bobConn := dialAndBindXMPP(t, env.ctrl.ListenAddr(), "bob", "bob-password-123", "desk")
	defer bobConn.Close()

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(env.ctrl.Server().ListSessions()) == 1 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}

	demoteResp := env.api("PUT", fmt.Sprintf("/api/users/%d", bobID), map[string]any{
		"displayName": "Bob Demoted",
		"role":        "",
		"isActive":    true,
	})
	if demoteResp.Code != http.StatusOK {
		t.Fatalf("demote bob = %d (%s)", demoteResp.Code, demoteResp.Body.String())
	}
	sessList := env.ctrl.Server().ListSessions()
	if len(sessList) != 1 || sessList[0].DisplayName != "Bob Demoted" {
		t.Fatalf("expected refreshed live session display name, got %+v", sessList)
	}

	pwResp := env.api("POST", fmt.Sprintf("/api/users/%d/password", bobID), map[string]any{
		"password": "bob-new-password-456",
	})
	if pwResp.Code != http.StatusOK {
		t.Fatalf("reset password = %d (%s)", pwResp.Code, pwResp.Body.String())
	}
	deadline = time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(env.ctrl.Server().ListSessions()) == 0 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got := len(env.ctrl.Server().ListSessions()); got != 0 {
		t.Fatalf("live XMPP session survived password reset: %d active", got)
	}

	// Disable Carol so we can test room validation rejecting disabled users.
	if r := env.api("PUT", fmt.Sprintf("/api/users/%d", carolID), map[string]any{
		"displayName": "Carol",
		"role":        "",
		"isActive":    false,
	}); r.Code != http.StatusOK {
		t.Fatalf("disable carol = %d", r.Code)
	}

	// Create room, then test room update guards (disabled user, 0 members, 0 owners) and unarchive.
	if r := env.api("POST", "/api/rooms", map[string]any{
		"key":     "ops@conference.a",
		"name":    "Ops",
		"ownerId": 1,
		"members": []map[string]any{{"userId": bobID, "role": "M"}},
	}); r.Code != http.StatusCreated {
		t.Fatalf("create ops room = %d (%s)", r.Code, r.Body.String())
	}
	if r := env.api("PUT", "/api/rooms/ops%40conference.a", map[string]any{
		"name":    "Ops",
		"members": []map[string]any{{"userId": 1, "role": "O"}, {"userId": carolID, "role": "M"}},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("disabled room member status = %d, want 400", r.Code)
	}
	if r := env.api("PUT", "/api/rooms/ops%40conference.a", map[string]any{
		"name":    "Ops",
		"members": []map[string]any{},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("0-member room status = %d, want 400", r.Code)
	}
	if r := env.api("PUT", "/api/rooms/ops%40conference.a", map[string]any{
		"name":    "Ops",
		"members": []map[string]any{{"userId": bobID, "role": "M"}},
	}); r.Code != http.StatusBadRequest {
		t.Fatalf("0-owner room status = %d, want 400", r.Code)
	}
	if r := env.api("DELETE", "/api/rooms/ops%40conference.a", nil); r.Code != http.StatusOK {
		t.Fatalf("archive room = %d", r.Code)
	}
	unarchResp := env.api("POST", "/api/rooms/ops%40conference.a/unarchive", nil)
	if unarchResp.Code != http.StatusOK {
		t.Fatalf("unarchive room = %d (%s)", unarchResp.Code, unarchResp.Body.String())
	}
	if rm := decodeMap(t, unarchResp)["room"].(map[string]any); rm["isActive"] != true {
		t.Fatalf("unarchived room not active: %+v", rm)
	}

	// Storage: tmpBytes/tmpFiles, offline file metadata, expired-only purge, per-file delete, per-user offline message clear.
	tmpDir := filepath.Join(env.dir, "tmp")
	_ = os.MkdirAll(tmpDir, 0o700)
	_ = os.WriteFile(filepath.Join(tmpDir, "photos-1.zip"), []byte("123456"), 0o600)

	filesDir := filepath.Join(env.dir, "files")
	_ = os.MkdirAll(filesDir, 0o700)
	expPath := filepath.Join(filesDir, "exp.bin")
	livePath := filepath.Join(filesDir, "live.bin")
	_ = os.WriteFile(expPath, []byte("expired"), 0o600)
	_ = os.WriteFile(livePath, []byte("live-payload"), 0o600)

	siStanza := `<iq id='o_live' type='set' from='1@a' to='2@a'><si xmlns='http://jabber.org/protocol/si' id='s2'><file xmlns='http://jabber.org/protocol/si/profile/file-transfer' name='report.pdf' size='12'/></si></iq>`
	_ = env.st.QueueOfflineFile(bobID, "1@a", `<iq id='o_exp'/>`, store.OfflineFile{
		OfferID:   "o_exp",
		TargetUID: bobID,
		Path:      expPath,
		Size:      7,
		Hash:      "h1",
		SID:       "s1",
		CreatedAt: time.Now().UTC().Add(-48 * time.Hour).Format(time.RFC3339),
		ExpiresAt: time.Now().UTC().Add(-1 * time.Hour).Format(time.RFC3339),
	})
	_ = env.st.QueueOfflineFile(bobID, "1@a", siStanza, store.OfflineFile{
		OfferID:   "o_live",
		TargetUID: bobID,
		Path:      livePath,
		Size:      12,
		Hash:      "h2",
		SID:       "s2",
		CreatedAt: time.Now().UTC().Format(time.RFC3339),
		ExpiresAt: time.Now().UTC().Add(24 * time.Hour).Format(time.RFC3339),
	})

	stor := decodeMap(t, env.api("GET", "/api/storage", nil))
	if stor["tmpBytes"].(float64) != 6 || stor["tmpFiles"].(float64) != 1 {
		t.Fatalf("unexpected tmp stats: tmpBytes=%v tmpFiles=%v", stor["tmpBytes"], stor["tmpFiles"])
	}
	offList := stor["offlineFiles"].([]any)
	foundReport := false
	for _, raw := range offList {
		m := raw.(map[string]any)
		if m["id"] == "o_live" {
			if m["fileName"] != "report.pdf" || m["senderName"] != "admin" || m["recipientName"] != "Bob Demoted" {
				t.Fatalf("unexpected offline file metadata: %+v", m)
			}
			foundReport = true
		}
	}
	if !foundReport {
		t.Fatalf("o_live not found in GET /api/storage: %+v", offList)
	}

	// Purge expired only (all: false) removes o_exp and leaves o_live intact.
	purgeExp := decodeMap(t, env.api("POST", "/api/storage/purge-offline-files", map[string]any{"all": false}))
	if purgeExp["removed"].(float64) != 1 {
		t.Fatalf("purge expired removed = %v, want 1", purgeExp["removed"])
	}
	if _, err := os.Stat(expPath); !os.IsNotExist(err) {
		t.Fatal("expired file not deleted from disk")
	}
	if _, err := os.Stat(livePath); err != nil {
		t.Fatal("live file should not have been deleted by expired-only purge")
	}

	// Per-file delete removes o_live.
	delOne := env.api("DELETE", "/api/storage/offline-files/o_live", nil)
	if delOne.Code != http.StatusOK {
		t.Fatalf("DELETE offline file = %d (%s)", delOne.Code, delOne.Body.String())
	}
	if _, err := os.Stat(livePath); !os.IsNotExist(err) {
		t.Fatal("per-file delete did not remove file from disk")
	}

	// Per-user clear-offline-messages endpoint.
	_ = env.st.QueueOffline(bobID, "1@a", "<message>queued</message>")
	clrUser := env.api("POST", fmt.Sprintf("/api/users/%d/clear-offline-messages", bobID), nil)
	if clrUser.Code != http.StatusOK || decodeMap(t, clrUser)["removed"].(float64) != 1 {
		t.Fatalf("clear user offline messages = %d (%s)", clrUser.Code, clrUser.Body.String())
	}

	// Delete user removes user photo file from disk.
	userPhotoPath := filepath.Join(env.dir, "photos", "users", fmt.Sprintf("%d.jpg", carolID))
	_ = os.MkdirAll(filepath.Dir(userPhotoPath), 0o700)
	_ = os.WriteFile(userPhotoPath, []byte{0xFF, 0xD8, 0xFF}, 0o600)
	if r := env.api("DELETE", fmt.Sprintf("/api/users/%d", carolID), nil); r.Code != http.StatusOK {
		t.Fatalf("DELETE carol = %d", r.Code)
	}
	if _, err := os.Stat(userPhotoPath); !os.IsNotExist(err) {
		t.Fatal("DELETE user did not remove user photo file from disk")
	}

	// Verify GET /api/status has fullRestartRequired + admin fields, and GET /api/logs has audit entries.
	status := decodeMap(t, env.api("GET", "/api/status", nil))
	if _, ok := status["fullRestartRequired"]; !ok {
		t.Fatalf("GET /api/status missing fullRestartRequired: %+v", status)
	}
	if _, ok := status["adminTLS"]; !ok {
		t.Fatalf("GET /api/status missing adminTLS: %+v", status)
	}
	logsResp := decodeMap(t, env.api("GET", "/api/logs", nil))
	auditCount := 0
	for _, raw := range logsResp["lines"].([]any) {
		entry := raw.(map[string]any)
		if entry["level"] == "audit" && strings.Contains(entry["message"].(string), "[audit]") {
			auditCount++
		}
	}
	if auditCount < 5 {
		t.Fatalf("expected >= 5 audit log entries, got %d", auditCount)
	}
}
