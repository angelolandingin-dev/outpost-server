package admin_test

import (
	"bufio"
	"bytes"
	"context"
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
		"password": "secret",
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

	// Config update -> live companyName does not require restart, listener/host change does.
	cfgData := decodeMap(t, env.api("GET", "/api/config", nil))
	cfgObj := cfgData["config"].(map[string]any)
	fpBefore := cfgData["tls"].(map[string]any)["fingerprint"].(string)
	cfgObj["companyName"] = "Updated Corp"
	putLive := env.api("PUT", "/api/config", cfgObj)
	if putLive.Code != http.StatusOK {
		t.Fatalf("PUT /api/config (live) = %d (%s)", putLive.Code, putLive.Body.String())
	}
	if decodeMap(t, putLive)["restartRequired"] != false {
		t.Fatal("expected companyName-only update to keep restartRequired=false")
	}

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

	body, _ := json.Marshal(map[string]string{"downloadUrl": info["downloadUrl"].(string)})
	applyReq := httptest.NewRequest("POST", "/api/updates/apply", bytes.NewReader(body))
	applyReq.Header.Set("X-Outpost-Desktop-Token", token)
	applyReq.Header.Set("Content-Type", "application/json")
	applyRec := httptest.NewRecorder()
	h.ServeHTTP(applyRec, applyReq)
	if applyRec.Code != http.StatusAccepted {
		t.Fatalf("POST /api/updates/apply = %d (%s)", applyRec.Code, applyRec.Body.String())
	}

	select {
	case dl := <-applied:
		if !strings.HasSuffix(dl, updater.ManagerAssetName) {
			t.Fatalf("unexpected download url: %q", dl)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ApplyUpdate callback")
	}
}
