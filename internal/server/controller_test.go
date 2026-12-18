package server

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

func TestControllerLifecycleConfigAndTLS(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	st, err := store.Open(filepath.Join(dir, "outpost-server.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.NoRelay = true

	ctrl := NewController(cfgPath, cfg, st, nil)
	if ctrl.Running() {
		t.Fatal("controller should start stopped")
	}

	if err := ctrl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	if !ctrl.Running() || ctrl.Server() == nil {
		t.Fatal("expected controller running after Start")
	}
	// Idempotent Start.
	if err := ctrl.Start(); err != nil {
		t.Fatalf("second Start: %v", err)
	}

	tlsBefore := ctrl.TLSInfo()
	if !tlsBefore.Enabled || tlsBefore.Source != "auto" || tlsBefore.Fingerprint == "" {
		t.Fatalf("unexpected initial TLSInfo: %+v", tlsBefore)
	}

	tlsAfter, err := ctrl.RegenerateTLS()
	if err != nil {
		t.Fatalf("RegenerateTLS: %v", err)
	}
	if !tlsAfter.Enabled || tlsAfter.Fingerprint == "" || tlsAfter.Fingerprint == tlsBefore.Fingerprint {
		t.Fatalf("expected regenerated fingerprint to change: before=%q after=%q", tlsBefore.Fingerprint, tlsAfter.Fingerprint)
	}

	// UpdateConfig validation failures.
	bad := ctrl.Config()
	bad.NoTLS = true
	bad.RequireTLS = true
	if _, err := ctrl.UpdateConfig(bad); err == nil {
		t.Fatal("expected error combining noTls + requireTls")
	}

	// Valid listener/identity config change while running sets restartRequired.
	next := ctrl.Config()
	next.CompanyName = "Outpost Lab"
	next.PublicHost = "outpost.local"
	rr, err := ctrl.UpdateConfig(next)
	if err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if !rr || !ctrl.RestartRequired() {
		t.Fatal("expected restartRequired=true after updating publicHost while running")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ctrl.Restart(ctx); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if !ctrl.Running() || ctrl.RestartRequired() {
		t.Fatalf("after Restart: running=%v restartRequired=%v", ctrl.Running(), ctrl.RestartRequired())
	}
	if got := ctrl.Config().CompanyName; got != "Outpost Lab" {
		t.Fatalf("CompanyName after restart = %q, want Outpost Lab", got)
	}

	// Stop keeps store open and usable.
	if err := ctrl.Stop(ctx); err != nil {
		t.Fatalf("Stop: %v", err)
	}
	if ctrl.Running() || ctrl.Server() != nil {
		t.Fatal("expected stopped controller after Stop")
	}
	if _, err := ctrl.Store().Stats(); err != nil {
		t.Fatalf("store should remain open after Stop: %v", err)
	}

	// Ring buffer caps at controllerMaxLogs.
	for i := 0; i < controllerMaxLogs+40; i++ {
		ctrl.Logf("info", "msg-%d", i)
	}
	logs := ctrl.Logs()
	if len(logs) != controllerMaxLogs {
		t.Fatalf("len(Logs) = %d, want %d", len(logs), controllerMaxLogs)
	}
	if !strings.Contains(logs[len(logs)-1].Message, fmt.Sprintf("msg-%d", controllerMaxLogs+39)) {
		t.Fatalf("last log entry = %q, want msg-%d", logs[len(logs)-1].Message, controllerMaxLogs+39)
	}
}

func TestControllerSessionsAndDisconnect(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "outpost-server.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	uid, err := st.CreateUser(store.User{Username: "alice", DisplayName: "Alice", Role: "A"}, "secret")
	if err != nil {
		t.Fatalf("CreateUser: %v", err)
	}

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.NoRelay = true
	ctrl := NewController(filepath.Join(dir, "config.json"), cfg, st, nil)
	if err := ctrl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ctrl.Stop(ctx)
	})

	c1 := dialClient(t, ctrl.ListenAddr())
	c1.loginWithDetail("alice", "secret", "desk1")
	c2 := dialClient(t, ctrl.ListenAddr())
	c2.loginWithDetail("alice", "secret", "desk2")

	sessions := ctrl.Server().ListSessions()
	if len(sessions) != 2 {
		t.Fatalf("ListSessions len = %d, want 2", len(sessions))
	}
	if sessions[0].UserID != uid || sessions[0].Username != "alice" || sessions[0].RemoteAddr == "" {
		t.Fatalf("unexpected SessionInfo: %+v", sessions[0])
	}

	if !ctrl.Server().DisconnectSession(sessions[0].SessionID) {
		t.Fatal("DisconnectSession returned false")
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if len(ctrl.Server().ListSessions()) == 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := len(ctrl.Server().ListSessions()); got != 1 {
		t.Fatalf("sessions after DisconnectSession = %d, want 1", got)
	}

	if n := ctrl.Server().DisconnectUser(uid); n != 1 {
		t.Fatalf("DisconnectUser = %d, want 1", n)
	}
	c1.expectClosed()
	c2.expectClosed()
}

func TestControllerHotVsFullRestartAndTLSSANs(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	st, err := store.Open(filepath.Join(dir, "outpost-server.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	defer st.Close()

	cfg := config.Default()
	cfg.DataDir = dir
	cfg.Listen = "127.0.0.1:0"
	cfg.RelayListen = "127.0.0.1:0"
	cfg.RelayTLSListen = "127.0.0.1:0"
	cfg.NoRelay = false
	ctrl := NewController(cfgPath, cfg, st, nil)
	if err := ctrl.Start(); err != nil {
		t.Fatalf("Start: %v", err)
	}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = ctrl.Stop(ctx)
	})

	// TLSInfo exposes SANs.
	tlsInfo := ctrl.TLSInfo()
	if len(tlsInfo.SANs) == 0 {
		t.Fatalf("expected non-empty TLS SANs: %+v", tlsInfo)
	}

	// CompanyName requires hot restart, NOT full restart.
	next := ctrl.Config()
	next.CompanyName = "Acme Co"
	rr, err := ctrl.UpdateConfig(next)
	if err != nil {
		t.Fatalf("UpdateConfig companyName: %v", err)
	}
	if !rr || !ctrl.RestartRequired() || ctrl.FullRestartRequired() {
		t.Fatalf("after CompanyName update: rr=%v restartRequired=%v fullRestartRequired=%v", rr, ctrl.RestartRequired(), ctrl.FullRestartRequired())
	}

	// AdminListen requires full process restart, and Controller.Restart MUST NOT clear fullRestartRequired.
	next2 := ctrl.Config()
	next2.AdminListen = "127.0.0.1:15129"
	if _, err := ctrl.UpdateConfig(next2); err != nil {
		t.Fatalf("UpdateConfig adminListen: %v", err)
	}
	if !ctrl.FullRestartRequired() {
		t.Fatal("expected fullRestartRequired=true after AdminListen change")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := ctrl.Restart(ctx); err != nil {
		t.Fatalf("Restart: %v", err)
	}
	if ctrl.RestartRequired() {
		t.Fatal("expected restartRequired=false after Restart")
	}
	if !ctrl.FullRestartRequired() {
		t.Fatal("Controller.Restart must NOT clear fullRestartRequired")
	}

	// Non-loopback plain HTTP admin without allowPlaintextAdmin or adminTls is rejected.
	badAdmin := ctrl.Config()
	badAdmin.AdminListen = "0.0.0.0:15123"
	badAdmin.AdminTLS = false
	badAdmin.AllowPlaintextAdmin = false
	if _, err := ctrl.UpdateConfig(badAdmin); err == nil {
		t.Fatal("expected non-loopback plain HTTP admin config to be rejected")
	}
}
