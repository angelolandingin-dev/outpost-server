package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

const controllerMaxLogs = 250

// LogEntry is one line in the controller's in-memory log ring buffer.
type LogEntry struct {
	Time    string `json:"time"`
	Level   string `json:"level"`
	Message string `json:"message"`
}

// Controller manages the lifecycle of Outpost Server's XMPP and file relay
// services across Start, Stop, and Restart while keeping the SQLite store open
// for the embedded Admin API and desktop GUI.
type Controller struct {
	opMu sync.Mutex

	mu                  sync.Mutex
	cfgPath             string
	cfg                 config.Config
	st                  *store.Store
	srv                 *Server
	ln                  net.Listener
	cancel              context.CancelFunc
	done                chan struct{}
	running             bool
	restartRequired     bool
	fullRestartRequired bool
	lastErr             error

	logMu     sync.Mutex
	logOut    io.Writer
	logs      []LogEntry
	srvLogger *log.Logger
}

// NewController constructs a Controller around an already-opened Store.
// logOut may be nil to suppress stdout mirroring.
func NewController(cfgPath string, cfg config.Config, st *store.Store, logOut io.Writer) *Controller {
	c := &Controller{
		cfgPath: strings.TrimSpace(cfgPath),
		cfg:     cfg,
		st:      st,
		logOut:  logOut,
		logs:    make([]LogEntry, 0, 64),
	}
	c.srvLogger = log.New(&controllerLogWriter{ctrl: c}, "", 0)
	return c
}

type controllerLogWriter struct {
	ctrl *Controller
}

func (w *controllerLogWriter) Write(p []byte) (int, error) {
	text := strings.ReplaceAll(string(p), "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		level := "info"
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(lower, "[audit]"):
			level = "audit"
		case strings.HasPrefix(lower, "warning:") || strings.Contains(lower, "warning:"):
			level = "warn"
		case strings.HasPrefix(lower, "error:") || strings.HasPrefix(lower, "panic"):
			level = "error"
		}
		w.ctrl.appendLog(level, line)
	}
	return len(p), nil
}

func (c *Controller) appendLog(level, msg string) {
	now := time.Now().UTC()
	entry := LogEntry{
		Time:    now.Format(time.RFC3339),
		Level:   level,
		Message: msg,
	}
	c.logMu.Lock()
	if len(c.logs) >= controllerMaxLogs {
		copy(c.logs, c.logs[len(c.logs)-controllerMaxLogs+1:])
		c.logs = c.logs[:controllerMaxLogs-1]
	}
	c.logs = append(c.logs, entry)
	out := c.logOut
	c.logMu.Unlock()

	if out != nil {
		_, _ = fmt.Fprintf(out, "%s %s\n", now.Local().Format("2006/01/02 15:04:05"), msg)
	}
}

// Logger returns a *log.Logger backed by the controller's ring buffer and logOut.
func (c *Controller) Logger() *log.Logger {
	return c.srvLogger
}

// Logf records a formatted log entry at level ("info", "warn", "error").
func (c *Controller) Logf(level, format string, args ...any) {
	if strings.TrimSpace(level) == "" {
		level = "info"
	}
	c.appendLog(strings.ToLower(strings.TrimSpace(level)), fmt.Sprintf(format, args...))
}

// Logs returns a copy of the recent log ring buffer in chronological order.
func (c *Controller) Logs() []LogEntry {
	c.logMu.Lock()
	defer c.logMu.Unlock()
	out := make([]LogEntry, len(c.logs))
	copy(out, c.logs)
	return out
}

// Running reports whether the XMPP listener is currently active.
func (c *Controller) Running() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.running
}

// Server returns the active *Server instance, or nil when stopped.
func (c *Controller) Server() *Server {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.srv
}

// Store returns the persistent SQLite store (always open across Start/Stop).
func (c *Controller) Store() *store.Store {
	return c.st
}

// Config returns a copy of the current configuration.
func (c *Controller) Config() config.Config {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

// ConfigPath returns the configured config.json path (may be empty if default).
func (c *Controller) ConfigPath() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfgPath
}

// RestartRequired reports whether saved config changes require a server restart.
func (c *Controller) RestartRequired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.restartRequired
}

// FullRestartRequired reports whether saved config changes (such as AdminListen,
// NoAdmin, AdminTLS, or DataDir) require a full process restart to take effect.
func (c *Controller) FullRestartRequired() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.fullRestartRequired
}

// ListenAddr returns the active bound TCP address if running, or cfg.Listen otherwise.
func (c *Controller) ListenAddr() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.ln != nil {
		return c.ln.Addr().String()
	}
	return c.cfg.Listen
}

// TLSInfo inspects the live server's TLS config when running, or the on-disk
// certificate state when stopped.
func (c *Controller) TLSInfo() TLSInfo {
	c.mu.Lock()
	cfg := c.cfg
	srv := c.srv
	c.mu.Unlock()
	var tc *tls.Config
	if srv != nil {
		tc = srv.getTLSConfig()
	}
	return InspectTLSConfig(cfg, tc)
}

// TLSConfig returns a clone of the active server's TLS config when running, or
// loads/generates it from the current configuration when stopped.
func (c *Controller) TLSConfig() (*tls.Config, error) {
	c.mu.Lock()
	cfg := c.cfg
	srv := c.srv
	c.mu.Unlock()
	if srv != nil {
		if tc := srv.getTLSConfig(); tc != nil {
			return tc.Clone(), nil
		}
	}
	return LoadOrGenerateTLSConfig(cfg)
}

// ValidateConfig checks listen addresses, TLS policy, and positive size limits.
func ValidateConfig(cfg config.Config) error {
	if strings.TrimSpace(cfg.Domain) == "" {
		return errors.New("domain is required")
	}
	if err := validateHostPort("listen", cfg.Listen); err != nil {
		return err
	}
	if !cfg.NoAdmin && strings.TrimSpace(cfg.AdminListen) != "" {
		if err := validateHostPort("adminListen", cfg.AdminListen); err != nil {
			return err
		}
	}
	if !cfg.NoRelay {
		if err := validateHostPort("relayListen", cfg.RelayListen); err != nil {
			return err
		}
		if strings.TrimSpace(cfg.RelayTLSListen) != "" {
			if err := validateHostPort("relayTlsListen", cfg.RelayTLSListen); err != nil {
				return err
			}
		}
	}
	if cfg.NoTLS && cfg.RequireTLS {
		return errors.New("cannot combine noTls with requireTls")
	}
	if cfg.AdminTLS && cfg.NoTLS {
		return errors.New("cannot combine adminTls with noTls")
	}
	if !cfg.NoAdmin && !cfg.AdminTLS && !config.IsLoopbackAddr(cfg.AdminListen) && !cfg.AllowPlaintextAdmin && !cfg.AllowInsecureRemote {
		return errors.New("refusing non-loopback plain HTTP admin bind without allowPlaintextAdmin or adminTls")
	}
	if cfg.NoTLS && !config.IsLoopbackAddr(cfg.Listen) && !cfg.AllowInsecureRemote {
		return errors.New("refusing non-loopback bind with TLS disabled without allowInsecureRemote")
	}
	if !cfg.NoTLS && (strings.TrimSpace(cfg.TLSCert) == "") != (strings.TrimSpace(cfg.TLSKey) == "") {
		return errors.New("both tlsCert and tlsKey must be provided together")
	}
	if cfg.MaxFileBytes <= 0 {
		return errors.New("maxFileBytes must be positive")
	}
	if cfg.MaxPhotoBytes <= 0 {
		return errors.New("maxPhotoBytes must be positive")
	}
	return nil
}

func validateHostPort(field, addr string) error {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return fmt.Errorf("%s address is required", field)
	}
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid %s address %q: %w", field, addr, err)
	}
	port, err := strconv.Atoi(strings.TrimSpace(portStr))
	if err != nil || port < 0 || port > 65535 {
		return fmt.Errorf("invalid %s port %q", field, portStr)
	}
	return nil
}

// Start validates TLS policy, binds the XMPP TCP listener, starts the optional
// file relay, and serves client connections in the background. It is idempotent
// if the server is already running.
func (c *Controller) Start() error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.startLocked()
}

func (c *Controller) startLocked() error {
	c.mu.Lock()
	if c.running {
		c.mu.Unlock()
		return nil
	}
	cfg := c.cfg
	st := c.st
	c.mu.Unlock()

	if st == nil {
		return errors.New("store is nil")
	}
	if err := ValidateConfig(cfg); err != nil {
		return err
	}
	tlsCfg, err := LoadOrGenerateTLSConfig(cfg)
	if err != nil {
		return err
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}

	srv := newServerWithTLS(cfg, st, c.srvLogger, tlsCfg)

	ctx, cancel := context.WithCancel(context.Background())
	if !cfg.NoRelay {
		if err := srv.StartFileRelay(ctx); err != nil {
			c.Logf("warn", "file relay disabled: %v", err)
		}
	}

	done := make(chan struct{})
	c.mu.Lock()
	c.srv = srv
	c.ln = ln
	c.cancel = cancel
	c.done = done
	c.running = true
	c.restartRequired = false
	c.lastErr = nil
	c.mu.Unlock()

	c.Logf("info", "XMPP server listening on %s (domain=%s, tls=%v, data=%s)",
		ln.Addr().String(), cfg.Domain, tlsCfg != nil, cfg.ResolveDataDir())

	go func() {
		err := srv.Serve(ctx, ln)
		c.mu.Lock()
		if c.srv == srv {
			c.running = false
			c.lastErr = err
		}
		c.mu.Unlock()
		if err != nil {
			c.Logf("error", "XMPP server exited: %v", err)
		}
		close(done)
	}()

	return nil
}

// Stop gracefully shuts down the active XMPP server and file relay while
// keeping the SQLite store open. It is idempotent if already stopped.
func (c *Controller) Stop(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()
	return c.stopLocked(ctx)
}

func (c *Controller) stopLocked(ctx context.Context) error {
	c.mu.Lock()
	srv := c.srv
	ln := c.ln
	cancel := c.cancel
	done := c.done
	wasRunning := c.running || srv != nil
	c.srv = nil
	c.ln = nil
	c.cancel = nil
	c.done = nil
	c.running = false
	c.mu.Unlock()

	if !wasRunning {
		return nil
	}
	if ctx == nil {
		var cCancel context.CancelFunc
		ctx, cCancel = context.WithTimeout(context.Background(), 10*time.Second)
		defer cCancel()
	}

	c.Logf("info", "stopping XMPP server")
	if cancel != nil {
		cancel()
	}
	var shutErr error
	if srv != nil {
		shutErr = srv.Shutdown(ctx)
	}
	if ln != nil {
		_ = ln.Close()
	}
	if done != nil {
		select {
		case <-done:
		case <-ctx.Done():
			if shutErr == nil {
				shutErr = ctx.Err()
			}
		}
	}
	c.Logf("info", "XMPP server stopped")
	return shutErr
}

// Restart stops the XMPP server, reloads config from disk if present, and
// starts the server again, clearing restartRequired.
func (c *Controller) Restart(ctx context.Context) error {
	c.opMu.Lock()
	defer c.opMu.Unlock()

	if err := c.stopLocked(ctx); err != nil {
		return err
	}

	c.mu.Lock()
	cfgPath := c.cfgPath
	c.mu.Unlock()
	if cfgPath != "" {
		if _, err := os.Stat(cfgPath); err == nil {
			loaded, err := config.Load(cfgPath)
			if err != nil {
				return err
			}
			c.mu.Lock()
			c.cfg = loaded
			c.mu.Unlock()
		}
	}

	return c.startLocked()
}

// UpdateConfig validates and persists next, returning whether a restart of the
// running XMPP server is required to apply the changes.
func (c *Controller) UpdateConfig(next config.Config) (bool, error) {
	if strings.TrimSpace(next.Domain) == "" {
		next.Domain = config.DefaultDomain
	}
	if strings.TrimSpace(next.ServerVersion) == "" {
		next.ServerVersion = config.DefaultServerVersion
	}
	if strings.TrimSpace(next.CompanyName) == "" {
		next.CompanyName = config.DefaultCompanyName
	}
	if strings.TrimSpace(next.AdminListen) == "" {
		next.AdminListen = config.DefaultAdminListen
	}
	if err := ValidateConfig(next); err != nil {
		return false, err
	}

	c.mu.Lock()
	prev := c.cfg
	cfgPath := c.cfgPath
	c.mu.Unlock()

	if err := config.Save(cfgPath, next); err != nil {
		return false, err
	}

	c.mu.Lock()
	c.cfg = next
	if c.running && configRequiresRestart(prev, next) {
		c.restartRequired = true
	}
	if configRequiresFullRestart(prev, next) {
		c.fullRestartRequired = true
	}
	rr := c.restartRequired
	fr := c.fullRestartRequired
	c.mu.Unlock()

	c.Logf("info", "configuration saved (restartRequired=%v, fullRestartRequired=%v)", rr, fr)
	return rr, nil
}

// configRequiresRestart reports changes that take effect after a hot XMPP/relay
// Controller.Restart.
func configRequiresRestart(a, b config.Config) bool {
	return a.Listen != b.Listen ||
		a.Domain != b.Domain ||
		a.CompanyName != b.CompanyName ||
		a.ServerVersion != b.ServerVersion ||
		a.TLSCert != b.TLSCert ||
		a.TLSKey != b.TLSKey ||
		a.NoTLS != b.NoTLS ||
		a.RequireTLS != b.RequireTLS ||
		a.AllowInsecureRemote != b.AllowInsecureRemote ||
		a.RelayListen != b.RelayListen ||
		a.RelayTLSListen != b.RelayTLSListen ||
		a.PublicHost != b.PublicHost ||
		a.MaxFileBytes != b.MaxFileBytes ||
		a.MaxPhotoBytes != b.MaxPhotoBytes ||
		a.NoRelay != b.NoRelay
}

// configRequiresFullRestart reports changes that require restarting the whole
// process (admin HTTP listener or SQLite/data directory).
func configRequiresFullRestart(a, b config.Config) bool {
	return a.DataDir != b.DataDir ||
		a.AdminListen != b.AdminListen ||
		a.AdminTLS != b.AdminTLS ||
		a.AllowPlaintextAdmin != b.AllowPlaintextAdmin ||
		a.NoAdmin != b.NoAdmin
}

// RegenerateTLS creates a fresh self-signed certificate/key pair under DataDir
// and hot-swaps it onto the running XMPP server if active.
func (c *Controller) RegenerateTLS() (TLSInfo, error) {
	c.mu.Lock()
	cfg := c.cfg
	srv := c.srv
	c.mu.Unlock()

	tc, err := RegenerateSelfSignedCert(cfg)
	if err != nil {
		return TLSInfo{}, err
	}
	if srv != nil {
		srv.SetTLSConfig(tc)
	}
	c.Logf("info", "regenerated self-signed TLS certificate")
	return InspectTLSConfig(cfg, tc), nil
}
