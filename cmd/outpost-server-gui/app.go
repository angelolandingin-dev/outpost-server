//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	wailsRuntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/angelolandingin-dev/outpost-server/internal/server"
)

// DesktopApp exposes native Windows actions to the embedded Admin UI.
type DesktopApp struct {
	ctx          context.Context
	ctrl         *server.Controller
	adminHandler http.Handler
	desktopToken string

	mu       sync.Mutex
	quitting bool
	tray     *TrayController
}

func NewDesktopApp(ctrl *server.Controller, adminHandler http.Handler, desktopToken string) *DesktopApp {
	return &DesktopApp{
		ctrl:         ctrl,
		adminHandler: adminHandler,
		desktopToken: desktopToken,
	}
}

func (a *DesktopApp) startup(ctx context.Context) {
	a.ctx = ctx
	a.tray = StartTray(TrayCallbacks{
		OnShow: a.showWindow,
		OnToggleServer: func() {
			if a.ctrl.Running() {
				shutCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
				defer cancel()
				_ = a.ctrl.Stop(shutCtx)
			} else {
				_ = a.ctrl.Start()
			}
			if a.tray != nil {
				a.tray.RefreshTooltip()
			}
		},
		OnOpenWeb: func() {
			_ = a.OpenWebAdmin()
		},
		OnQuit: a.quitApp,
		IsRunning: func() bool {
			return a.ctrl.Running()
		},
		WebAdminEnabled: func() bool {
			cfg := a.ctrl.Config()
			return !cfg.NoAdmin && strings.TrimSpace(cfg.AdminListen) != ""
		},
	})
}

func (a *DesktopApp) beforeClose(ctx context.Context) bool {
	a.mu.Lock()
	quitting := a.quitting
	a.mu.Unlock()
	if quitting {
		return false
	}
	if a.ctrl.Config().ShouldMinimizeToTray() {
		wailsRuntime.WindowHide(ctx)
		return true
	}
	return false
}

func (a *DesktopApp) shutdown(_ context.Context) {
	if a.tray != nil {
		a.tray.Stop()
	}
}

func (a *DesktopApp) showWindow() {
	if a.ctx == nil {
		return
	}
	wailsRuntime.WindowShow(a.ctx)
	wailsRuntime.WindowUnminimise(a.ctx)
}

func (a *DesktopApp) quitApp() {
	a.mu.Lock()
	a.quitting = true
	a.mu.Unlock()
	if a.ctx != nil {
		wailsRuntime.Quit(a.ctx)
	}
}

// GetDesktopToken returns the per-run loopback token so the desktop WebView
// authenticates seamlessly to the in-process Admin API.
func (a *DesktopApp) GetDesktopToken() string {
	return a.desktopToken
}

// SetTheme syncs the Windows titlebar with the active light or dark theme.
func (a *DesktopApp) SetTheme(theme string) {
	if a.ctx == nil {
		return
	}
	if strings.EqualFold(theme, "light") {
		wailsRuntime.WindowSetLightTheme(a.ctx)
		wailsRuntime.WindowSetBackgroundColour(a.ctx, 250, 250, 251, 255)
	} else {
		wailsRuntime.WindowSetDarkTheme(a.ctx)
		wailsRuntime.WindowSetBackgroundColour(a.ctx, 13, 14, 17, 255)
	}
}

// OpenWebAdmin launches the live HTTP/HTTPS Web Admin URL in the user's default browser.
func (a *DesktopApp) OpenWebAdmin() error {
	cfg := a.ctrl.Config()
	if cfg.NoAdmin {
		return errors.New("web admin is disabled in configuration")
	}
	addr := strings.TrimSpace(cfg.AdminListen)
	if addr == "" {
		return errors.New("web admin listen address is not configured")
	}
	if strings.HasPrefix(addr, ":") {
		addr = "127.0.0.1" + addr
	} else if strings.HasPrefix(addr, "0.0.0.0:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "0.0.0.0:")
	} else if strings.HasPrefix(addr, "[::]:") {
		addr = "127.0.0.1:" + strings.TrimPrefix(addr, "[::]:")
	}
	scheme := "http"
	if cfg.AdminTLS {
		scheme = "https"
	}
	return OpenExternal(fmt.Sprintf("%s://%s/", scheme, addr))
}

// OpenDataDir opens the server's data directory in Windows Explorer.
func (a *DesktopApp) OpenDataDir() error {
	return OpenExternal(a.ctrl.Config().ResolveDataDir())
}

// GetAutostart reports whether Outpost Server Manager launches at Windows logon.
func (a *DesktopApp) GetAutostart() bool {
	return GetWindowsAutostart()
}

// SetAutostart enables or disables launch at Windows logon.
func (a *DesktopApp) SetAutostart(enabled bool) error {
	return SetWindowsAutostart(enabled)
}
