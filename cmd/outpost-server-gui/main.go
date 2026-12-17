//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/angelolandingin-dev/outpost-server/internal/admin"
	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/server"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

var AppVersion = "0.4.0"

func main() {
	if !AcquireSingleInstance("Outpost Server Manager") {
		return
	}
	defer ReleaseSingleInstance()

	InitAppUserModelID()

	cfgPath := config.ConfigPath()
	cfg, err := config.Load(cfgPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		log.Fatalf("open store: %v", err)
	}
	defer st.Close()

	ctrl := server.NewController(cfgPath, cfg, st, nil)

	tokenBytes := make([]byte, 32)
	_, _ = rand.Read(tokenBytes)
	desktopToken := hex.EncodeToString(tokenBytes)

	adminHandler := admin.NewHandler(admin.Options{
		Version:      AppVersion,
		Controller:   ctrl,
		DesktopToken: desktopToken,
	})

	app := NewDesktopApp(ctrl, adminHandler, desktopToken)

	if cfg.ShouldAutoStartServer() {
		if err := ctrl.Start(); err != nil {
			ctrl.Logf("error", "auto-start failed: %v", err)
		}
	}

	httpCtx, httpCancel := context.WithCancel(context.Background())
	defer httpCancel()
	var adminSrv *http.Server
	if !cfg.NoAdmin && strings.TrimSpace(cfg.AdminListen) != "" {
		ln, srv, err := admin.StartHTTPServer(httpCtx, cfg.AdminListen, adminHandler)
		if err != nil {
			ctrl.Logf("warn", "web admin listener disabled: %v", err)
		} else {
			adminSrv = srv
			ctrl.Logf("info", "web admin listening on http://%s", ln.Addr().String())
		}
	}
	defer func() {
		if adminSrv != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = adminSrv.Shutdown(shutCtx)
		}
		shutCtx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_ = ctrl.Stop(shutCtx)
	}()

	err = wails.Run(&options.App{
		Title:     "Outpost Server Manager",
		Width:     1160,
		Height:    760,
		MinWidth:  840,
		MinHeight: 560,
		AssetServer: &assetserver.Options{
			Assets:  admin.UIFS(),
			Handler: adminHandler,
		},
		BackgroundColour: &options.RGBA{R: 13, G: 14, B: 17, A: 255},
		OnStartup:        app.startup,
		OnBeforeClose:    app.beforeClose,
		OnShutdown:       app.shutdown,
		Bind: []interface{}{
			app,
		},
		Windows: &windows.Options{
			Theme:               windows.Dark,
			WebviewUserDataPath: webviewUserDataPath(),
		},
	})
	if err != nil {
		log.Fatal(err)
	}
}

func webviewUserDataPath() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = os.Getenv("APPDATA")
	}
	if base == "" {
		base = os.TempDir()
	}
	return filepath.Join(base, "outpost-server", "WebView2")
}
