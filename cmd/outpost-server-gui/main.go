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
	"github.com/angelolandingin-dev/outpost-server/internal/updater"
)

var AppVersion = "0.4.1"

func main() {
	waitForUpdate := false
	for _, arg := range os.Args[1:] {
		if arg == "--updated" {
			waitForUpdate = true
			break
		}
	}
	if !AcquireSingleInstance("Outpost Server Manager", waitForUpdate) {
		return
	}
	defer ReleaseSingleInstance()

	updater.CleanupOldBinary()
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

	httpCtx, httpCancel := context.WithCancel(context.Background())
	defer httpCancel()
	var adminSrv *http.Server
	var app *DesktopApp

	updClient := updater.NewClient()
	adminHandler := admin.NewHandler(admin.Options{
		Version:      AppVersion,
		Controller:   ctrl,
		DesktopToken: desktopToken,
		Updater:      updClient,
		ApplyUpdate: func(ctx context.Context, downloadURL string, onProgress func(updater.Progress)) error {
			return updClient.DownloadAndApply(ctx, downloadURL, onProgress, func() {
				// Give the UI poll a moment to see stage="restarting", then release
				// listeners, tray icon, and single-instance mutex so the updated
				// process binds cleanly.
				time.Sleep(350 * time.Millisecond)
				if app != nil && app.tray != nil {
					app.tray.Stop()
				}
				if adminSrv != nil {
					shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
					_ = adminSrv.Shutdown(shutCtx)
					cancel()
				}
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = ctrl.Stop(shutCtx)
				cancel()
				ReleaseSingleInstance()
			}, func() {
				if app != nil {
					app.quitApp()
				}
			})
		},
	})

	app = NewDesktopApp(ctrl, adminHandler, desktopToken)

	if cfg.ShouldAutoStartServer() {
		if err := ctrl.Start(); err != nil {
			ctrl.Logf("error", "auto-start failed: %v", err)
		}
	}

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
