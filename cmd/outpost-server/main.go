package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/admin"
	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/server"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

var programVersion = config.Version

var valueFlagsBeforeCmd = map[string]bool{
	"config":           true,
	"data":             true,
	"listen":           true,
	"admin-listen":     true,
	"tls-cert":         true,
	"tls-key":          true,
	"relay-listen":     true,
	"relay-tls-listen": true,
	"public-host":      true,
	"max-file-bytes":   true,
	"max-photo-bytes":  true,
}

// extractSubcommand finds the subcommand whether global flags appear before or
// after it, returning the subcommand name (default "serve") and the remaining
// flag arguments in order.
func extractSubcommand(args []string) (string, []string) {
	cmd := ""
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		if cmd == "" && len(a) > 0 && a[0] != '-' {
			cmd = a
			continue
		}
		rest = append(rest, a)
		if cmd == "" && strings.HasPrefix(a, "-") && !strings.Contains(a, "=") {
			name := strings.TrimLeft(a, "-")
			if valueFlagsBeforeCmd[name] && i+1 < len(args) {
				i++
				rest = append(rest, args[i])
			}
		}
	}
	if cmd == "" {
		cmd = "serve"
	}
	return cmd, rest
}

func main() {
	cmd, args := extractSubcommand(os.Args[1:])
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "service":
		err = cmdService(args)
	case "adduser":
		err = cmdAddUser(args)
	case "passwd":
		err = cmdPasswd(args)
	case "listusers":
		err = cmdListUsers(args)
	case "version":
		fmt.Println("outpost-server", programVersion)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\nusage: outpost-server [serve|service|adduser|passwd|listusers|version] [flags]\n", cmd)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func resolvePassword(flagVal string, fromStdin bool, in io.Reader, promptOut io.Writer) (string, error) {
	if flagVal != "" {
		return flagVal, nil
	}
	if !fromStdin && promptOut != nil {
		_, _ = fmt.Fprint(promptOut, "Password: ")
	}
	br := bufio.NewReader(in)
	line, err := br.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read password: %w", err)
	}
	pw := strings.TrimRight(line, "\r\n")
	if pw == "" {
		return "", errors.New("password is required")
	}
	return pw, nil
}

func cmdServe(args []string) error {
	// If invoked with -service or launched under the Windows Service Control
	// Manager, delegate to the Windows service lifecycle wrapper.
	for _, a := range args {
		if a == "-service" || a == "--service" {
			filtered := make([]string, 0, len(args)-1)
			for _, x := range args {
				if x != "-service" && x != "--service" {
					filtered = append(filtered, x)
				}
			}
			return cmdService(filtered)
		}
	}
	if isWindowsService() {
		return cmdService(args)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return runServe(ctx, args)
}

func runServe(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	listen := fs.String("listen", "", "override listen address (default 0.0.0.0:15121)")
	dataDir := fs.String("data", "", "override data directory")
	tlsCert := fs.String("tls-cert", "", "path to TLS certificate PEM file")
	tlsKey := fs.String("tls-key", "", "path to TLS private key PEM file")
	noTLS := fs.Bool("no-tls", false, "disable STARTTLS")
	requireTLS := fs.Bool("require-tls", false, "require STARTTLS before SASL PLAIN even on loopback")
	allowInsecureRemote := fs.Bool("allow-insecure-remote", false, "allow plaintext SASL PLAIN on non-loopback binds")
	relayListen := fs.String("relay-listen", "", "plain file relay listen address (default 0.0.0.0:15135)")
	relayTLSListen := fs.String("relay-tls-listen", "", "TLS file relay listen address (default 0.0.0.0:15122)")
	publicHost := fs.String("public-host", "", "host advertised in streamhost/disco results (default derived from connection IP)")
	maxFileBytes := fs.Int64("max-file-bytes", 0, "max file transfer size in bytes (default 104857600)")
	maxPhotoBytes := fs.Int64("max-photo-bytes", 0, "max profile/room photo size in bytes (default 5242880)")
	noRelay := fs.Bool("no-relay", false, "disable the file relay listeners")
	adminListen := fs.String("admin-listen", "", "admin web UI HTTP listen address (default 127.0.0.1:15123)")
	adminTLS := fs.Bool("admin-tls", false, "serve admin web UI over HTTPS using the server TLS certificate")
	allowPlaintextAdmin := fs.Bool("allow-plaintext-admin", false, "allow plain HTTP admin web UI on non-loopback addresses")
	noAdmin := fs.Bool("no-admin", false, "disable the embedded admin web UI HTTP server")
	_ = fs.Bool("service", false, "run under the Windows Service Control Manager")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resolvedCfgPath := strings.TrimSpace(*cfgPath)
	if resolvedCfgPath == "" && strings.TrimSpace(*dataDir) != "" {
		resolvedCfgPath = filepath.Join(strings.TrimSpace(*dataDir), "config.json")
	}
	cfg, err := config.Load(resolvedCfgPath)
	if err != nil {
		return err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	if *tlsCert != "" {
		cfg.TLSCert = *tlsCert
	}
	if *tlsKey != "" {
		cfg.TLSKey = *tlsKey
	}
	if *noTLS {
		cfg.NoTLS = true
	}
	if *requireTLS {
		cfg.RequireTLS = true
	}
	if *allowInsecureRemote {
		cfg.AllowInsecureRemote = true
	}
	if *relayListen != "" {
		cfg.RelayListen = *relayListen
	}
	if *relayTLSListen != "" {
		cfg.RelayTLSListen = *relayTLSListen
	}
	if *publicHost != "" {
		cfg.PublicHost = *publicHost
	}
	if *maxFileBytes > 0 {
		cfg.MaxFileBytes = *maxFileBytes
	}
	if *maxPhotoBytes > 0 {
		cfg.MaxPhotoBytes = *maxPhotoBytes
	}
	if *noRelay {
		cfg.NoRelay = true
	}
	if *adminListen != "" {
		cfg.AdminListen = *adminListen
	}
	if *adminTLS {
		cfg.AdminTLS = true
	}
	if *allowPlaintextAdmin {
		cfg.AllowPlaintextAdmin = true
	}
	if *noAdmin {
		cfg.NoAdmin = true
	}

	if cfg.NoTLS && cfg.RequireTLS {
		return errors.New("cannot combine -no-tls with -require-tls")
	}
	if cfg.AdminTLS && cfg.NoTLS {
		return errors.New("cannot combine -admin-tls with -no-tls")
	}
	if cfg.NoTLS && !config.IsLoopbackAddr(cfg.Listen) && !cfg.AllowInsecureRemote {
		return errors.New("refusing non-loopback bind with -no-tls without -allow-insecure-remote")
	}
	if !cfg.NoAdmin && !cfg.AdminTLS && !config.IsLoopbackAddr(cfg.AdminListen) && !cfg.AllowPlaintextAdmin && !cfg.AllowInsecureRemote {
		return errors.New("refusing non-loopback plain HTTP admin bind without -admin-tls or -allow-plaintext-admin")
	}

	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()

	ctrl := server.NewController(resolvedCfgPath, cfg, st, os.Stdout)
	if err := ctrl.Start(); err != nil {
		return err
	}

	var adminSrv *http.Server
	if !cfg.NoAdmin {
		adminHandler := admin.NewHandler(admin.Options{
			Version:    programVersion,
			Controller: ctrl,
		})
		var adminTLSCfg *tls.Config
		if cfg.AdminTLS {
			tc, err := ctrl.TLSConfig()
			if err != nil || tc == nil {
				shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				_ = ctrl.Stop(shutCtx)
				cancel()
				if err != nil {
					return fmt.Errorf("admin TLS init: %w", err)
				}
				return errors.New("admin TLS requested but no TLS certificate is available")
			}
			adminTLSCfg = tc
		}
		adminLn, srv, err := admin.StartHTTPServerWithTLS(ctx, cfg.AdminListen, adminHandler, adminTLSCfg)
		if err != nil {
			shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = ctrl.Stop(shutCtx)
			cancel()
			return fmt.Errorf("admin web UI listen %s: %w", cfg.AdminListen, err)
		}
		adminSrv = srv
		scheme := "http"
		if adminTLSCfg != nil {
			scheme = "https"
		}
		ctrl.Logf("info", "admin web UI listening on %s://%s", scheme, adminLn.Addr().String())
	}

	<-ctx.Done()
	ctrl.Logf("info", "shutting down")
	shutCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if adminSrv != nil {
		if err := adminSrv.Shutdown(shutCtx); err != nil {
			ctrl.Logf("warn", "admin HTTP shutdown error: %v", err)
		}
	}
	if err := ctrl.Stop(shutCtx); err != nil {
		ctrl.Logf("warn", "shutdown timed out: %v", err)
	}
	return nil
}

func cmdAddUser(args []string) error {
	fs := flag.NewFlagSet("adduser", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	dataDir := fs.String("data", "", "override data directory")
	login := fs.String("login", "", "username (login name)")
	password := fs.String("password", "", "password")
	passwordStdin := fs.Bool("password-stdin", false, "read password from stdin")
	name := fs.String("name", "", "display name")
	group := fs.String("group", "", "group/department")
	role := fs.String("role", "", "role: A admin, M manager, empty member")
	email := fs.String("email", "", "email")
	phone := fs.String("phone", "", "phone")
	title := fs.String("title", "", "job title")
	photoKey := fs.String("photo-key", "", "profile photo key")
	pmsg := fs.String("pmsg", "", "personal message")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw, err := resolvePassword(*password, *passwordStdin, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	id, err := st.CreateUser(store.User{
		Username:        *login,
		DisplayName:     *name,
		GroupName:       *group,
		Email:           *email,
		Phone:           *phone,
		Title:           *title,
		Role:            *role,
		PhotoKey:        *photoKey,
		PersonalMessage: *pmsg,
	}, pw)
	if err != nil {
		return err
	}
	fmt.Printf("created user %d (%s) jid=%s\n", id, *login, cfg.UserJID(id))
	return nil
}

func cmdPasswd(args []string) error {
	fs := flag.NewFlagSet("passwd", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	dataDir := fs.String("data", "", "override data directory")
	login := fs.String("login", "", "username or numeric id")
	password := fs.String("password", "", "new password")
	passwordStdin := fs.Bool("password-stdin", false, "read new password from stdin")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pw, err := resolvePassword(*password, *passwordStdin, os.Stdin, os.Stderr)
	if err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.SetPassword(*login, pw); err != nil {
		return err
	}
	fmt.Println("password updated")
	return nil
}

func cmdListUsers(args []string) error {
	fs := flag.NewFlagSet("listusers", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	dataDir := fs.String("data", "", "override data directory")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return err
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return err
	}
	defer st.Close()
	users, err := st.ListUsers()
	if err != nil {
		return err
	}
	w := tabwriter.NewWriter(os.Stdout, 2, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tLOGIN\tJID\tNAME\tGROUP\tROLE\tACTIVE")
	for _, u := range users {
		active := "no"
		if u.IsActive {
			active = "yes"
		}
		fmt.Fprintf(w, "%d\t%s\t%s\t%s\t%s\t%s\t%s\n", u.ID, u.Username, cfg.UserJID(u.ID), u.DisplayName, u.GroupName, u.Role, active)
	}
	_ = w.Flush()
	return nil
}
