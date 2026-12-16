package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
	"github.com/angelolandingin-dev/outpost-server/internal/server"
	"github.com/angelolandingin-dev/outpost-server/internal/store"
)

var programVersion = "0.1.0"

func main() {
	args := os.Args[1:]
	cmd := "serve"
	if len(args) > 0 && len(args[0]) > 0 && args[0][0] != '-' {
		cmd = args[0]
		args = args[1:]
	}
	var err error
	switch cmd {
	case "serve":
		err = cmdServe(args)
	case "adduser":
		err = cmdAddUser(args)
	case "passwd":
		err = cmdPasswd(args)
	case "listusers":
		err = cmdListUsers(args)
	case "version":
		fmt.Println("outpost-server", programVersion)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\nusage: outpost-server [serve|adduser|passwd|listusers|version] [flags]\n", cmd)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func loadConfigAndStore(args []string) (config.Config, *store.Store, error) {
	fs := flag.NewFlagSet("outpost-server", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	listen := fs.String("listen", "", "override listen address (default :14121)")
	dataDir := fs.String("data", "", "override data directory")
	if err := fs.Parse(args); err != nil {
		return config.Config{}, nil, err
	}
	cfg, err := config.Load(*cfgPath)
	if err != nil {
		return cfg, nil, err
	}
	if *listen != "" {
		cfg.Listen = *listen
	}
	if *dataDir != "" {
		cfg.DataDir = *dataDir
	}
	st, err := store.Open(cfg.DBPath())
	if err != nil {
		return cfg, nil, err
	}
	return cfg, st, nil
}

func cmdServe(args []string) error {
	cfg, st, err := loadConfigAndStore(args)
	if err != nil {
		return err
	}
	defer st.Close()

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return err
	}
	logger := log.New(os.Stdout, "", log.LstdFlags)
	srv := server.New(cfg, st, logger)
	logger.Printf("outpost-server %s listening on %s (domain=%s, data=%s)", programVersion, ln.Addr(), cfg.Domain, cfg.ResolveDataDir())

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	errCh := make(chan error, 1)
	go func() { errCh <- srv.Serve(ctx, ln) }()
	select {
	case <-ctx.Done():
		logger.Println("shutting down")
		return nil
	case err := <-errCh:
		if err != nil {
			return err
		}
		return nil
	}
}

func cmdAddUser(args []string) error {
	fs := flag.NewFlagSet("adduser", flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path to config.json")
	dataDir := fs.String("data", "", "override data directory")
	login := fs.String("login", "", "username (login name)")
	password := fs.String("password", "", "password")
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
	}, *password)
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
	if err := st.SetPassword(*login, *password); err != nil {
		return err
	}
	fmt.Println("password updated")
	return nil
}

func cmdListUsers(args []string) error {
	cfg, st, err := loadConfigAndStore(args)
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

var _ = errors.New
var _ = time.Now
