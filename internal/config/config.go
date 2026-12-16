// Package config holds Outpost Server runtime settings.
//
// Outpost Server is an independent clean-room implementation of the Output
// Messenger server protocol (XMPP-style TCP stream, default 127.0.0.1:15121).
// It keeps its own config, data, and non-overlapping 151xx ports so it can run
// alongside Output Messenger Server (14118-14135), Output Messenger, and Outpost
// without path or port collisions.
package config

import (
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

const (
	DefaultListen        = "127.0.0.1:15121"
	DefaultDomain        = "a"
	DefaultServerVersion = "3.0.16.0"
	DefaultCompanyName   = "Outpost Server"
)

type Config struct {
	// Domain is the XMPP-style server domain used in JIDs (e.g. "a" => 87@a).
	Domain string `json:"domain"`
	// Listen is the client-facing XMPP-style listener address (127.0.0.1:15121 by default).
	Listen string `json:"listen"`
	// DataDir stores the server database, TLS cert/key, uploaded files, and logs.
	DataDir string `json:"dataDir"`
	// ServerVersion is advertised to clients in the SASL success detail string (field 26).
	ServerVersion string `json:"serverVersion"`
	// CompanyName is a display label for logs/admin output and Detail field 11.
	CompanyName string `json:"companyName"`
	// TLSCert and TLSKey point to PEM files for STARTTLS. When empty and NoTLS is
	// false, a persistent self-signed ECDSA cert/key pair is generated under DataDir.
	TLSCert string `json:"tlsCert,omitempty"`
	TLSKey  string `json:"tlsKey,omitempty"`
	// NoTLS disables STARTTLS advertisement and negotiation.
	NoTLS bool `json:"noTls,omitempty"`
	// RequireTLS forces STARTTLS before SASL PLAIN even on loopback binds.
	RequireTLS bool `json:"requireTls,omitempty"`
	// AllowInsecureRemote permits plaintext SASL PLAIN on non-loopback binds.
	AllowInsecureRemote bool `json:"allowInsecureRemote,omitempty"`
}

func Default() Config {
	return Config{
		Domain:        DefaultDomain,
		Listen:        DefaultListen,
		DataDir:       "",
		ServerVersion: DefaultServerVersion,
		CompanyName:   DefaultCompanyName,
	}
}

// ConfigPath returns the per-user config file path (separate from all other apps).
func ConfigPath() string {
	base, err := os.UserConfigDir()
	if err != nil || base == "" {
		base = "."
	}
	return filepath.Join(base, "outpost-server", "config.json")
}

// DefaultDataDir returns the per-user data directory for the server.
func DefaultDataDir() string {
	if runtime.GOOS == "windows" {
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			return filepath.Join(local, "outpost-server", "data")
		}
	}
	if base, err := os.UserConfigDir(); err == nil && base != "" {
		return filepath.Join(base, "outpost-server", "data")
	}
	return "data"
}

func Load(path string) (Config, error) {
	cfg := Default()
	if strings.TrimSpace(path) == "" {
		path = ConfigPath()
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return cfg, nil
		}
		return cfg, err
	}
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return Default(), err
	}
	if strings.TrimSpace(cfg.Domain) == "" {
		cfg.Domain = DefaultDomain
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		cfg.Listen = DefaultListen
	}
	if strings.TrimSpace(cfg.ServerVersion) == "" {
		cfg.ServerVersion = DefaultServerVersion
	}
	if strings.TrimSpace(cfg.CompanyName) == "" {
		cfg.CompanyName = DefaultCompanyName
	}
	return cfg, nil
}

// Save writes the config file, creating parent directories as needed.
func Save(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		path = ConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o600)
}

func (c Config) ResolveDataDir() string {
	if strings.TrimSpace(c.DataDir) == "" {
		return DefaultDataDir()
	}
	return c.DataDir
}

func (c Config) DBPath() string {
	return filepath.Join(c.ResolveDataDir(), "outpost-server.db")
}

// UserJID returns the bare JID for a numeric server user id ("87@a").
func (c Config) UserJID(id int64) string {
	return strconv.FormatInt(id, 10) + "@" + c.Domain
}

// IsLoopbackAddr reports whether a host:port listen address targets loopback only.
func IsLoopbackAddr(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	host = strings.TrimSpace(host)
	if host == "" {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
