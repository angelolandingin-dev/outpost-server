// Package config holds Outpost Server runtime settings.
//
// Outpost Server is an independent clean-room implementation of the Output
// Messenger server protocol (XMPP-style TCP stream on port 14121). It keeps its
// own config and data files under its own directories so it can run on the same
// machine as Output Messenger Server, Output Messenger and Outpost without any
// path or port collisions.
package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

type Config struct {
	// Domain is the XMPP-style server domain used in JIDs (e.g. "a" => 87@a).
	Domain string `json:"domain"`
	// Listen is the client-facing XMPP-style listener address (port 14121 by default).
	Listen string `json:"listen"`
	// DataDir stores the server database, uploaded files and logs.
	DataDir string `json:"dataDir"`
	// ServerVersion is advertised to clients in the SASL success detail string.
	ServerVersion string `json:"serverVersion"`
	// CompanyName is a display label for logs/admin output.
	CompanyName string `json:"companyName"`
}

func Default() Config {
	return Config{
		Domain:        "a",
		Listen:        ":14121",
		DataDir:       "",
		ServerVersion: "3.0.16",
		CompanyName:   "Outpost Server",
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
		cfg.Domain = "a"
	}
	if strings.TrimSpace(cfg.Listen) == "" {
		cfg.Listen = ":14121"
	}
	if strings.TrimSpace(cfg.ServerVersion) == "" {
		cfg.ServerVersion = "3.0.16"
	}
	return cfg, nil
}

// Save writes the config file, creating parent directories as needed.
func Save(path string, cfg Config) error {
	if strings.TrimSpace(path) == "" {
		path = ConfigPath()
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, raw, 0o644)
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
	return itoa(id) + "@" + c.Domain
}

func itoa(v int64) string {
	if v == 0 {
		return "0"
	}
	neg := v < 0
	if neg {
		v = -v
	}
	var b [24]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
