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
	Version              = "0.4.3"
	DefaultListen        = "0.0.0.0:15121"
	DefaultAdminListen   = "127.0.0.1:15123"
	DefaultDomain        = "a"
	DefaultServerVersion = "3.0.16.0"
	DefaultCompanyName   = "Outpost Server"
	// File relay ports (+1000 non-overlapping offset from Output Messenger
	// Server's 14122 TLS / 14127 plain relay ranges).
	DefaultRelayListen    = "0.0.0.0:15135"
	DefaultRelayTLSListen = "0.0.0.0:15122"
	DefaultMaxFileBytes   = 100 << 20 // 100 MiB
	DefaultMaxPhotoBytes  = 5 << 20   // 5 MiB
)

type Config struct {
	// Domain is the XMPP-style server domain used in JIDs (e.g. "a" => 87@a).
	Domain string `json:"domain"`
	// Listen is the client-facing XMPP-style listener address (0.0.0.0:15121 by default).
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
	// RelayListen is the plain SOCKS5 file relay listener (default 0.0.0.0:15135).
	RelayListen string `json:"relayListen,omitempty"`
	// RelayTLSListen is the TLS file relay listener (default 0.0.0.0:15122).
	RelayTLSListen string `json:"relayTlsListen,omitempty"`
	// PublicHost is the hostname/IP advertised in streamhost entries and disco
	// results. Empty derives it from RelayListen (127.0.0.1 fallback).
	PublicHost string `json:"publicHost,omitempty"`
	// MaxFileBytes caps a single transferred file (default 100 MiB).
	MaxFileBytes int64 `json:"maxFileBytes,omitempty"`
	// MaxPhotoBytes caps avatars/room photos (default 5 MiB).
	MaxPhotoBytes int64 `json:"maxPhotoBytes,omitempty"`
	// NoRelay disables the file relay listeners entirely.
	NoRelay bool `json:"noRelay,omitempty"`
	// AdminListen is the HTTP listen address for the embedded admin web UI.
	AdminListen string `json:"adminListen,omitempty"`
	// AdminTLS serves the embedded admin web UI over HTTPS using the server TLS cert.
	AdminTLS bool `json:"adminTls,omitempty"`
	// AllowPlaintextAdmin permits plain HTTP admin binds on non-loopback interfaces.
	AllowPlaintextAdmin bool `json:"allowPlaintextAdmin,omitempty"`
	// NoAdmin disables the embedded web admin HTTP server.
	NoAdmin bool `json:"noAdmin,omitempty"`
	// AutoStartServer controls whether the desktop manager starts XMPP on launch (nil => true).
	AutoStartServer *bool `json:"autoStartServer,omitempty"`
	// MinimizeToTray controls whether closing the desktop manager minimizes to tray (nil => true).
	MinimizeToTray *bool `json:"minimizeToTray,omitempty"`
	// IncludePrereleases opts into pre-release GitHub builds when checking for updates.
	IncludePrereleases bool `json:"includePrereleases,omitempty"`
}

func Default() Config {
	return Config{
		Domain:         DefaultDomain,
		Listen:         DefaultListen,
		DataDir:        "",
		ServerVersion:  DefaultServerVersion,
		CompanyName:    DefaultCompanyName,
		RelayListen:    DefaultRelayListen,
		RelayTLSListen: DefaultRelayTLSListen,
		MaxFileBytes:   DefaultMaxFileBytes,
		MaxPhotoBytes:  DefaultMaxPhotoBytes,
		AdminListen:    DefaultAdminListen,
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
	if strings.TrimSpace(cfg.RelayListen) == "" {
		cfg.RelayListen = DefaultRelayListen
	}
	if strings.TrimSpace(cfg.RelayTLSListen) == "" {
		cfg.RelayTLSListen = DefaultRelayTLSListen
	}
	if cfg.MaxFileBytes <= 0 {
		cfg.MaxFileBytes = DefaultMaxFileBytes
	}
	if cfg.MaxPhotoBytes <= 0 {
		cfg.MaxPhotoBytes = DefaultMaxPhotoBytes
	}
	if strings.TrimSpace(cfg.AdminListen) == "" {
		cfg.AdminListen = DefaultAdminListen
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

// RelayHost returns the host advertised in streamhost entries (publicHost if
// configured, else the RelayListen host, else 127.0.0.1).
func (c Config) RelayHost() string {
	return c.RelayHostForLocalAddr(nil)
}

// RelayHostForLocalAddr returns the streamhost address for a specific client
// connection. When PublicHost is unset and RelayListen is bound to a wildcard
// address (0.0.0.0 / ::), it uses the local IP the client connected to so
// localhost, LAN, and Tailscale clients each receive their reachable address.
func (c Config) RelayHostForLocalAddr(localAddr net.Addr) string {
	if h := strings.TrimSpace(c.PublicHost); h != "" {
		return h
	}
	if host, _, err := net.SplitHostPort(strings.TrimSpace(c.RelayListen)); err == nil {
		host = strings.TrimSpace(host)
		if host != "" && host != "0.0.0.0" && host != "::" && host != "[::]" {
			return host
		}
	}
	if localAddr != nil {
		if ta, ok := localAddr.(*net.TCPAddr); ok && ta.IP != nil && !ta.IP.IsUnspecified() {
			if ip4 := ta.IP.To4(); ip4 != nil {
				return ip4.String()
			}
			return ta.IP.String()
		}
	}
	return "127.0.0.1"
}

// NetworkAddress describes a reachable client connect address shown in the Admin UI.
type NetworkAddress struct {
	Label   string `json:"label"`
	Address string `json:"address"`
}

// DetectConnectAddresses returns reachable host:port endpoints for the active
// XMPP listener (Local, Tailscale, LAN, and optional PublicHost).
func DetectConnectAddresses(listenAddr, publicHost string) []NetworkAddress {
	host, port, err := net.SplitHostPort(strings.TrimSpace(listenAddr))
	if err != nil || port == "" {
		port = "15121"
		host = strings.TrimSpace(listenAddr)
	}
	var out []NetworkAddress
	seen := make(map[string]bool)
	add := func(label, addr string) {
		if addr == "" || seen[addr] {
			return
		}
		seen[addr] = true
		out = append(out, NetworkAddress{Label: label, Address: addr})
	}
	if pub := strings.TrimSpace(publicHost); pub != "" {
		add("Public", net.JoinHostPort(pub, port))
	}
	if host != "" && host != "0.0.0.0" && host != "::" && host != "[::]" {
		label := "Listen"
		if IsLoopbackAddr(net.JoinHostPort(host, port)) {
			label = "Local"
		}
		add(label, net.JoinHostPort(host, port))
		return out
	}

	// Wildcard bind: collect Tailscale (100.64.0.0/10) and LAN private IPv4s, plus Local.
	var tailscaleAddrs, lanAddrs []string
	if ifaces, err := net.InterfaceAddrs(); err == nil {
		for _, a := range ifaces {
			ipNet, ok := a.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip4 := ipNet.IP.To4()
			if ip4 == nil || ip4.IsLoopback() || ip4.IsLinkLocalUnicast() || ip4.IsUnspecified() {
				continue
			}
			if isTailscaleIP(ip4) {
				tailscaleAddrs = append(tailscaleAddrs, net.JoinHostPort(ip4.String(), port))
			} else if ip4.IsPrivate() {
				lanAddrs = append(lanAddrs, net.JoinHostPort(ip4.String(), port))
			}
		}
	}
	for _, a := range tailscaleAddrs {
		add("Tailscale", a)
	}
	for _, a := range lanAddrs {
		add("LAN", a)
	}
	add("Local", net.JoinHostPort("127.0.0.1", port))
	return out
}

func isTailscaleIP(ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	// Tailscale CGNAT range: 100.64.0.0/10 (100.64.0.0 - 100.127.255.255).
	return ip4[0] == 100 && ip4[1] >= 64 && ip4[1] <= 127
}

// RelayPort returns the plain relay port (15135 when unparsable).
func (c Config) RelayPort() int {
	return portOf(strings.TrimSpace(c.RelayListen), 15135)
}

// RelayTLSPort returns the TLS relay port (15122 when unparsable).
func (c Config) RelayTLSPort() int {
	return portOf(strings.TrimSpace(c.RelayTLSListen), 15122)
}

func portOf(addr string, fallback int) int {
	_, p, err := net.SplitHostPort(addr)
	if err != nil {
		return fallback
	}
	n, err := strconv.Atoi(strings.TrimSpace(p))
	if err != nil || n <= 0 {
		return fallback
	}
	return n
}

// ShouldAutoStartServer reports whether the desktop manager should start the
// XMPP server automatically on launch (defaults to true when unset).
func (c Config) ShouldAutoStartServer() bool {
	if c.AutoStartServer == nil {
		return true
	}
	return *c.AutoStartServer
}

// ShouldMinimizeToTray reports whether closing the desktop manager window
// should keep running in the system tray (defaults to true when unset).
func (c Config) ShouldMinimizeToTray() bool {
	if c.MinimizeToTray == nil {
		return true
	}
	return *c.MinimizeToTray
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
