package config

import (
	"net"
	"path/filepath"
	"testing"
)

func TestDefaultsAndSaveLoad(t *testing.T) {
	def := Default()
	if def.Listen != "0.0.0.0:15121" {
		t.Fatalf("default Listen = %q, want 0.0.0.0:15121", def.Listen)
	}
	if def.RelayTLSListen != "0.0.0.0:15122" || def.RelayListen != "0.0.0.0:15135" {
		t.Fatalf("default relays = %q / %q", def.RelayTLSListen, def.RelayListen)
	}
	if def.AdminListen != DefaultAdminListen || def.AdminTLS {
		t.Fatalf("default AdminListen=%q AdminTLS=%v, want %q / false", def.AdminListen, def.AdminTLS, DefaultAdminListen)
	}
	if !def.ShouldAutoStartServer() || !def.ShouldMinimizeToTray() {
		t.Fatalf("nil desktop bool pointers should default to true")
	}
	if def.Domain != "a" {
		t.Fatalf("default Domain = %q, want a", def.Domain)
	}
	if def.ServerVersion != "3.0.16.0" {
		t.Fatalf("default ServerVersion = %q, want 3.0.16.0", def.ServerVersion)
	}
	if got := def.UserJID(87); got != "87@a" {
		t.Fatalf("UserJID(87) = %q, want 87@a", got)
	}

	p := filepath.Join(t.TempDir(), "sub", "config.json")
	cfg := Default()
	cfg.CompanyName = "Acme"
	cfg.RequireTLS = true
	f := false
	cfg.AutoStartServer = &f
	cfg.MinimizeToTray = &f
	cfg.NoAdmin = true
	cfg.AdminListen = "127.0.0.1:16000"
	cfg.AdminTLS = true
	if err := Save(p, cfg); err != nil {
		t.Fatalf("Save: %v", err)
	}
	loaded, err := Load(p)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if loaded.CompanyName != "Acme" || !loaded.RequireTLS || loaded.Listen != DefaultListen {
		t.Fatalf("loaded mismatch: %+v", loaded)
	}
	if loaded.AdminListen != "127.0.0.1:16000" || !loaded.AdminTLS || !loaded.NoAdmin || loaded.ShouldAutoStartServer() || loaded.ShouldMinimizeToTray() {
		t.Fatalf("loaded admin/desktop mismatch: %+v", loaded)
	}
}

func TestIsLoopbackAddr(t *testing.T) {
	cases := []struct {
		addr string
		want bool
	}{
		{"127.0.0.1:15121", true},
		{"127.0.0.1:0", true},
		{"[::1]:15121", true},
		{"localhost:15121", true},
		{":15121", false},
		{"0.0.0.0:15121", false},
		{"[::]:15121", false},
		{"192.168.1.10:15121", false},
		{"badaddr", false},
	}
	for _, tc := range cases {
		if got := IsLoopbackAddr(tc.addr); got != tc.want {
			t.Errorf("IsLoopbackAddr(%q) = %v, want %v", tc.addr, got, tc.want)
		}
	}
}

func TestRelayHostForLocalAddrAndDetectConnectAddresses(t *testing.T) {
	cfg := Default()
	tsAddr := &net.TCPAddr{IP: net.ParseIP("100.70.187.122"), Port: 15121}
	lanAddr := &net.TCPAddr{IP: net.ParseIP("192.168.1.50"), Port: 15121}
	if got := cfg.RelayHostForLocalAddr(tsAddr); got != "100.70.187.122" {
		t.Fatalf("Tailscale relay host = %q, want 100.70.187.122", got)
	}
	if got := cfg.RelayHostForLocalAddr(lanAddr); got != "192.168.1.50" {
		t.Fatalf("LAN relay host = %q, want 192.168.1.50", got)
	}
	cfg.PublicHost = "chat.vertex.ts.net"
	if got := cfg.RelayHostForLocalAddr(lanAddr); got != "chat.vertex.ts.net" {
		t.Fatalf("PublicHost override = %q, want chat.vertex.ts.net", got)
	}

	addrs := DetectConnectAddresses("0.0.0.0:15121", "")
	if len(addrs) == 0 {
		t.Fatal("expected at least Local address")
	}
	foundLocal := false
	for _, a := range addrs {
		if a.Address == "127.0.0.1:15121" {
			foundLocal = true
		}
	}
	if !foundLocal {
		t.Fatalf("expected 127.0.0.1:15121 in %+v", addrs)
	}
}
