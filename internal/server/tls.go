package server

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/config"
)

// TLSInfo describes the active or configured TLS certificate state for the admin API.
type TLSInfo struct {
	Enabled     bool     `json:"enabled"`
	Required    bool     `json:"required"`
	Source      string   `json:"source"`
	Subject     string   `json:"subject"`
	DNSNames    []string `json:"dnsNames"`
	IPAddresses []string `json:"ipAddresses"`
	SANs        []string `json:"sans"`
	NotBefore   string   `json:"notBefore"`
	NotAfter    string   `json:"notAfter"`
	Fingerprint string   `json:"fingerprint"`
	CertPath    string   `json:"certPath"`
}

// LoadOrGenerateTLSConfig loads a configured TLS certificate/key pair, or
// generates and persists a self-signed ECDSA cert/key under cfg.ResolveDataDir()
// when TLS is enabled. Returns (nil, nil) when cfg.NoTLS is true.
func LoadOrGenerateTLSConfig(cfg config.Config) (*tls.Config, error) {
	if cfg.NoTLS {
		return nil, nil
	}
	certPath := strings.TrimSpace(cfg.TLSCert)
	keyPath := strings.TrimSpace(cfg.TLSKey)
	if (certPath == "") != (keyPath == "") {
		return nil, errors.New("both -tls-cert and -tls-key must be provided together")
	}
	if certPath != "" {
		cert, err := tls.LoadX509KeyPair(certPath, keyPath)
		if err != nil {
			return nil, fmt.Errorf("load TLS key pair: %w", err)
		}
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}

	dir := cfg.ResolveDataDir()
	certPath = filepath.Join(dir, "tls.crt")
	keyPath = filepath.Join(dir, "tls.key")

	if cert, err := loadValidKeyPair(certPath, keyPath); err == nil {
		return &tls.Config{
			Certificates: []tls.Certificate{cert},
			MinVersion:   tls.VersionTLS12,
		}, nil
	}

	cert, err := generateSelfSignedCert(cfg, certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

func loadValidKeyPair(certPath, keyPath string) (tls.Certificate, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, err
	}
	if len(cert.Certificate) > 0 {
		leaf, err := x509.ParseCertificate(cert.Certificate[0])
		if err != nil {
			return tls.Certificate{}, err
		}
		if time.Now().After(leaf.NotAfter) {
			return tls.Certificate{}, errors.New("certificate expired")
		}
	}
	return cert, nil
}

func generateSelfSignedCert(cfg config.Config, certPath, keyPath string) (tls.Certificate, error) {
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return tls.Certificate{}, fmt.Errorf("create TLS data dir: %w", err)
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate ECDSA key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate cert serial: %w", err)
	}

	dnsNames := []string{"localhost"}
	if host, err := os.Hostname(); err == nil {
		host = strings.TrimSpace(host)
		if host != "" && !strings.EqualFold(host, "localhost") {
			dnsNames = append(dnsNames, host)
		}
	}
	ipAddrs := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seenIP := map[string]bool{"127.0.0.1": true, "::1": true}
	addIP := func(ip net.IP) {
		if ip == nil || ip.IsUnspecified() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
			return
		}
		if ip4 := ip.To4(); ip4 != nil {
			ip = ip4
		}
		key := ip.String()
		if !seenIP[key] {
			seenIP[key] = true
			ipAddrs = append(ipAddrs, ip)
		}
	}
	if pub := strings.TrimSpace(cfg.PublicHost); pub != "" {
		if ip := net.ParseIP(pub); ip != nil {
			addIP(ip)
		} else {
			dnsNames = append(dnsNames, pub)
		}
	}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipNet, ok := a.(*net.IPNet); ok {
				addIP(ipNet.IP)
			}
		}
	}
	org := strings.TrimSpace(cfg.CompanyName)
	if org == "" {
		org = config.DefaultCompanyName
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "outpost-server",
			Organization: []string{org},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(5, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ipAddrs,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create self-signed certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("marshal ECDSA key: %w", err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, fmt.Errorf("write TLS cert: %w", err)
	}
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		return tls.Certificate{}, fmt.Errorf("write TLS key: %w", err)
	}
	_ = os.Chmod(keyPath, 0o600)

	return tls.X509KeyPair(certPEM, keyPEM)
}

// RegenerateSelfSignedCert overwrites the managed self-signed certificate and
// private key under cfg.ResolveDataDir() and returns the new TLS config.
func RegenerateSelfSignedCert(cfg config.Config) (*tls.Config, error) {
	if cfg.NoTLS {
		return nil, errors.New("TLS is disabled in configuration")
	}
	if strings.TrimSpace(cfg.TLSCert) != "" || strings.TrimSpace(cfg.TLSKey) != "" {
		return nil, errors.New("cannot regenerate certificate when custom tlsCert/tlsKey is configured")
	}
	dir := cfg.ResolveDataDir()
	certPath := filepath.Join(dir, "tls.crt")
	keyPath := filepath.Join(dir, "tls.key")
	cert, err := generateSelfSignedCert(cfg, certPath, keyPath)
	if err != nil {
		return nil, err
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// InspectTLSConfig returns certificate metadata for the active TLS config (or
// the on-disk certificate when tc is nil and TLS is enabled).
func InspectTLSConfig(cfg config.Config, tc *tls.Config) TLSInfo {
	required := cfg.RequireTLS || (!config.IsLoopbackAddr(cfg.Listen) && !cfg.AllowInsecureRemote)
	info := TLSInfo{
		Required:    required,
		Source:      "disabled",
		DNSNames:    []string{},
		IPAddresses: []string{},
		SANs:        []string{},
	}
	if cfg.NoTLS {
		return info
	}
	customCert := strings.TrimSpace(cfg.TLSCert)
	if customCert != "" {
		info.Source = "custom"
		info.CertPath = customCert
	} else {
		info.Source = "auto"
		info.CertPath = filepath.Join(cfg.ResolveDataDir(), "tls.crt")
	}

	var leaf *x509.Certificate
	if tc != nil && len(tc.Certificates) > 0 {
		cert := tc.Certificates[0]
		if cert.Leaf != nil {
			leaf = cert.Leaf
		} else if len(cert.Certificate) > 0 {
			if parsed, err := x509.ParseCertificate(cert.Certificate[0]); err == nil {
				leaf = parsed
			}
		}
	}
	if leaf == nil && info.CertPath != "" {
		if raw, err := os.ReadFile(info.CertPath); err == nil {
			if blk, _ := pem.Decode(raw); blk != nil {
				if parsed, err := x509.ParseCertificate(blk.Bytes); err == nil {
					leaf = parsed
				}
			}
		}
	}
	if leaf == nil {
		return info
	}

	info.Enabled = true
	info.Subject = leaf.Subject.String()
	if len(leaf.DNSNames) > 0 {
		info.DNSNames = append([]string(nil), leaf.DNSNames...)
	}
	if len(leaf.IPAddresses) > 0 {
		ips := make([]string, 0, len(leaf.IPAddresses))
		for _, ip := range leaf.IPAddresses {
			ips = append(ips, ip.String())
		}
		info.IPAddresses = ips
	}
	sans := make([]string, 0, len(info.DNSNames)+len(info.IPAddresses))
	sans = append(sans, info.DNSNames...)
	sans = append(sans, info.IPAddresses...)
	info.SANs = sans
	info.NotBefore = leaf.NotBefore.UTC().Format(time.RFC3339)
	info.NotAfter = leaf.NotAfter.UTC().Format(time.RFC3339)
	sum := sha256.Sum256(leaf.Raw)
	parts := make([]string, len(sum))
	for i, b := range sum {
		parts[i] = fmt.Sprintf("%02X", b)
	}
	info.Fingerprint = strings.Join(parts, ":")
	return info
}
