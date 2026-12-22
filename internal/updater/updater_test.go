package updater

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSemverAndOfferLogic(t *testing.T) {
	if !IsNewerVersion("0.4.1", "0.4.0") {
		t.Fatal("expected 0.4.1 > 0.4.0")
	}
	if IsNewerVersion("0.4.0", "0.4.0") {
		t.Fatal("expected equal versions not newer")
	}
	if !IsNewerVersion("0.4.1", "0.4.1-beta.1") {
		t.Fatal("expected stable > beta")
	}
	if !IsNewerVersion("0.4.1-beta.2", "0.4.1-beta.1") {
		t.Fatal("expected beta.2 > beta.1")
	}
	if !ShouldOfferRelease("0.4.0", "0.4.1-beta.1", false, false) {
		t.Fatal("expected stable escape hatch when leaving prerelease channel")
	}
	if ShouldOfferRelease("0.4.0", "0.4.1-beta.1", true, false) {
		t.Fatal("should not downgrade when prereleases are enabled")
	}
}

func TestCheckSelectsManagerAssetAndUsesETagAndFallback(t *testing.T) {
	var hits int
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		if r.Header.Get("If-None-Match") == `"v042"` {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if r.URL.Path == "/repos/angelolandingin-dev/outpost-server/releases/latest" {
			w.Header().Set("ETag", `"v042"`)
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.4.2",
				Body:    "## New\n- Auto update",
				HTMLURL: "https://github.com/angelolandingin-dev/outpost-server/releases/tag/v0.4.2",
				Assets: []githubAsset{
					{Name: "Outpost-Server-Setup-v0.4.2.exe", Size: 100, BrowserDownloadURL: "https://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/Outpost-Server-Setup-v0.4.2.exe"},
					{Name: "outpost-server-windows-amd64.exe", Size: 200, BrowserDownloadURL: "https://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/outpost-server-windows-amd64.exe"},
					{Name: ManagerAssetName, Size: 300, BrowserDownloadURL: "https://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/" + ManagerAssetName},
				},
			})
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer apiSrv.Close()

	c := NewClient()
	c.APIBaseURL = apiSrv.URL
	c.HTTPClient = apiSrv.Client()

	info := c.Check(context.Background(), "0.4.1", false, false)
	if !info.HasUpdate || info.LatestVersion != "0.4.2" {
		t.Fatalf("unexpected info: %+v", info)
	}
	if info.AssetName != ManagerAssetName {
		t.Fatalf("picked wrong asset %q, want %q", info.AssetName, ManagerAssetName)
	}

	// Second call hits 304 ETag cache.
	info2 := c.Check(context.Background(), "0.4.1", false, false)
	if !info2.HasUpdate || info2.AssetName != ManagerAssetName || hits != 2 {
		t.Fatalf("unexpected cached info: %+v hits=%d", info2, hits)
	}

	// Rate-limited API falls back to HEAD /releases/latest redirect (stable) or releases.atom (prerelease).
	rateLimitedAPI := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	}))
	defer rateLimitedAPI.Close()
	webSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/angelolandingin-dev/outpost-server/releases/latest":
			w.Header().Set("Location", "https://github.com/angelolandingin-dev/outpost-server/releases/tag/v0.4.5")
			w.WriteHeader(http.StatusFound)
		case "/angelolandingin-dev/outpost-server/releases.atom":
			w.Header().Set("Content-Type", "application/atom+xml")
			_, _ = w.Write([]byte(`<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>tag:github.com,2008:Repository/1/v0.5.0-beta.1</id>
    <updated>2026-12-22T01:05:00Z</updated>
    <link rel="alternate" href="https://github.com/angelolandingin-dev/outpost-server/releases/tag/v0.5.0-beta.1"/>
  </entry>
  <entry>
    <id>tag:github.com,2008:Repository/1/v0.4.5</id>
    <updated>2026-12-20T01:05:00Z</updated>
    <link rel="alternate" href="https://github.com/angelolandingin-dev/outpost-server/releases/tag/v0.4.5"/>
  </entry>
</feed>`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer webSrv.Close()

	c2 := NewClient()
	c2.APIBaseURL = rateLimitedAPI.URL
	c2.WebBaseURL = webSrv.URL
	fb := c2.Check(context.Background(), "0.4.1", false, true)
	if !fb.HasUpdate || fb.LatestVersion != "0.4.5" || fb.AssetName != ManagerAssetName {
		t.Fatalf("unexpected fallback info: %+v", fb)
	}
	fbPre := c2.Check(context.Background(), "0.4.5", true, true)
	if !fbPre.HasUpdate || fbPre.LatestVersion != "0.5.0-beta.1" || !fbPre.IsPrerelease || fbPre.AssetName != ManagerAssetName {
		t.Fatalf("unexpected prerelease atom fallback info: %+v", fbPre)
	}
}

func TestDownloadAndApplyVerifiesPEAndChecksumAndSwaps(t *testing.T) {
	payload := append([]byte("MZ"), []byte("new-manager-binary-payload")...)
	sum := sha256.Sum256(payload)
	goodHash := hex.EncodeToString(sum[:])

	var badChecksum bool
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ManagerAssetName):
			_, _ = w.Write(payload)
		case strings.HasSuffix(r.URL.Path, "SHA256SUMS.txt"):
			h := goodHash
			if badChecksum {
				h = strings.Repeat("0", 64)
			}
			_, _ = w.Write([]byte(h + "  " + ManagerAssetName + "\n"))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dlSrv.Close()

	u, _ := url.Parse(dlSrv.URL)
	c := NewClient()
	c.HTTPClient = dlSrv.Client()
	c.AllowedHosts = []string{u.Host}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "OutpostServerManager.exe")
	if err := os.WriteFile(exePath, []byte("MZold"), 0o755); err != nil {
		t.Fatal(err)
	}

	// Bad checksum must reject and preserve original exe.
	badChecksum = true
	dlURL := dlSrv.URL + "/releases/download/v0.4.2/" + ManagerAssetName
	if err := c.downloadAndApplyToPath(context.Background(), dlURL, exePath, nil, nil, nil, false); err == nil {
		t.Fatal("expected checksum failure")
	}
	gotOld, _ := os.ReadFile(exePath)
	if string(gotOld) != "MZold" {
		t.Fatalf("original binary modified on failed checksum: %q", gotOld)
	}

	// Good checksum swaps binary cleanly and calls beforeExit.
	badChecksum = false
	beforeCalled := false
	var stages []string
	err := c.downloadAndApplyToPath(context.Background(), dlURL, exePath, func(p Progress) {
		if len(stages) == 0 || stages[len(stages)-1] != p.Stage {
			stages = append(stages, p.Stage)
		}
	}, func() {
		beforeCalled = true
	}, nil, false)
	if err != nil {
		t.Fatalf("downloadAndApplyToPath: %v", err)
	}
	if !beforeCalled {
		t.Fatal("expected beforeExit callback")
	}
	gotNew, _ := os.ReadFile(exePath)
	if string(gotNew) != string(payload) {
		t.Fatalf("swapped binary mismatch: got %q", gotNew)
	}
	gotBackup, _ := os.ReadFile(exePath + ".old")
	if string(gotBackup) != "MZold" {
		t.Fatalf("expected .old backup, got %q", gotBackup)
	}
	if len(stages) < 3 || stages[len(stages)-1] != "restarting" {
		t.Fatalf("unexpected stages: %v", stages)
	}
}

func TestDownloadAndApplyFailsClosedOnChecksumAndRedirectsAndSize(t *testing.T) {
	payload := append([]byte("MZ"), []byte("new-manager-binary-payload")...)
	sum := sha256.Sum256(payload)
	goodHash := hex.EncodeToString(sum[:])

	evilSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer evilSrv.Close()

	mode := "missing-sums"
	dlSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasSuffix(r.URL.Path, ManagerAssetName):
			if mode == "redirect-evil" {
				http.Redirect(w, r, evilSrv.URL+"/payload.exe", http.StatusFound)
				return
			}
			_, _ = w.Write(payload)
		case strings.HasSuffix(r.URL.Path, "SHA256SUMS.txt"):
			switch mode {
			case "missing-sums":
				w.WriteHeader(http.StatusNotFound)
			case "missing-entry":
				_, _ = w.Write([]byte(goodHash + "  some-other-file.exe\n"))
			case "redirect-sums-evil":
				http.Redirect(w, r, evilSrv.URL+"/SHA256SUMS.txt", http.StatusFound)
			default:
				_, _ = w.Write([]byte(goodHash + "  " + ManagerAssetName + "\n"))
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer dlSrv.Close()

	u, _ := url.Parse(dlSrv.URL)
	c := NewClient()
	c.HTTPClient = dlSrv.Client()
	c.AllowedHosts = []string{u.Host}

	dir := t.TempDir()
	exePath := filepath.Join(dir, "OutpostServerManager.exe")
	if err := os.WriteFile(exePath, []byte("MZold"), 0o755); err != nil {
		t.Fatal(err)
	}
	dlURL := dlSrv.URL + "/releases/download/v0.4.2/" + ManagerAssetName

	for _, tc := range []string{"missing-sums", "missing-entry", "redirect-evil", "redirect-sums-evil"} {
		mode = tc
		if err := c.downloadAndApplyToPath(context.Background(), dlURL, exePath, nil, nil, nil, false); err == nil {
			t.Fatalf("case %q: expected failure, got nil", tc)
		}
		if _, err := os.Stat(exePath + ".new"); !os.IsNotExist(err) {
			t.Fatalf("case %q: leftover .new file not deleted", tc)
		}
		gotOld, _ := os.ReadFile(exePath)
		if string(gotOld) != "MZold" {
			t.Fatalf("case %q: original exe altered: %q", tc, gotOld)
		}
	}

	// Size cap rejects oversized downloads and deletes temp file.
	mode = "ok"
	c.MaxBytes = 8
	if err := c.downloadAndApplyToPath(context.Background(), dlURL, exePath, nil, nil, nil, false); err == nil {
		t.Fatal("expected size cap error")
	}
	if _, err := os.Stat(exePath + ".new"); !os.IsNotExist(err) {
		t.Fatal("leftover .new file after size cap rejection")
	}
}

func TestDownloadAndRedirectAllowlistPolicy(t *testing.T) {
	c := NewClient()
	good := "https://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/" + ManagerAssetName
	if !c.IsAllowedDownloadURL(good) {
		t.Fatalf("expected %q allowed", good)
	}
	badURLs := []string{
		"http://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/" + ManagerAssetName,
		"https://github.com/attacker/evil/releases/download/v0.4.2/" + ManagerAssetName,
		"https://github.com/angelolandingin-dev/outpost-server/releases/download/v0.4.2/../../evil.exe",
		"https://evil.example/Outpost-Server-Manager-windows-amd64.exe",
		good + "?x=1",
	}
	for _, raw := range badURLs {
		if c.IsAllowedDownloadURL(raw) {
			t.Fatalf("expected %q rejected", raw)
		}
	}
	for _, host := range []string{
		"https://github.com/a/b",
		"https://objects.githubusercontent.com/x",
		"https://release-assets.githubusercontent.com/x",
		"https://github-releases.githubusercontent.com/x",
	} {
		u, _ := url.Parse(host)
		if !c.isAllowedRedirectURL(u) {
			t.Fatalf("expected redirect host %q allowed", host)
		}
	}
	for _, host := range []string{
		"http://objects.githubusercontent.com/x",
		"https://evil.example/x",
	} {
		u, _ := url.Parse(host)
		if c.isAllowedRedirectURL(u) {
			t.Fatalf("expected redirect host %q rejected", host)
		}
	}
}
