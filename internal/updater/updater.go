// Package updater checks GitHub Releases for Outpost Server updates and
// performs atomic in-place self-updates for Outpost Server Manager on Windows.
package updater

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	DefaultOwner     = "angelolandingin-dev"
	DefaultRepo      = "outpost-server"
	ManagerAssetName = "Outpost-Server-Manager-windows-amd64.exe"
	MaxDownloadBytes = 256 << 20 // 256 MiB
)

// Info describes the latest available release relative to the running build.
type Info struct {
	CurrentVersion string `json:"currentVersion"`
	LatestVersion  string `json:"latestVersion"`
	HasUpdate      bool   `json:"hasUpdate"`
	IsPrerelease   bool   `json:"isPrerelease"`
	ReleaseURL     string `json:"releaseUrl"`
	ReleaseNotes   string `json:"releaseNotes"`
	DownloadURL    string `json:"downloadUrl"`
	AssetName      string `json:"assetName"`
	AssetSize      int64  `json:"assetSize"`
	PublishedAt    string `json:"publishedAt"`
	CheckedAt      string `json:"checkedAt"`
	CanApply       bool   `json:"canApply"`
	Error          string `json:"error,omitempty"`
}

// Progress reports live download/apply status to the UI.
type Progress struct {
	Active          bool   `json:"active"`
	Stage           string `json:"stage"` // idle, downloading, verifying, installing, restarting, error
	BytesDownloaded int64  `json:"bytesDownloaded"`
	TotalBytes      int64  `json:"totalBytes"`
	Percent         int    `json:"percent"`
	Error           string `json:"error,omitempty"`
}

type githubAsset struct {
	Name               string `json:"name"`
	Size               int64  `json:"size"`
	BrowserDownloadURL string `json:"browser_download_url"`
}

type githubRelease struct {
	TagName     string        `json:"tag_name"`
	Name        string        `json:"name"`
	Body        string        `json:"body"`
	Draft       bool          `json:"draft"`
	Prerelease  bool          `json:"prerelease"`
	HTMLURL     string        `json:"html_url"`
	PublishedAt string        `json:"published_at"`
	Assets      []githubAsset `json:"assets"`
}

type cacheEntry struct {
	etag string
	info Info
}

// Client queries GitHub Releases with ETag caching and redirect fallback.
type Client struct {
	Owner        string
	Repo         string
	APIBaseURL   string // default https://api.github.com
	WebBaseURL   string // default https://github.com
	HTTPClient   *http.Client
	AllowedHosts []string // overrides default GitHub download hosts (for tests)
	MaxBytes     int64    // overrides MaxDownloadBytes when > 0 (for tests)

	mu    sync.Mutex
	cache map[bool]cacheEntry
}

// NewClient returns a release updater configured for Outpost Server.
func NewClient() *Client {
	return &Client{
		Owner:      DefaultOwner,
		Repo:       DefaultRepo,
		APIBaseURL: "https://api.github.com",
		WebBaseURL: "https://github.com",
		cache:      make(map[bool]cacheEntry),
	}
}

func (c *Client) owner() string {
	if strings.TrimSpace(c.Owner) != "" {
		return c.Owner
	}
	return DefaultOwner
}

func (c *Client) repo() string {
	if strings.TrimSpace(c.Repo) != "" {
		return c.Repo
	}
	return DefaultRepo
}

func (c *Client) apiBase() string {
	if strings.TrimSpace(c.APIBaseURL) != "" {
		return strings.TrimRight(c.APIBaseURL, "/")
	}
	return "https://api.github.com"
}

func (c *Client) webBase() string {
	if strings.TrimSpace(c.WebBaseURL) != "" {
		return strings.TrimRight(c.WebBaseURL, "/")
	}
	return "https://github.com"
}

func (c *Client) httpClient(timeout time.Duration) *http.Client {
	if c.HTTPClient != nil {
		return c.HTTPClient
	}
	return &http.Client{Timeout: timeout}
}

func (c *Client) maxDownloadBytes() int64 {
	if c.MaxBytes > 0 {
		return c.MaxBytes
	}
	return MaxDownloadBytes
}

func (c *Client) downloadHTTPClient(timeout time.Duration) *http.Client {
	dl := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return errors.New("too many redirects")
			}
			if !c.isAllowedRedirectURL(req.URL) {
				return fmt.Errorf("refusing redirect to untrusted host %q", req.URL.Host)
			}
			return nil
		},
	}
	if c.HTTPClient != nil && c.HTTPClient.Transport != nil {
		dl.Transport = c.HTTPClient.Transport
	}
	return dl
}

func (c *Client) isAllowedRedirectURL(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	if len(c.AllowedHosts) > 0 {
		if !strings.EqualFold(u.Scheme, "https") && !strings.EqualFold(u.Scheme, "http") {
			return false
		}
		for _, h := range c.AllowedHosts {
			if strings.EqualFold(u.Host, h) {
				return true
			}
		}
		return false
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "github.com" ||
		host == "objects.githubusercontent.com" ||
		host == "release-assets.githubusercontent.com" ||
		host == "github-releases.githubusercontent.com"
}

// IsAllowedDownloadURL reports whether raw is a valid release download URL
// pinned to this client's configured GitHub repository (or test AllowedHosts).
func (c *Client) IsAllowedDownloadURL(raw string) bool {
	return c.isAllowedDownloadURL(raw)
}

func (c *Client) isAllowedDownloadURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !c.isAllowedRedirectURL(u) {
		return false
	}
	if len(c.AllowedHosts) > 0 {
		return true
	}
	if !strings.EqualFold(u.Hostname(), "github.com") {
		return false
	}
	if u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	prefix := fmt.Sprintf("/%s/%s/releases/download/", c.owner(), c.repo())
	if !strings.HasPrefix(u.Path, prefix) {
		return false
	}
	rest := strings.TrimPrefix(u.Path, prefix)
	segs := strings.Split(rest, "/")
	if len(segs) != 2 || segs[0] == "" || segs[1] == "" || segs[0] == "." || segs[0] == ".." || segs[1] == "." || segs[1] == ".." {
		return false
	}
	return true
}

// Check queries GitHub Releases for the latest available version.
func (c *Client) Check(ctx context.Context, currentVersion string, includePrereleases, force bool) Info {
	cur := strings.TrimSpace(strings.TrimPrefix(currentVersion, "v"))
	info := Info{
		CurrentVersion: cur,
		CheckedAt:      time.Now().UTC().Format(time.RFC3339),
		ReleaseURL:     fmt.Sprintf("%s/%s/%s/releases", c.webBase(), c.owner(), c.repo()),
	}

	c.mu.Lock()
	if c.cache == nil {
		c.cache = make(map[bool]cacheEntry)
	}
	cached := c.cache[includePrereleases]
	c.mu.Unlock()

	apiURL := fmt.Sprintf("%s/repos/%s/%s/releases/latest", c.apiBase(), c.owner(), c.repo())
	if includePrereleases {
		apiURL = fmt.Sprintf("%s/repos/%s/%s/releases?per_page=20", c.apiBase(), c.owner(), c.repo())
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		info.Error = err.Error()
		return info
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", fmt.Sprintf("OutpostServer/%s", cur))
	if !force && cached.etag != "" {
		req.Header.Set("If-None-Match", cached.etag)
	}

	resp, err := c.httpClient(15 * time.Second).Do(req)
	if err != nil {
		if fallback, ok := c.fetchViaWebFallback(ctx, info, includePrereleases); ok {
			return fallback
		}
		info.Error = fmt.Sprintf("update check failed: %v", err)
		return info
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && cached.info.LatestVersion != "" {
		out := cached.info
		out.CurrentVersion = cur
		out.CheckedAt = info.CheckedAt
		out.HasUpdate = ShouldOfferRelease(out.LatestVersion, cur, includePrereleases, out.IsPrerelease)
		out.Error = ""
		return out
	}
	if resp.StatusCode == http.StatusNotFound {
		info.LatestVersion = cur
		return info
	}
	if resp.StatusCode != http.StatusOK {
		if fallback, ok := c.fetchViaWebFallback(ctx, info, includePrereleases); ok {
			return fallback
		}
		info.Error = fmt.Sprintf("GitHub API returned status %d", resp.StatusCode)
		return info
	}

	var chosen githubRelease
	if includePrereleases {
		var rels []githubRelease
		if err := json.NewDecoder(resp.Body).Decode(&rels); err != nil {
			if fallback, ok := c.fetchViaWebFallback(ctx, info, includePrereleases); ok {
				return fallback
			}
			info.Error = fmt.Sprintf("failed to decode releases: %v", err)
			return info
		}
		found := false
		for _, r := range rels {
			if r.Draft || strings.TrimSpace(r.TagName) == "" {
				continue
			}
			if !found || IsNewerVersion(strings.TrimPrefix(r.TagName, "v"), strings.TrimPrefix(chosen.TagName, "v")) {
				chosen = r
				found = true
			}
		}
		if !found {
			info.LatestVersion = cur
			return info
		}
	} else {
		if err := json.NewDecoder(resp.Body).Decode(&chosen); err != nil {
			if fallback, ok := c.fetchViaWebFallback(ctx, info, includePrereleases); ok {
				return fallback
			}
			info.Error = fmt.Sprintf("failed to decode release: %v", err)
			return info
		}
	}

	info = c.populateFromRelease(info, chosen, includePrereleases)
	if etag := strings.TrimSpace(resp.Header.Get("ETag")); etag != "" {
		c.mu.Lock()
		c.cache[includePrereleases] = cacheEntry{etag: etag, info: info}
		c.mu.Unlock()
	}
	return info
}

type githubAtomFeed struct {
	Entries []githubAtomEntry `xml:"entry"`
}

type githubAtomEntry struct {
	ID      string           `xml:"id"`
	Updated string           `xml:"updated"`
	Links   []githubAtomLink `xml:"link"`
}

type githubAtomLink struct {
	Href string `xml:"href,attr"`
}

func extractTagFromAtomEntry(e githubAtomEntry) string {
	const marker = "/releases/tag/"
	for _, l := range e.Links {
		if idx := strings.Index(l.Href, marker); idx != -1 {
			tag := strings.TrimSpace(l.Href[idx+len(marker):])
			if q := strings.IndexAny(tag, "?#/"); q != -1 {
				tag = tag[:q]
			}
			if tag != "" {
				return tag
			}
		}
	}
	if idx := strings.LastIndex(e.ID, "/"); idx != -1 {
		return strings.TrimSpace(e.ID[idx+1:])
	}
	return ""
}

func (c *Client) fetchViaWebFallback(ctx context.Context, info Info, includePrereleases bool) (Info, bool) {
	if includePrereleases {
		return c.fetchViaAtom(ctx, info, true)
	}
	return c.fetchViaRedirect(ctx, info, false)
}

func (c *Client) fetchViaAtom(ctx context.Context, info Info, includePrereleases bool) (Info, bool) {
	atomURL := fmt.Sprintf("%s/%s/%s/releases.atom", c.webBase(), c.owner(), c.repo())
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, atomURL, nil)
	if err != nil {
		return info, false
	}
	req.Header.Set("Accept", "application/atom+xml, application/xml")
	req.Header.Set("User-Agent", fmt.Sprintf("OutpostServer/%s", info.CurrentVersion))
	resp, err := c.httpClient(12 * time.Second).Do(req)
	if err != nil {
		return info, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return info, false
	}
	var feed githubAtomFeed
	if err := xml.NewDecoder(io.LimitReader(resp.Body, 512*1024)).Decode(&feed); err != nil {
		return info, false
	}
	var bestTag, bestUpdated string
	for _, entry := range feed.Entries {
		tag := extractTagFromAtomEntry(entry)
		if tag == "" {
			continue
		}
		if bestTag == "" || IsNewerVersion(strings.TrimPrefix(tag, "v"), strings.TrimPrefix(bestTag, "v")) {
			bestTag = tag
			bestUpdated = strings.TrimSpace(entry.Updated)
		}
	}
	if bestTag == "" {
		return info, false
	}
	ver := strings.TrimPrefix(bestTag, "v")
	info.LatestVersion = ver
	info.IsPrerelease = strings.Contains(ver, "-")
	info.PublishedAt = bestUpdated
	info.ReleaseURL = fmt.Sprintf("%s/%s/%s/releases/tag/%s", c.webBase(), c.owner(), c.repo(), bestTag)
	info.DownloadURL = fmt.Sprintf("%s/%s/%s/releases/download/%s/%s", c.webBase(), c.owner(), c.repo(), bestTag, ManagerAssetName)
	info.AssetName = ManagerAssetName
	info.HasUpdate = ShouldOfferRelease(ver, info.CurrentVersion, includePrereleases, info.IsPrerelease)
	info.Error = ""
	if info.HasUpdate {
		info.ReleaseNotes = fmt.Sprintf("Outpost Server %s is available. View full release notes on GitHub.", bestTag)
	}
	return info, true
}

func (c *Client) fetchViaRedirect(ctx context.Context, info Info, includePrereleases bool) (Info, bool) {
	webURL := fmt.Sprintf("%s/%s/%s/releases/latest", c.webBase(), c.owner(), c.repo())
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, webURL, nil)
	if err != nil {
		return info, false
	}
	req.Header.Set("User-Agent", fmt.Sprintf("OutpostServer/%s", info.CurrentVersion))
	noRedirect := &http.Client{
		Timeout: 12 * time.Second,
		CheckRedirect: func(_ *http.Request, _ []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if c.HTTPClient != nil && c.HTTPClient.Transport != nil {
		noRedirect.Transport = c.HTTPClient.Transport
	}
	resp, err := noRedirect.Do(req)
	if err != nil {
		return info, false
	}
	_ = resp.Body.Close()
	loc := strings.TrimSpace(resp.Header.Get("Location"))
	const marker = "/releases/tag/"
	idx := strings.Index(loc, marker)
	if idx == -1 {
		return info, false
	}
	tag := strings.TrimSpace(loc[idx+len(marker):])
	if q := strings.IndexAny(tag, "?#/"); q != -1 {
		tag = tag[:q]
	}
	if tag == "" {
		return info, false
	}
	ver := strings.TrimPrefix(tag, "v")
	info.LatestVersion = ver
	info.ReleaseURL = fmt.Sprintf("%s/%s/%s/releases/tag/%s", c.webBase(), c.owner(), c.repo(), tag)
	info.DownloadURL = fmt.Sprintf("%s/%s/%s/releases/download/%s/%s", c.webBase(), c.owner(), c.repo(), tag, ManagerAssetName)
	info.AssetName = ManagerAssetName
	info.HasUpdate = ShouldOfferRelease(ver, info.CurrentVersion, includePrereleases, false)
	info.Error = ""
	if info.HasUpdate {
		info.ReleaseNotes = fmt.Sprintf("Outpost Server %s is available. View full release notes on GitHub.", tag)
	}
	return info, true
}

func (c *Client) populateFromRelease(info Info, rel githubRelease, includePrereleases bool) Info {
	info.LatestVersion = strings.TrimPrefix(strings.TrimSpace(rel.TagName), "v")
	info.IsPrerelease = rel.Prerelease || strings.Contains(info.LatestVersion, "-")
	if strings.TrimSpace(rel.HTMLURL) != "" {
		info.ReleaseURL = rel.HTMLURL
	}
	info.ReleaseNotes = rel.Body
	info.PublishedAt = rel.PublishedAt
	info.HasUpdate = ShouldOfferRelease(info.LatestVersion, info.CurrentVersion, includePrereleases, info.IsPrerelease)

	// Pick the Windows Desktop Manager binary specifically (never the CLI exe or NSIS setup).
	for _, asset := range rel.Assets {
		lower := strings.ToLower(asset.Name)
		if !strings.HasSuffix(lower, ".exe") {
			continue
		}
		if strings.Contains(lower, "setup") || strings.Contains(lower, "installer") {
			continue
		}
		if !strings.Contains(lower, "manager") {
			continue
		}
		if !c.isAllowedDownloadURL(asset.BrowserDownloadURL) {
			continue
		}
		info.DownloadURL = asset.BrowserDownloadURL
		info.AssetName = asset.Name
		info.AssetSize = asset.Size
		if strings.Contains(lower, "amd64") || strings.Contains(lower, "windows") {
			break
		}
	}
	return info
}

// CleanupOldBinary removes leftover .old/.new artifacts left by a prior in-place update.
func CleanupOldBinary() {
	exePath, err := os.Executable()
	if err != nil {
		return
	}
	clean := func() {
		_ = os.Remove(exePath + ".old")
		_ = os.Remove(exePath + ".new")
		if matches, err := filepath.Glob(exePath + ".old.*"); err == nil {
			for _, m := range matches {
				_ = os.Remove(m)
			}
		}
	}
	clean()
	go func() {
		time.Sleep(2 * time.Second)
		clean()
	}()
}

// DownloadAndApply downloads the new Windows Desktop Manager executable, verifies
// its PE header and SHA-256 checksum (when SHA256SUMS.txt is published alongside
// the asset), swaps the running binary, stops local services via beforeExit, and
// relaunches with --updated.
func (c *Client) DownloadAndApply(
	ctx context.Context,
	downloadURL string,
	onProgress func(Progress),
	beforeExit func(),
	exitFn func(),
) error {
	if runtime.GOOS != "windows" {
		return errors.New("in-place self-update is only supported on Windows")
	}
	if !c.isAllowedDownloadURL(downloadURL) {
		return errors.New("refusing to download update from untrusted host")
	}
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("locate current executable: %w", err)
	}
	return c.downloadAndApplyToPath(ctx, downloadURL, exePath, onProgress, beforeExit, exitFn, true)
}

func (c *Client) downloadAndApplyToPath(
	ctx context.Context,
	downloadURL string,
	exePath string,
	onProgress func(Progress),
	beforeExit func(),
	exitFn func(),
	relaunch bool,
) error {
	if !c.isAllowedDownloadURL(downloadURL) {
		return errors.New("refusing to download update from untrusted host")
	}
	emit := func(p Progress) {
		if onProgress != nil {
			onProgress(p)
		}
	}
	emit(Progress{Active: true, Stage: "downloading"})

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, downloadURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "OutpostServer/updater")

	client := c.downloadHTTPClient(5 * time.Minute)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("download failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned HTTP %d", resp.StatusCode)
	}

	maxBytes := c.maxDownloadBytes()
	if resp.ContentLength > maxBytes {
		return fmt.Errorf("update file exceeds maximum allowed size (%d bytes)", maxBytes)
	}

	newPath := exePath + ".new"
	oldPath := exePath + ".old"
	_ = os.Remove(newPath)

	out, err := os.Create(newPath)
	if err != nil {
		return fmt.Errorf("cannot write update file: %w", err)
	}

	total := resp.ContentLength
	var downloaded int64
	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	lastPct := -1

	for {
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if downloaded+int64(n) > maxBytes {
				_ = out.Close()
				_ = os.Remove(newPath)
				return fmt.Errorf("update file exceeds maximum allowed size (%d bytes)", maxBytes)
			}
			if _, writeErr := out.Write(buf[:n]); writeErr != nil {
				_ = out.Close()
				_ = os.Remove(newPath)
				return fmt.Errorf("write error: %w", writeErr)
			}
			_, _ = hasher.Write(buf[:n])
			downloaded += int64(n)
			pct := 0
			if total > 0 {
				pct = int(downloaded * 100 / total)
				if pct > 100 {
					pct = 100
				}
			}
			if pct != lastPct || total <= 0 {
				lastPct = pct
				emit(Progress{
					Active:          true,
					Stage:           "downloading",
					BytesDownloaded: downloaded,
					TotalBytes:      total,
					Percent:         pct,
				})
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			_ = out.Close()
			_ = os.Remove(newPath)
			return fmt.Errorf("stream interrupted: %w", readErr)
		}
	}
	if err := out.Close(); err != nil {
		_ = os.Remove(newPath)
		return err
	}

	emit(Progress{
		Active:          true,
		Stage:           "verifying",
		BytesDownloaded: downloaded,
		TotalBytes:      total,
		Percent:         100,
	})

	f, err := os.Open(newPath)
	if err != nil {
		_ = os.Remove(newPath)
		return err
	}
	magic := make([]byte, 2)
	_, magicErr := io.ReadFull(f, magic)
	_ = f.Close()
	if magicErr != nil || magic[0] != 'M' || magic[1] != 'Z' {
		_ = os.Remove(newPath)
		return errors.New("downloaded file is not a valid Windows executable")
	}

	// Fail closed on SHA-256 verification against sibling SHA256SUMS.txt.
	actualHash := hex.EncodeToString(hasher.Sum(nil))
	if err := c.verifySiblingChecksum(ctx, client, downloadURL, actualHash); err != nil {
		_ = os.Remove(newPath)
		return err
	}

	emit(Progress{
		Active:          true,
		Stage:           "installing",
		BytesDownloaded: downloaded,
		TotalBytes:      total,
		Percent:         100,
	})

	if err := os.Remove(oldPath); err != nil && !os.IsNotExist(err) {
		oldPath = fmt.Sprintf("%s.old.%d", exePath, os.Getpid())
	}
	if err := os.Rename(exePath, oldPath); err != nil {
		_ = os.Remove(newPath)
		return fmt.Errorf("swap current binary: %w", err)
	}
	if err := os.Rename(newPath, exePath); err != nil {
		_ = os.Rename(oldPath, exePath)
		return fmt.Errorf("install new binary: %w", err)
	}

	emit(Progress{
		Active:          true,
		Stage:           "restarting",
		BytesDownloaded: downloaded,
		TotalBytes:      total,
		Percent:         100,
	})

	if beforeExit != nil {
		beforeExit()
	}

	if relaunch {
		cmd := exec.Command(exePath, "--updated")
		if err := cmd.Start(); err != nil {
			return fmt.Errorf("updated successfully, please reopen manually: %w", err)
		}
		go func() {
			time.Sleep(250 * time.Millisecond)
			if exitFn != nil {
				exitFn()
			}
			time.Sleep(500 * time.Millisecond)
			os.Exit(0)
		}()
	}
	return nil
}

func (c *Client) verifySiblingChecksum(ctx context.Context, client *http.Client, downloadURL, actualHash string) error {
	u, err := url.Parse(strings.TrimSpace(downloadURL))
	if err != nil {
		return fmt.Errorf("invalid download URL: %w", err)
	}
	assetFile := path.Base(u.Path)
	if assetFile == "" || assetFile == "." || assetFile == "/" {
		return errors.New("cannot determine asset filename for checksum verification")
	}
	sumsURLObj := *u
	sumsURLObj.Path = path.Dir(u.Path) + "/SHA256SUMS.txt"
	sumsURLObj.RawQuery = ""
	sumsURLObj.Fragment = ""

	sReq, err := http.NewRequestWithContext(ctx, http.MethodGet, sumsURLObj.String(), nil)
	if err != nil {
		return fmt.Errorf("build checksum request: %w", err)
	}
	sReq.Header.Set("User-Agent", "OutpostServer/updater")
	sResp, err := client.Do(sReq)
	if err != nil {
		return fmt.Errorf("fetch SHA256SUMS.txt: %w", err)
	}
	defer sResp.Body.Close()
	if sResp.StatusCode != http.StatusOK {
		return fmt.Errorf("SHA256SUMS.txt returned HTTP %d", sResp.StatusCode)
	}
	rawSums, err := io.ReadAll(io.LimitReader(sResp.Body, 64*1024))
	if err != nil {
		return fmt.Errorf("read SHA256SUMS.txt: %w", err)
	}

	found := false
	expectedHash := ""
	for _, line := range strings.Split(string(rawSums), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if strings.EqualFold(path.Base(strings.ReplaceAll(name, "\\", "/")), assetFile) {
			expectedHash = strings.ToLower(strings.TrimSpace(fields[0]))
			found = true
			break
		}
	}
	if !found {
		return fmt.Errorf("SHA256SUMS.txt missing checksum entry for %s", assetFile)
	}
	if len(expectedHash) != 64 {
		return errors.New("invalid SHA-256 format in SHA256SUMS.txt")
	}
	if _, err := hex.DecodeString(expectedHash); err != nil {
		return errors.New("invalid SHA-256 hex in SHA256SUMS.txt")
	}
	if subtle.ConstantTimeCompare([]byte(expectedHash), []byte(strings.ToLower(actualHash))) != 1 {
		return errors.New("update checksum verification failed")
	}
	return nil
}

func splitSemver(v string) ([3]int, string) {
	v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	if idx := strings.IndexByte(v, '+'); idx != -1 {
		v = v[:idx]
	}
	coreStr := v
	pre := ""
	if idx := strings.IndexByte(v, '-'); idx != -1 {
		coreStr = v[:idx]
		pre = v[idx+1:]
	}
	var core [3]int
	parts := strings.Split(coreStr, ".")
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(parts[i]); err == nil {
			core[i] = n
		}
	}
	return core, pre
}

func comparePrerelease(a, b string) int {
	if a == b {
		return 0
	}
	if a == "" {
		return 1
	}
	if b == "" {
		return -1
	}
	ap := strings.Split(a, ".")
	bp := strings.Split(b, ".")
	for i := 0; i < len(ap) && i < len(bp); i++ {
		if ap[i] == bp[i] {
			continue
		}
		ai, aErr := strconv.Atoi(ap[i])
		bi, bErr := strconv.Atoi(bp[i])
		switch {
		case aErr == nil && bErr == nil:
			if ai > bi {
				return 1
			}
			return -1
		case aErr == nil:
			return -1
		case bErr == nil:
			return 1
		default:
			if ap[i] > bp[i] {
				return 1
			}
			return -1
		}
	}
	if len(ap) > len(bp) {
		return 1
	}
	return -1
}

// IsNewerVersion returns true when latest is strictly greater than current.
func IsNewerVersion(latest, current string) bool {
	lCore, lPre := splitSemver(latest)
	cCore, cPre := splitSemver(current)
	for i := 0; i < 3; i++ {
		if lCore[i] != cCore[i] {
			return lCore[i] > cCore[i]
		}
	}
	return comparePrerelease(lPre, cPre) > 0
}

// ShouldOfferRelease returns true when latest should be offered to the user.
func ShouldOfferRelease(latest, current string, includePrereleases, latestIsPrerelease bool) bool {
	if IsNewerVersion(latest, current) {
		return true
	}
	if includePrereleases || latestIsPrerelease {
		return false
	}
	_, curPre := splitSemver(current)
	if curPre == "" {
		return false
	}
	latest = strings.TrimSpace(strings.TrimPrefix(latest, "v"))
	current = strings.TrimSpace(strings.TrimPrefix(current, "v"))
	return latest != "" && !strings.EqualFold(latest, current)
}
