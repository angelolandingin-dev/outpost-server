package server

import (
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/angelolandingin-dev/outpost-server/internal/xmlstream"
)

const (
	unfurlTimeout         = 4 * time.Second
	unfurlMaxBodyBytes    = 256 << 10 // 256 KiB
	unfurlMaxRedirects    = 3
	unfurlCacheTTL        = 15 * time.Minute
	unfurlCacheMaxEntries = 256
	unfurlMaxTitleRunes   = 200
	unfurlMaxDescRunes    = 400
	unfurlMaxSiteRunes    = 100
	unfurlMaxImageBytes   = 1024
)

var (
	errUnfurlInvalidURL   = errors.New("invalid unfurl url")
	errUnfurlSSRFBlocked  = errors.New("unfurl target blocked by ssrf policy")
	errUnfurlTooManyRedir = errors.New("too many redirects")
	errUnfurlBadStatus    = errors.New("non-2xx http status")
)

var nonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),       // "This network"
	netip.MustParsePrefix("100.64.0.0/10"),   // CGNAT (RFC 6598)
	netip.MustParsePrefix("192.0.0.0/24"),    // IETF Protocol Assignments
	netip.MustParsePrefix("192.0.2.0/24"),    // TEST-NET-1
	netip.MustParsePrefix("198.18.0.0/15"),   // Benchmarking
	netip.MustParsePrefix("198.51.100.0/24"), // TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // TEST-NET-3
	netip.MustParsePrefix("240.0.0.0/4"),     // Reserved + broadcast
	netip.MustParsePrefix("64:ff9b::/96"),    // NAT64
	netip.MustParsePrefix("100::/64"),        // Discard-Only
	netip.MustParsePrefix("2001:db8::/32"),   // Documentation
}

// isPublicIP returns true only for globally routable unicast IP addresses.
// It rejects loopback, RFC1918 private, link-local, CGNAT (100.64.0.0/10),
// IPv6 ULA (fc00::/7), multicast, unspecified, and reserved ranges, including
// IPv4-mapped IPv6 addresses.
func isPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return false
	}
	addr = addr.Unmap()
	if !addr.IsValid() {
		return false
	}
	if addr.IsLoopback() ||
		addr.IsPrivate() ||
		addr.IsLinkLocalUnicast() ||
		addr.IsLinkLocalMulticast() ||
		addr.IsInterfaceLocalMulticast() ||
		addr.IsMulticast() ||
		addr.IsUnspecified() {
		return false
	}
	for _, p := range nonPublicPrefixes {
		if p.Contains(addr) {
			return false
		}
	}
	return true
}

func validateUnfurlURL(raw string) (*url.URL, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > 2048 {
		return nil, errUnfurlInvalidURL
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errUnfurlInvalidURL
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return nil, errUnfurlInvalidURL
	}
	if u.Host == "" || u.Hostname() == "" || u.User != nil {
		return nil, errUnfurlInvalidURL
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && !isPublicIP(ip) {
		return nil, errUnfurlSSRFBlocked
	}
	return u, nil
}

func ssrfSafeDialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, errUnfurlInvalidURL
	}
	var ips []net.IP
	if literal := net.ParseIP(host); literal != nil {
		ips = []net.IP{literal}
	} else {
		resolved, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(resolved) == 0 {
			return nil, errUnfurlSSRFBlocked
		}
		ips = make([]net.IP, 0, len(resolved))
		for _, r := range resolved {
			ips = append(ips, r.IP)
		}
	}
	// Reject if ANY resolved address is non-public.
	for _, ip := range ips {
		if !isPublicIP(ip) {
			return nil, errUnfurlSSRFBlocked
		}
	}
	d := &net.Dialer{
		Timeout: unfurlTimeout,
		Control: func(network, rawAddr string, _ syscall.RawConn) error {
			h, _, err := net.SplitHostPort(rawAddr)
			if err != nil {
				return errUnfurlSSRFBlocked
			}
			ip := net.ParseIP(h)
			if !isPublicIP(ip) {
				return errUnfurlSSRFBlocked
			}
			return nil
		},
	}
	var lastErr error
	for _, ip := range ips {
		conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errUnfurlSSRFBlocked
	}
	return nil, lastErr
}

type unfurlResult struct {
	URL         string
	Title       string
	Description string
	Image       string
	Site        string
}

type unfurlCacheEntry struct {
	result    unfurlResult
	expiresAt time.Time
	accessSeq uint64
}

type unfurlCache struct {
	mu         sync.Mutex
	ttl        time.Duration
	maxEntries int
	seq        uint64
	entries    map[string]unfurlCacheEntry
}

func newUnfurlCache(ttl time.Duration, maxEntries int) *unfurlCache {
	return &unfurlCache{
		ttl:        ttl,
		maxEntries: maxEntries,
		entries:    make(map[string]unfurlCacheEntry),
	}
}

func (uc *unfurlCache) get(key string) (unfurlResult, bool) {
	if uc == nil {
		return unfurlResult{}, false
	}
	now := time.Now()
	uc.mu.Lock()
	defer uc.mu.Unlock()
	ent, ok := uc.entries[key]
	if !ok {
		return unfurlResult{}, false
	}
	if now.After(ent.expiresAt) {
		delete(uc.entries, key)
		return unfurlResult{}, false
	}
	uc.seq++
	ent.accessSeq = uc.seq
	uc.entries[key] = ent
	return ent.result, true
}

func (uc *unfurlCache) set(key string, res unfurlResult) {
	if uc == nil {
		return
	}
	now := time.Now()
	uc.mu.Lock()
	defer uc.mu.Unlock()
	if _, exists := uc.entries[key]; !exists && len(uc.entries) >= uc.maxEntries {
		for k, e := range uc.entries {
			if now.After(e.expiresAt) {
				delete(uc.entries, k)
			}
		}
		for len(uc.entries) >= uc.maxEntries {
			var oldestKey string
			var oldestSeq uint64
			first := true
			for k, e := range uc.entries {
				if first || e.accessSeq < oldestSeq {
					oldestKey = k
					oldestSeq = e.accessSeq
					first = false
				}
			}
			if first {
				break
			}
			delete(uc.entries, oldestKey)
		}
	}
	uc.seq++
	uc.entries[key] = unfurlCacheEntry{
		result:    res,
		expiresAt: now.Add(uc.ttl),
		accessSeq: uc.seq,
	}
}

func newUnfurlHTTPClient() *http.Client {
	tr := &http.Transport{
		DialContext:           ssrfSafeDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          8,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   unfurlTimeout,
		ResponseHeaderTimeout: unfurlTimeout,
		DisableKeepAlives:     true,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   unfurlTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= unfurlMaxRedirects {
				return errUnfurlTooManyRedir
			}
			if _, err := validateUnfurlURL(req.URL.String()); err != nil {
				return err
			}
			return nil
		},
	}
}

func (s *Server) fetchUnfurl(ctx context.Context, rawURL string) (unfurlResult, error) {
	parsed, err := validateUnfurlURL(rawURL)
	if err != nil {
		return unfurlResult{}, err
	}
	cacheKey := parsed.String()
	if cached, ok := s.unfurlCache.get(cacheKey); ok {
		return cached, nil
	}

	reqCtx, cancel := context.WithTimeout(ctx, unfurlTimeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, cacheKey, nil)
	if err != nil {
		return unfurlResult{}, err
	}
	req.Header.Set("User-Agent", "OutpostLinkPreview/1.0")
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1")

	client := newUnfurlHTTPClient()
	resp, err := client.Do(req)
	if err != nil {
		return unfurlResult{}, err
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return unfurlResult{}, fmt.Errorf("%w: %d", errUnfurlBadStatus, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, unfurlMaxBodyBytes))
	if err != nil {
		return unfurlResult{}, err
	}
	finalURL := cacheKey
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	res := extractOpenGraph(body, finalURL)
	res.URL = cacheKey
	s.unfurlCache.set(cacheKey, res)
	return res, nil
}

var (
	reTitleTag = regexp.MustCompile(`(?is)<title(?:\s[^>]*)?>(.*?)</title>`)
	reMetaTag  = regexp.MustCompile(`(?is)<meta\s+([^>]*?)/?>`)
	reHTMLAttr = regexp.MustCompile(`(?is)([a-zA-Z_:][a-zA-Z0-9_:\-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>` + "`" + `]+))`)
)

func cleanMetaText(s string, maxRunes int) string {
	s = html.UnescapeString(s)
	s = strings.Join(strings.Fields(s), " ")
	s = strings.TrimSpace(s)
	if maxRunes > 0 {
		if r := []rune(s); len(r) > maxRunes {
			s = string(r[:maxRunes])
		}
	}
	return s
}

func cleanImageURL(raw, pageURL string) string {
	raw = strings.TrimSpace(html.UnescapeString(raw))
	if raw == "" || len(raw) > unfurlMaxImageBytes {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if !u.IsAbs() && pageURL != "" {
		if base, err := url.Parse(pageURL); err == nil {
			u = base.ResolveReference(u)
		}
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return ""
	}
	out := u.String()
	if len(out) > unfurlMaxImageBytes {
		return ""
	}
	return out
}

// extractOpenGraph extracts og:title (fallback <title>), og:description
// (fallback meta name="description"), og:image, and og:site_name from HTML.
func extractOpenGraph(body []byte, pageURL string) unfurlResult {
	doc := string(body)
	var ogTitle, ogDesc, ogImage, ogSite string
	var metaDesc, titleTag string

	if m := reTitleTag.FindStringSubmatch(doc); len(m) > 1 {
		titleTag = cleanMetaText(m[1], unfurlMaxTitleRunes)
	}

	for _, m := range reMetaTag.FindAllStringSubmatch(doc, -1) {
		if len(m) < 2 {
			continue
		}
		attrs := reHTMLAttr.FindAllStringSubmatch(m[1], -1)
		var prop, name, content string
		for _, a := range attrs {
			k := strings.ToLower(a[1])
			v := a[2]
			if v == "" && a[3] != "" {
				v = a[3]
			} else if v == "" && a[4] != "" {
				v = a[4]
			}
			switch k {
			case "property":
				prop = strings.ToLower(strings.TrimSpace(v))
			case "name":
				name = strings.ToLower(strings.TrimSpace(v))
			case "content":
				content = v
			}
		}
		if content == "" {
			continue
		}
		key := prop
		if key == "" {
			key = name
		}
		switch key {
		case "og:title":
			if ogTitle == "" {
				ogTitle = cleanMetaText(content, unfurlMaxTitleRunes)
			}
		case "og:description":
			if ogDesc == "" {
				ogDesc = cleanMetaText(content, unfurlMaxDescRunes)
			}
		case "description":
			if metaDesc == "" {
				metaDesc = cleanMetaText(content, unfurlMaxDescRunes)
			}
		case "og:image":
			if ogImage == "" {
				ogImage = cleanImageURL(content, pageURL)
			}
		case "og:site_name":
			if ogSite == "" {
				ogSite = cleanMetaText(content, unfurlMaxSiteRunes)
			}
		}
	}

	title := ogTitle
	if title == "" {
		title = titleTag
	}
	desc := ogDesc
	if desc == "" {
		desc = metaDesc
	}
	return unfurlResult{
		URL:         pageURL,
		Title:       title,
		Description: desc,
		Image:       ogImage,
		Site:        ogSite,
	}
}

func (c *Conn) handleUnfurlIQ(iq, q *xmlstream.Node) {
	if c.srv == nil {
		c.replyIQError(iq, "cancel", "internal-server-error")
		return
	}
	rawURL := strings.TrimSpace(q.Get("url"))
	res, err := c.srv.fetchUnfurl(context.Background(), rawURL)
	if err != nil {
		switch {
		case errors.Is(err, errUnfurlInvalidURL):
			c.replyIQError(iq, "modify", "bad-request")
		case errors.Is(err, errUnfurlSSRFBlocked):
			c.replyIQError(iq, "cancel", "forbidden")
		default:
			c.replyIQError(iq, "cancel", "remote-server-not-found")
		}
		return
	}
	payload := xmlstream.NewNS("query", nsOutpostUnfurl,
		"url", res.URL,
		"title", res.Title,
		"description", res.Description,
		"image", res.Image,
		"site", res.Site,
	)
	c.replyIQResult(iq, payload)
}
