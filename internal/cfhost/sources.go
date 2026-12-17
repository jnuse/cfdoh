package cfhost

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	fetchTimeout   = 10 * time.Second
	fetchLimitByte = 2 << 20 // 2MiB response cap per source
)

// refuseDowngradeRedirect follows only https-to-https redirects (max 10),
// refusing any downgrade away from TLS.
func refuseDowngradeRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if req.URL.Scheme != "https" {
		return fmt.Errorf("refusing redirect to non-https %s", req.URL)
	}
	return nil
}

// fetcher bundles injectable dependencies for source fetching. Tests replace
// lookup/client to run offline.
type fetcher struct {
	client *http.Client
	lookup func(ctx context.Context, network, host string) ([]netip.Addr, error)
}

var defaultFetcher = &fetcher{
	client: &http.Client{Timeout: fetchTimeout, CheckRedirect: refuseDowngradeRedirect},
	lookup: net.DefaultResolver.LookupNetIP,
}

// fetchFamily pulls all configured sources for one address family (4 or 6).
// Each source filters to that family and public unicast addresses, dedupes
// within itself and keeps at most its Limit; results are then concatenated
// in source order with first-seen cross-source deduplication.
func fetchFamily(ctx context.Context, cfg *Config, family int, f *fetcher) []netip.Addr {
	if f == nil {
		f = defaultFetcher
	}
	fc := &cfg.IPv4
	if family == 6 {
		fc = &cfg.IPv6
	}
	var result []netip.Addr
	seen := map[netip.Addr]bool{}
	for i, src := range fc.Sources {
		addrs, err := fetchSourceConfig(ctx, cfg, family, src, f)
		if err != nil {
			slog.Warn("cfhost: source failed", "family", family, "index", i, "type", src.Type, "error", err.Error())
			continue
		}
		kept := filterLimited(addrs, family, src.Limit)
		if len(kept) == 0 {
			slog.Warn("cfhost: source yielded no usable addresses", "family", family, "index", i, "type", src.Type)
			continue
		}
		for _, a := range kept {
			if seen[a] {
				continue
			}
			seen[a] = true
			result = append(result, a)
		}
	}
	return result
}

// filterLimited applies family filtering, public-unicast filtering, in-source
// first-seen deduplication and the per-source limit.
func filterLimited(addrs []netip.Addr, family, limit int) []netip.Addr {
	seen := map[netip.Addr]bool{}
	out := make([]netip.Addr, 0, len(addrs))
	for _, a := range addrs {
		if !a.IsValid() {
			continue
		}
		a = a.Unmap()
		if (family == 4 && !a.Is4()) || (family == 6 && !a.Is6()) {
			continue
		}
		if !publicUnicast(a) {
			continue
		}
		if seen[a] {
			continue
		}
		seen[a] = true
		out = append(out, a)
		if limit > 0 && len(out) >= limit {
			break
		}
	}
	return out
}

func fetchSourceConfig(ctx context.Context, cfg *Config, family int, src SourceConfig, f *fetcher) ([]netip.Addr, error) {
	switch src.Type {
	case "file":
		return fetchFromFile(cfg.ConfigPath, src.Path)
	case "pool":
		return fetchFromPool(ctx, f, src.URL, src.ISP)
	case "domains":
		return fetchFromDomains(ctx, f, family, src.Domains)
	case "list":
		return parseIPList(strings.Join(src.IPs, ",")), nil
	default:
		return nil, fmt.Errorf("unknown source type %q", src.Type)
	}
}

func fetchFromFile(configPath, path string) ([]netip.Addr, error) {
	if !filepath.IsAbs(path) {
		path = filepath.Join(filepath.Dir(configPath), path)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	trimmed := strings.TrimSpace(string(body))
	if strings.HasPrefix(trimmed, "[") {
		var items []string
		if err := json.Unmarshal([]byte(trimmed), &items); err != nil {
			return nil, fmt.Errorf("ip list json: %w", err)
		}
		return parseIPList(strings.Join(items, ",")), nil
	}
	return parseIPText(string(body)), nil
}

type poolFeedDoc struct {
	Pools []poolFeedEntry `json:"pools"`
}

type poolFeedEntry struct {
	ISP       string   `json:"isp"`
	Family    int      `json:"family"`
	IPs       []feedIP `json:"ips"`
	Published bool     `json:"published"`
}

type feedIP struct {
	IP string `json:"ip"`
}

func fetchFromPool(ctx context.Context, f *fetcher, rawURL, wantISP string) ([]netip.Addr, error) {
	if err := requireHTTPS(rawURL); err != nil {
		return nil, err
	}
	body, err := httpGetBody(ctx, f.client, rawURL)
	if err != nil {
		return nil, err
	}
	var feed poolFeedDoc
	if err := json.Unmarshal(body, &feed); err != nil {
		return nil, fmt.Errorf("pool feed: %w", err)
	}
	if wantISP == "" {
		wantISP = "national"
	}
	var out []netip.Addr
	for _, e := range feed.Pools {
		if !e.Published || e.ISP != wantISP {
			continue
		}
		for _, item := range e.IPs {
			if a, err := netip.ParseAddr(strings.TrimSpace(item.IP)); err == nil {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

func fetchFromDomains(ctx context.Context, f *fetcher, family int, domains []string) ([]netip.Addr, error) {
	network := "ip4"
	if family == 6 {
		network = "ip6"
	}
	lookup := f.lookup
	if lookup == nil {
		lookup = net.DefaultResolver.LookupNetIP
	}
	var out []netip.Addr
	for _, domain := range domains {
		addrs, err := lookup(ctx, network, domain)
		if err != nil {
			slog.Warn("cfhost: domains source lookup failed", "domain", domain, "family", family, "error", err.Error())
			continue
		}
		out = append(out, addrs...)
	}
	return out, nil
}

func httpGetBody(ctx context.Context, client *http.Client, rawURL string) ([]byte, error) {
	if client == nil {
		client = defaultFetcher.client
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, fetchLimitByte))
}

func requireHTTPS(rawURL string) error {
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("invalid url: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("remote source must be https, got %q", u.Scheme)
	}
	return nil
}

// parseIPText parses a text source: each line may contain one or more IPs
// separated by commas/whitespace; content after '#' is a comment.
func parseIPText(s string) []netip.Addr {
	var out []netip.Addr
	for _, line := range strings.Split(s, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, parseIPList(line)...)
	}
	return out
}

// parseIPList parses comma/whitespace/newline separated addresses.
func parseIPList(s string) []netip.Addr {
	var out []netip.Addr
	for _, part := range strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	}) {
		if a, err := netip.ParseAddr(strings.TrimSpace(part)); err == nil {
			out = append(out, a)
		}
	}
	return out
}

func publicUnicast(a netip.Addr) bool {
	return !(a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() ||
		a.IsMulticast() || a.IsUnspecified())
}
