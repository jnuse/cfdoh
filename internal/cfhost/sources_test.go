package cfhost

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func fakeFetcher(lookup func(context.Context, string, string) ([]netip.Addr, error)) *fetcher {
	return &fetcher{
		client: &http.Client{Timeout: 5 * time.Second, CheckRedirect: refuseDowngradeRedirect},
		lookup: lookup,
	}
}

func TestFilterLimitedFamilyPublicAndLimit(t *testing.T) {
	addrs := parseIPList("1.1.1.1, 1.1.1.1, 192.168.1.1, 10.0.0.1, 2606:4700::1, 2.2.2.2, 3.3.3.3")
	got := filterLimited(addrs, 4, 2)
	if len(got) != 2 || got[0].String() != "1.1.1.1" || got[1].String() != "2.2.2.2" {
		t.Fatalf("v4 filter/limit wrong: %v", got)
	}
	got6 := filterLimited(addrs, 6, 10)
	if len(got6) != 1 || got6[0].String() != "2606:4700::1" {
		t.Fatalf("v6 filter wrong: %v", got6)
	}
}

func TestFetchFamilySourcesOrderLimitAndCrossDedupe(t *testing.T) {
	cfg := &Config{
		IPv4: FamilyConfig{Sources: []SourceConfig{
			{Type: "list", IPs: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"}, Limit: 2},
			{Type: "list", IPs: []string{"2.2.2.2", "4.4.4.4", "5.5.5.5"}, Limit: 2},
			{Type: "list", IPs: []string{"192.168.1.1", "2606:4700::1"}, Limit: 2},
		}},
		IPv6: FamilyConfig{Sources: []SourceConfig{
			{Type: "list", IPs: []string{"2606:4700::1", "2606:4700::2", "1.1.1.1"}, Limit: 2},
		}},
	}
	got := fetchFamily(context.Background(), cfg, 4, fakeFetcher(nil))
	want := []string{"1.1.1.1", "2.2.2.2", "4.4.4.4"}
	if strings.Join(addrStrings(got), ",") != strings.Join(want, ",") {
		t.Fatalf("v4 merge = %v, want %v", addrStrings(got), want)
	}
	got6 := fetchFamily(context.Background(), cfg, 6, fakeFetcher(nil))
	if strings.Join(addrStrings(got6), ",") != "2606:4700::1,2606:4700::2" {
		t.Fatalf("v6 merge = %v", addrStrings(got6))
	}
}

func TestFetchFromFileTextJSONAndRelative(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "list.txt"), []byte(
		"# comment\n1.1.1.1, 192.168.1.1\n2.2.2.2 2606:4700::1 # tail\nnot-an-ip\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "list.json"), []byte(`["3.3.3.3","1.1.1.1"]`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &Config{ConfigPath: cfgPath}
	addrs, err := fetchSourceConfig(context.Background(), cfg, 4, SourceConfig{Type: "file", Path: "list.txt", Limit: 10}, fakeFetcher(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(addrStrings(addrs), ",") != "1.1.1.1,192.168.1.1,2.2.2.2,2606:4700::1" {
		t.Fatalf("file text parse = %v", addrStrings(addrs))
	}
	addrs, err = fetchSourceConfig(context.Background(), cfg, 4, SourceConfig{Type: "file", Path: "list.json", Limit: 10}, fakeFetcher(nil))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(addrStrings(addrs), ",") != "3.3.3.3,1.1.1.1" {
		t.Fatalf("file json parse = %v", addrStrings(addrs))
	}
	if _, err := fetchSourceConfig(context.Background(), cfg, 4, SourceConfig{Type: "file", Path: "missing.txt", Limit: 1}, fakeFetcher(nil)); err == nil {
		t.Fatal("missing file should error")
	}
}

func TestFetchFromPoolFiltersPublishedISPAndOrder(t *testing.T) {
	body := `{"pools":[
		{"isp":"national","published":true,"ips":[{"ip":"1.1.1.1"},{"ip":"2606:4700::1"},{"ip":"2.2.2.2"}]},
		{"isp":"national","published":false,"ips":[{"ip":"3.3.3.3"}]},
		{"isp":"chinanet","published":true,"ips":[{"ip":"4.4.4.4"}]},
		{"isp":"national","published":true,"ips":[{"ip":"5.5.5.5"}]}
	]}`
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/fail" {
			http.Error(w, "boom", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()
	client := srv.Client()
	client.Timeout = 5 * time.Second
	client.CheckRedirect = refuseDowngradeRedirect
	f := &fetcher{client: client}
	cfg := &Config{IPv4: FamilyConfig{Sources: []SourceConfig{
		{Type: "pool", URL: srv.URL + "/pools", ISP: "national", Limit: 2},
		{Type: "pool", URL: srv.URL + "/pools", ISP: "chinanet", Limit: 1},
	}}}
	got := fetchFamily(context.Background(), cfg, 4, f)
	// national limit 2: [1.1.1.1, 2.2.2.2]; chinanet limit 1: [4.4.4.4] -> merged
	if strings.Join(addrStrings(got), ",") != "1.1.1.1,2.2.2.2,4.4.4.4" {
		t.Fatalf("pool family result = %v", addrStrings(got))
	}
	cfg6 := &Config{IPv6: FamilyConfig{Sources: []SourceConfig{
		{Type: "pool", URL: srv.URL + "/pools", ISP: "national", Limit: 1},
	}}}
	got6 := fetchFamily(context.Background(), cfg6, 6, f)
	if strings.Join(addrStrings(got6), ",") != "2606:4700::1" {
		t.Fatalf("pool v6 result = %v", addrStrings(got6))
	}

	// Failing pool source is skipped, next source still contributes.
	cfg.IPv4.Sources = []SourceConfig{
		{Type: "pool", URL: srv.URL + "/fail", Limit: 1},
		{Type: "list", IPs: []string{"9.9.9.9"}, Limit: 1},
	}
	got = fetchFamily(context.Background(), cfg, 4, f)
	if strings.Join(addrStrings(got), ",") != "9.9.9.9" {
		t.Fatalf("failing source must not hide next source: %v", addrStrings(got))
	}
}

func TestFetchFromDomainsSystemLookupOrderAndFailure(t *testing.T) {
	calls := []string{}
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls = append(calls, network+":"+host)
		if host == "bad.example.com" {
			return nil, errors.New("nxdomain")
		}
		if network == "ip4" {
			return parseIPList("1.1.1.1,2.2.2.2"), nil
		}
		return parseIPList("2606:4700::1"), nil
	}
	f := fakeFetcher(lookup)
	cfg := &Config{IPv4: FamilyConfig{Sources: []SourceConfig{
		{Type: "domains", Domains: []string{"first.example.com", "bad.example.com", "second.example.com"}, Limit: 2},
	}}}
	got := fetchFamily(context.Background(), cfg, 4, f)
	if strings.Join(addrStrings(got), ",") != "1.1.1.1,2.2.2.2" {
		t.Fatalf("domains result = %v", addrStrings(got))
	}
	if len(calls) != 3 || calls[0] != "ip4:first.example.com" || calls[1] != "ip4:bad.example.com" || calls[2] != "ip4:second.example.com" {
		t.Fatalf("lookup calls wrong: %v", calls)
	}

	calls = nil
	cfg6 := &Config{IPv6: FamilyConfig{Sources: []SourceConfig{
		{Type: "domains", Domains: []string{"first.example.com"}, Limit: 3},
	}}}
	got6 := fetchFamily(context.Background(), cfg6, 6, f)
	if len(calls) != 1 || calls[0] != "ip6:first.example.com" {
		t.Fatalf("v6 lookup network wrong: %v", calls)
	}
	if len(got6) != 1 || got6[0].String() != "2606:4700::1" {
		t.Fatalf("v6 domains result = %v", addrStrings(got6))
	}
}

func TestFetchFamilyZeroAndPrivateOnly(t *testing.T) {
	cfg := &Config{IPv4: FamilyConfig{Sources: []SourceConfig{
		{Type: "list", IPs: []string{"192.168.1.1", "127.0.0.1", "169.254.1.1"}, Limit: 5},
	}}}
	got := fetchFamily(context.Background(), cfg, 4, fakeFetcher(nil))
	if len(got) != 0 {
		t.Fatalf("private/loopback/link-local must be filtered, got %v", addrStrings(got))
	}
}

func TestParseSourceHTTPSOnly(t *testing.T) {
	if err := requireHTTPS("http://example.com/pools"); err == nil {
		t.Fatal("http pool url must be rejected")
	}
	if err := requireHTTPS("https://example.com/pools"); err != nil {
		t.Fatalf("https pool url rejected: %v", err)
	}
}
