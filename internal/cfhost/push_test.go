package cfhost

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestPushDisabledReturnsError(t *testing.T) {
	cfg := &Config{Push: PushConfig{Enabled: false}}
	err := Push(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("want push disabled error, got %v", err)
	}
}

func TestPushZeroIPMakesNoRequests(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	rec := &pushRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "t", Source: "cfhost", TTL: 60, ISPs: []string{"national"}}
	if err := Push(context.Background(), cfg); err != nil {
		t.Fatalf("zero IP push should succeed no-op: %v", err)
	}
	if rec.count() != 0 {
		t.Fatalf("zero IP must send no request, got %d", rec.count())
	}
}

func TestPushSuccessScopesDefaultsAndCFHub(t *testing.T) {
	rec := &pushRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	clearEnv(t)
	path := writeConfigFile(t, fmt.Sprintf(`{
		"ipv4": {"sources": [{"type": "list", "ips": ["1.1.1.1", "2.2.2.2"], "limit": 2}]},
		"ipv6": {"sources": [{"type": "list", "ips": ["2606:4700::1"], "limit": 1}]},
		"push": {"enabled": true, "url": %q, "token": "secret", "cfhub": false,
			"isps": ["national", "isp:chinanet"]}
	}`, srv.URL))
	t.Setenv("CFHOST_CONFIG", path)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	if err := Push(context.Background(), cfg); err != nil {
		t.Fatalf("Push: %v", err)
	}
	if rec.count() != 2 {
		t.Fatalf("want 2 scope POSTs, got %d", rec.count())
	}
	scopes := map[string]bool{}
	for i, body := range rec.requests {
		scopes[body["scope"].(string)] = true
		if rec.auth[i] != "Bearer secret" {
			t.Fatalf("auth header = %q", rec.auth[i])
		}
		if body["source"] != "cfhost" || body["ttl"].(float64) != 86400 {
			t.Fatalf("push defaults wrong: %v", body)
		}
		if v, ok := body["cfhub"]; !ok || v != false {
			t.Fatalf("cfhub false must be sent: %v", body)
		}
		if len(body["ipv4"].([]any)) != 2 || len(body["ipv6"].([]any)) != 1 {
			t.Fatalf("family lists wrong: %v", body)
		}
	}
	if !scopes["isp:national"] || !scopes["isp:chinanet"] {
		t.Fatalf("scopes = %v", scopes)
	}
}

func TestPushPartialFailureContinues(t *testing.T) {
	rec := &pushRecorder{failScope: "isp:bad"}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	cfg.IPv4 = FamilyConfig{Sources: []SourceConfig{{Type: "list", IPs: []string{"1.1.1.1"}, Limit: 1}}}
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "t", Source: "cfhost", TTL: 60,
		ISPs: []string{"bad", "national"}}
	err := Push(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "1 of 2 pools failed") {
		t.Fatalf("want aggregate failure, got %v", err)
	}
	if rec.count() != 2 {
		t.Fatalf("failed scope must not stop remaining: %d requests", rec.count())
	}
}

func TestPushRejectsOverPerFamilyCap(t *testing.T) {
	rec := &pushRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	ips := make([]string, 65)
	for i := range ips {
		ips[i] = netip.AddrFrom4([4]byte{8, 0, 0, byte(i + 1)}).String()
	}
	cfg.IPv4 = FamilyConfig{Sources: []SourceConfig{{Type: "list", IPs: ips, Limit: 65}}}
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "t", Source: "cfhost", TTL: 60, ISPs: []string{"national"}}
	err := Push(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "limit") {
		t.Fatalf("want per-family limit error, got %v", err)
	}
	if rec.count() != 0 {
		t.Fatalf("over-cap push must not send requests, got %d", rec.count())
	}
}

func TestUploadPreferredErrorResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/bad":
			http.Error(w, "outside the Cloudflare ranges", http.StatusBadRequest)
		case "/weird":
			_, _ = w.Write([]byte(`{"ok":false}`))
		default:
			_, _ = w.Write([]byte(`{"ok":true}`))
		}
	}))
	defer srv.Close()
	p := PushConfig{URL: srv.URL + "/bad", Token: "t", Source: "cfhost", TTL: 60}
	err := uploadPreferred(context.Background(), p, "isp:national", []string{"1.1.1.1"}, nil)
	if err == nil || !strings.Contains(err.Error(), "400") || !strings.Contains(err.Error(), "outside the Cloudflare ranges") {
		t.Fatalf("server error not surfaced: %v", err)
	}
	p.URL = srv.URL + "/weird"
	err = uploadPreferred(context.Background(), p, "isp:national", []string{"1.1.1.1"}, nil)
	if err == nil || !strings.Contains(err.Error(), "unexpected response") {
		t.Fatalf("unexpected body should fail: %v", err)
	}
	// Empty families must serialize as JSON arrays, not null.
	body, _ := json.Marshal(preferredPayload{IPv4: []string{}, IPv6: []string{}})
	if strings.Contains(string(body), "null") {
		t.Fatalf("empty family must be [] not null: %s", body)
	}
}
