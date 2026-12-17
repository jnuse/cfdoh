package cfhost

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNextDailyTime(t *testing.T) {
	loc := time.FixedZone("UTC+8", 8*3600)
	day := func(h, m int) time.Time { return time.Date(2026, 12, 18, h, m, 0, 0, loc) }
	cases := []struct {
		name  string
		now   time.Time
		times []string
		want  time.Time
	}{
		{"before first", day(7, 0), []string{"08:00", "20:00"}, day(8, 0)},
		{"between", day(9, 0), []string{"08:00", "20:00"}, day(20, 0)},
		{"exact minute picks next", day(8, 0), []string{"08:00", "20:00"}, day(20, 0)},
		{"after last wraps", day(21, 0), []string{"08:00", "20:00"}, day(8, 0).AddDate(0, 0, 1)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := nextDailyTime(tc.times, tc.now)
			if !got.Equal(tc.want) {
				t.Fatalf("nextDailyTime = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestNextRunAfterModes(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.Local)
	cfg := &Config{Schedule: ScheduleConfig{Mode: "interval", IntervalMin: 15}}
	if got := nextRunAfter(cfg, now); !got.Equal(now.Add(15 * time.Minute)) {
		t.Fatalf("interval next = %v", got)
	}
	cfg.Schedule = ScheduleConfig{Mode: "times", Times: []string{"08:00", "20:00"}}
	if got := nextRunAfter(cfg, now); !got.Equal(time.Date(2026, 12, 18, 20, 0, 0, 0, time.Local)) {
		t.Fatalf("times next = %v", got)
	}
}

type pushRecorder struct {
	mu        sync.Mutex
	requests  []map[string]any
	auth      []string
	failScope string
}

func (r *pushRecorder) handler(w http.ResponseWriter, req *http.Request) {
	var body map[string]any
	_ = json.NewDecoder(req.Body).Decode(&body)
	r.mu.Lock()
	r.requests = append(r.requests, body)
	r.auth = append(r.auth, req.Header.Get("Authorization"))
	scope, _ := body["scope"].(string)
	r.mu.Unlock()
	if r.failScope != "" && scope == r.failScope {
		http.Error(w, "rejected by server", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(`{"ok":true}`))
}

func (r *pushRecorder) count() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.requests)
}

func newTestConfig(t *testing.T, dir string) *Config {
	t.Helper()
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	return &Config{
		Schedule:   ScheduleConfig{Mode: "interval", IntervalMin: 60},
		ConfigPath: cfgPath,
		StatePath:  filepath.Join(dir, "cfhost-state.json"),
		HostsPath:  filepath.Join(dir, "hosts"),
	}
}

func TestRunPassZeroIPSkipsHostsAndPush(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	cfg.Hosts = HostsConfig{Enabled: true, Domains: []string{"d.example.com"}}
	rec := &pushRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	f := false
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "t", Source: "cfhost", TTL: 60, CFHub: &f, ISPs: []string{"national"}}
	origHosts := []byte("manual entry\n# BEGIN cfhost\n9.9.9.9 d.example.com\n# END cfhost\n")
	if err := os.WriteFile(cfg.HostsPath, origHosts, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RunPass(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	gotHosts, _ := os.ReadFile(cfg.HostsPath)
	if string(gotHosts) != string(origHosts) {
		t.Fatalf("zero IP must leave hosts unchanged:\n%s", gotHosts)
	}
	if rec.count() != 0 {
		t.Fatalf("zero IP must not push, got %d requests", rec.count())
	}
	st, found := loadState(cfg.StatePath)
	if !found {
		t.Fatal("state must be written")
	}
	if !strings.Contains(st.LastSummary, "hosts=no-ips") || !strings.Contains(st.LastSummary, "push=no-ips") {
		t.Fatalf("summary wrong: %q", st.LastSummary)
	}
	if st.NextRun == 0 {
		t.Fatal("next_run must be set")
	}
}

func TestRunPassHostsOnlySingleFamily(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	cfg.IPv4 = FamilyConfig{Sources: []SourceConfig{
		{Type: "list", IPs: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3"}, Limit: 2},
	}}
	cfg.Hosts = HostsConfig{Enabled: true, Domains: []string{"d1.example.com", "d2.example.com"}}
	orig := []byte("user line\n# BEGIN cfhost\n2606:4700::9 d1.example.com\n# END cfhost\n")
	if err := os.WriteFile(cfg.HostsPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := RunPass(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	hosts, _ := os.ReadFile(cfg.HostsPath)
	if !strings.HasPrefix(string(hosts), "user line\n") {
		t.Fatalf("outside block lost: %q", hosts)
	}
	if strings.Contains(string(hosts), "2606:") {
		t.Fatalf("old v6 line must be removed: %q", hosts)
	}
	wantLines := []string{"1.1.1.1 d1.example.com", "1.1.1.1 d2.example.com", "2.2.2.2 d1.example.com", "2.2.2.2 d2.example.com"}
	for _, line := range wantLines {
		if !strings.Contains(string(hosts), line) {
			t.Fatalf("missing hosts line %q in:\n%s", line, hosts)
		}
	}
	if strings.Contains(string(hosts), "3.3.3.3") {
		t.Fatalf("limit should exclude 3.3.3.3:\n%s", hosts)
	}
	snap, err := os.ReadFile(filepath.Join(dir, "hosts.snapshot"))
	if err != nil || string(snap) != string(orig) {
		t.Fatalf("snapshot must preserve pre-write bytes (err=%v): %q", err, snap)
	}
	st, _ := loadState(cfg.StatePath)
	if st.CurrentV4 != "1.1.1.1" || len(st.CurrentV4s) != 2 || st.CurrentV6 != "" {
		t.Fatalf("state current addresses wrong: %+v", st)
	}
}

func TestRunPassPushOnlyAndScopes(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	cfg.IPv4 = FamilyConfig{Sources: []SourceConfig{
		{Type: "list", IPs: []string{"1.1.1.1", "2.2.2.2"}, Limit: 2},
	}}
	cfg.IPv6 = FamilyConfig{Sources: []SourceConfig{
		{Type: "list", IPs: []string{"2606:4700::1"}, Limit: 1},
	}}
	rec := &pushRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	cfhub := true
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "secret", Source: "src", TTL: 120,
		CFHub: &cfhub, ISPs: []string{"national", "chinanet"}}
	hostsSentinel := []byte("do not touch\n")
	if err := os.WriteFile(cfg.HostsPath, hostsSentinel, 0o644); err != nil {
		t.Fatal(err)
	}

	if err := RunPass(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if rec.count() != 2 {
		t.Fatalf("want one POST per scope (2), got %d", rec.count())
	}
	scopes := map[string]bool{}
	for i, body := range rec.requests {
		scope, _ := body["scope"].(string)
		scopes[scope] = true
		if rec.auth[i] != "Bearer secret" {
			t.Fatalf("auth header wrong: %q", rec.auth[i])
		}
		if body["source"] != "src" || body["ttl"].(float64) != 120 {
			t.Fatalf("push body wrong: %v", body)
		}
		if body["cfhub"] != true {
			t.Fatalf("cfhub true missing: %v", body)
		}
		v4, _ := body["ipv4"].([]any)
		v6, _ := body["ipv6"].([]any)
		if len(v4) != 2 || len(v6) != 1 {
			t.Fatalf("family lists wrong: %v", body)
		}
	}
	if !scopes["isp:national"] || !scopes["isp:chinanet"] {
		t.Fatalf("scopes wrong: %v", scopes)
	}
	gotHosts, _ := os.ReadFile(cfg.HostsPath)
	if string(gotHosts) != string(hostsSentinel) {
		t.Fatalf("hosts disabled must not be touched: %q", gotHosts)
	}
}

func TestRunPassPushSingleFamilyEmptyOther(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	cfg.IPv4 = FamilyConfig{Sources: []SourceConfig{
		{Type: "list", IPs: []string{"1.1.1.1"}, Limit: 1},
	}}
	rec := &pushRecorder{}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "t", Source: "cfhost", TTL: 60, ISPs: []string{"national"}}
	if err := RunPass(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if rec.count() != 1 {
		t.Fatalf("want 1 request, got %d", rec.count())
	}
	body := rec.requests[0]
	v4, _ := body["ipv4"].([]any)
	v6, ok := body["ipv6"].([]any)
	if len(v4) != 1 || !ok || len(v6) != 0 {
		t.Fatalf("push family payload wrong: %v", body)
	}
	if _, exists := body["cfhub"]; exists {
		t.Fatalf("omitted cfhub must not be sent: %v", body)
	}
}

func TestRequestReloadNotRunning(t *testing.T) {
	clearEnv(t)
	path := writeConfigFile(t, `{}`)
	t.Setenv("CFHOST_CONFIG", path)
	if err := RequestReload(); err == nil || !strings.Contains(err.Error(), "not running") {
		t.Fatalf("want not running error, got %v", err)
	}
}

func TestLoopReloadValidAndInvalid(t *testing.T) {
	clearEnv(t)
	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.json")
	statePath := filepath.Join(dir, "cfhost-state.json")
	hostsPath := filepath.Join(dir, "hosts")
	t.Setenv("CFHOST_CONFIG", configPath)
	t.Setenv("CFHOST_STATE_PATH", statePath)
	t.Setenv("CFHOST_HOSTS_PATH", hostsPath)

	write := func(body string) {
		if err := os.WriteFile(configPath, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeInterval := func(min int) string {
		b, _ := json.Marshal(map[string]any{
			"schedule": map[string]any{"mode": "interval", "interval_min": min},
			"ipv4":     map[string]any{"sources": []any{map[string]any{"type": "list", "ips": []string{"1.1.1.1"}, "limit": 1}}},
		})
		return string(b)
	}
	write(writeInterval(60))

	cfg, err := LoadConfig()
	if err != nil {
		t.Fatal(err)
	}
	release, err := acquireLock(cfg.StatePath)
	if err != nil {
		t.Fatal(err)
	}
	defer release()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- runLoop(ctx, cfg) }()

	// Wait for initial immediate pass state.
	deadline := time.Now().Add(5 * time.Second)
	for {
		if st, found := loadState(statePath); found && st.NextRun > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("initial pass did not write state")
		}
		time.Sleep(20 * time.Millisecond)
	}
	before, _ := loadState(statePath)
	time.Sleep(1100 * time.Millisecond) // let the loop enter the wait ticker

	// Reload with a new interval: next_run should move forward without an
	// immediate extra pass.
	write(writeInterval(120))
	if err := RequestReload(); err != nil {
		t.Fatalf("RequestReload valid: %v", err)
	}
	deadline = time.Now().Add(4 * time.Second)
	for {
		st, _ := loadState(statePath)
		if st.NextRun > before.NextRun+60*59 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("next_run did not advance after reload: before=%d now=%d", before.NextRun, st.NextRun)
		}
		time.Sleep(50 * time.Millisecond)
	}
	if _, err := os.Stat(reloadTriggerPath(statePath)); !os.IsNotExist(err) {
		t.Fatalf("reload trigger should be consumed, stat err=%v", err)
	}

	// Invalid config: reload must be rejected and loop keeps running with old
	// config (no trigger file written).
	write(`{"schedule":{"mode":"bogus"}}`)
	if err := RequestReload(); err == nil {
		t.Fatal("invalid config reload should fail")
	}
	if _, err := os.Stat(reloadTriggerPath(statePath)); !os.IsNotExist(err) {
		t.Fatalf("failed reload must not write trigger, stat err=%v", err)
	}

	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("loop returned error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("loop did not stop on cancel")
	}
}

func TestRunPassContextPushPartialFailureContinues(t *testing.T) {
	dir := t.TempDir()
	cfg := newTestConfig(t, dir)
	cfg.IPv4 = FamilyConfig{Sources: []SourceConfig{{Type: "list", IPs: []string{"1.1.1.1"}, Limit: 1}}}
	rec := &pushRecorder{failScope: "isp:bad"}
	srv := httptest.NewServer(http.HandlerFunc(rec.handler))
	defer srv.Close()
	cfg.Push = PushConfig{Enabled: true, URL: srv.URL, Token: "t", Source: "cfhost", TTL: 60, ISPs: []string{"bad", "national"}}
	if err := RunPass(context.Background(), cfg); err != nil {
		t.Fatal(err)
	}
	if rec.count() != 2 {
		t.Fatalf("failure on one scope must not stop the other: %d requests", rec.count())
	}
	st, _ := loadState(cfg.StatePath)
	if !strings.Contains(st.LastSummary, "push=push-fail") {
		t.Fatalf("summary should record push failure: %q", st.LastSummary)
	}
}
