package cfhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var allEnvKeys = []string{
	"CFHOST_CONFIG", "CFHOST_MANAGED_DOMAINS", "CFHOST_SOURCES",
	"CFHOST_CONCURRENCY", "CFHOST_TIMEOUT_MS", "CFHOST_ROUNDS",
	"CFHOST_HYSTERESIS", "CFHOST_FAILOVER_ROUNDS", "CFHOST_INTERVAL_MIN",
	"CFHOST_HOSTS_PATH", "CFHOST_STATE_PATH", "CFHOST_CANDIDATE_LIMIT",
	"CFHOST_HTTP_VERIFY", "CFHOST_HOSTS_IPS",
}

func clearEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	for _, k := range allEnvKeys {
		t.Setenv(k, "")
	}
	t.Setenv("XDG_CONFIG_HOME", dir)
	return dir
}

func writeConfigFile(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func loadWithConfig(t *testing.T, body string) *Config {
	t.Helper()
	clearEnv(t)
	path := writeConfigFile(t, body)
	t.Setenv("CFHOST_CONFIG", path)
	cfg, err := LoadConfig()
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	return cfg
}

func TestLoadConfigMinimalDefaults(t *testing.T) {
	cfg := loadWithConfig(t, `{}`)
	if cfg.Schedule.Mode != "interval" || cfg.Schedule.IntervalMin != 60 {
		t.Fatalf("schedule defaults wrong: %+v", cfg.Schedule)
	}
	if cfg.Hosts.Enabled || cfg.Push.Enabled {
		t.Fatalf("features must default off: %+v %+v", cfg.Hosts, cfg.Push)
	}
	if cfg.Push.Source != "cfhost" || cfg.Push.TTL != 86400 {
		t.Fatalf("push defaults wrong: %+v", cfg.Push)
	}
	if cfg.HostsPath != defaultHostsPath() {
		t.Fatalf("hosts path = %q, want system default %q", cfg.HostsPath, defaultHostsPath())
	}
	if filepath.Base(cfg.StatePath) != "cfhost-state.json" {
		t.Fatalf("state path = %q", cfg.StatePath)
	}
	if cfg.Schedule.Interval() != time.Hour {
		t.Fatalf("interval duration = %v", cfg.Schedule.Interval())
	}
}

func TestLoadConfigFullAndNormalization(t *testing.T) {
	cfg := loadWithConfig(t, `{
		"schedule": {"mode": "times", "times": ["20:00", "08:00", "08:00"]},
		"ipv4": {"sources": [
			{"type": "file", "path": "v4.txt", "limit": 2},
			{"type": "pool", "url": "https://example.com/pools", "limit": 3},
			{"type": "domains", "domains": ["a.example.com."], "limit": 1},
			{"type": "list", "ips": ["1.2.3.4"], "limit": 1}
		]},
		"ipv6": {"sources": [
			{"type": "pool", "url": "https://example.com/pools", "isp": "Chinanet", "limit": 2}
		]},
		"hosts": {"enabled": true, "domains": ["doh.example.com."]},
		"push": {
			"enabled": true,
			"url": "https://cf.example.com/admin/preferred",
			"token": "secret",
			"cfhub": false,
			"isps": ["national", "isp:Chinanet", "chinanet"]
		}
	}`)
	if cfg.Schedule.Mode != "times" || strings.Join(cfg.Schedule.Times, ",") != "08:00,20:00" {
		t.Fatalf("times normalization wrong: %+v", cfg.Schedule)
	}
	if len(cfg.IPv4.Sources) != 4 || cfg.IPv4.Sources[1].ISP != "national" {
		t.Fatalf("ipv4 sources wrong: %+v", cfg.IPv4.Sources)
	}
	if cfg.IPv4.Sources[2].Domains[0] != "a.example.com" {
		t.Fatalf("domain not normalized: %+v", cfg.IPv4.Sources[2])
	}
	if cfg.IPv6.Sources[0].ISP != "chinanet" {
		t.Fatalf("isp not normalized: %+v", cfg.IPv6.Sources[0])
	}
	if !cfg.Hosts.Enabled || cfg.Hosts.Domains[0] != "doh.example.com" {
		t.Fatalf("hosts config wrong: %+v", cfg.Hosts)
	}
	if len(cfg.Push.ISPs) != 2 || cfg.Push.ISPs[0] != "national" || cfg.Push.ISPs[1] != "chinanet" {
		t.Fatalf("isps normalization wrong: %+v", cfg.Push.ISPs)
	}
	if cfg.Push.CFHub == nil || *cfg.Push.CFHub {
		t.Fatalf("cfhub false must be preserved: %+v", cfg.Push.CFHub)
	}
}

func TestLoadConfigUnknownLegacyFieldsRejected(t *testing.T) {
	clearEnv(t)
	cases := []string{
		`{"managed_domains":["a.example.com"]}`,
		`{"sources":["list:1.1.1.1"]}`,
		`{"hysteresis":0.2}`,
		`{"hosts":{"enabled":false,"path":"x"}}`,
		`{"hosts_ips":3}`,
		`{"DNS1":"https://dns.alidns.com/dns-query"}`,
		`{"schedule":{"mode":"interval","interval_min":1,"unknown":true}}`,
		`{"ConfigPath":"x"}`,
		`{"hosts_path":"x"}`,
	}
	for _, body := range cases {
		path := writeConfigFile(t, body)
		t.Setenv("CFHOST_CONFIG", path)
		if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "unknown field") {
			t.Fatalf("body %s: want unknown field error, got %v", body, err)
		}
	}
}

func TestLoadConfigMissingAndMalformed(t *testing.T) {
	clearEnv(t)
	t.Setenv("CFHOST_CONFIG", filepath.Join(t.TempDir(), "absent.json"))
	if _, err := LoadConfig(); err == nil || !strings.Contains(err.Error(), "read config") {
		t.Fatalf("missing config should error, got %v", err)
	}
	path := writeConfigFile(t, `{`)
	t.Setenv("CFHOST_CONFIG", path)
	if _, err := LoadConfig(); err == nil {
		t.Fatal("malformed json should error")
	}
	path = writeConfigFile(t, `{}{}`)
	t.Setenv("CFHOST_CONFIG", path)
	if _, err := LoadConfig(); err == nil {
		t.Fatal("trailing json should error")
	}
}

func TestLoadConfigValidationErrors(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"bad schedule mode", `{"schedule":{"mode":"cron"}}`, "schedule.mode"},
		{"times empty", `{"schedule":{"mode":"times"}}`, "schedule.times"},
		{"times invalid", `{"schedule":{"mode":"times","times":["25:00"]}}`, "schedule.times"},
		{"missing limit", `{"ipv4":{"sources":[{"type":"list","ips":["1.2.3.4"]}]}}`, "limit"},
		{"limit too big", `{"ipv4":{"sources":[{"type":"list","ips":["1.2.3.4"],"limit":300}]}}`, "limit"},
		{"unknown type", `{"ipv4":{"sources":[{"type":"api","limit":1}]}}`, "unknown source type"},
		{"file missing path", `{"ipv4":{"sources":[{"type":"file","limit":1}]}}`, "path is required"},
		{"pool non-https", `{"ipv4":{"sources":[{"type":"pool","url":"http://x.example.com","limit":1}]}}`, "HTTPS"},
		{"pool bad isp", `{"ipv4":{"sources":[{"type":"pool","url":"https://x.example.com","isp":"bad_isp","limit":1}]}}`, "invalid isp"},
		{"domains empty", `{"ipv4":{"sources":[{"type":"domains","domains":[],"limit":1}]}}`, "domains is required"},
		{"domains invalid", `{"ipv6":{"sources":[{"type":"domains","domains":["bad_domain"],"limit":1}]}}`, "invalid domain"},
		{"list empty", `{"ipv4":{"sources":[{"type":"list","ips":[],"limit":1}]}}`, "ips is required"},
		{"list invalid ip", `{"ipv4":{"sources":[{"type":"list","ips":["not-ip"],"limit":1}]}}`, "invalid ip"},
		{"hosts enabled no domains", `{"hosts":{"enabled":true}}`, "hosts.domains is required"},
		{"hosts invalid domain", `{"hosts":{"enabled":true,"domains":["bad_domain"]}}`, "invalid domain"},
		{"push missing url", `{"push":{"enabled":true,"token":"t","isps":["national"]}}`, "push.url is required"},
		{"push bad url", `{"push":{"enabled":true,"url":"ftp://x","token":"t","isps":["national"]}}`, "push.url"},
		{"push missing token", `{"push":{"enabled":true,"url":"https://x","isps":["national"]}}`, "push.token is required"},
		{"push missing isps", `{"push":{"enabled":true,"url":"https://x","token":"t"}}`, "push.isps is required"},
		{"push bad isp", `{"push":{"enabled":true,"url":"https://x","token":"t","isps":["bad_isp"]}}`, "invalid isp"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			clearEnv(t)
			path := writeConfigFile(t, tc.body)
			t.Setenv("CFHOST_CONFIG", path)
			_, err := LoadConfig()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want error containing %q, got %v", tc.want, err)
			}
		})
	}
}

func TestLoadConfigClampsAndCfhubThreeStates(t *testing.T) {
	cfg := loadWithConfig(t, `{"schedule":{"mode":"interval","interval_min":99999},"push":{"enabled":false,"ttl":5}}`)
	if cfg.Schedule.IntervalMin != 1440 {
		t.Fatalf("interval should clamp to 1440, got %d", cfg.Schedule.IntervalMin)
	}
	if cfg.Push.TTL != 60 {
		t.Fatalf("ttl should clamp to 60, got %d", cfg.Push.TTL)
	}
	cfg = loadWithConfig(t, `{"schedule":{"mode":"interval","interval_min":-3},"push":{"enabled":false,"ttl":999999}}`)
	if cfg.Schedule.IntervalMin != 1 {
		t.Fatalf("interval should clamp to 1, got %d", cfg.Schedule.IntervalMin)
	}
	if cfg.Push.TTL != 86400 {
		t.Fatalf("ttl should clamp to 86400, got %d", cfg.Push.TTL)
	}
	cfg = loadWithConfig(t, `{"push":{"enabled":false,"cfhub":true}}`)
	if cfg.Push.CFHub == nil || !*cfg.Push.CFHub {
		t.Fatal("cfhub true pointer lost")
	}
	cfg = loadWithConfig(t, `{"push":{"enabled":false}}`)
	if cfg.Push.CFHub != nil {
		t.Fatal("omitted cfhub must stay nil")
	}
}

func TestDeployTemplateValid(t *testing.T) {
	clearEnv(t)
	template := filepath.Join("..", "..", "deploy", "cfhost-config.json")
	cfg, err := loadConfigFile(template)
	if err != nil {
		t.Fatalf("deploy template invalid: %v", err)
	}
	if cfg.Hosts.Enabled || cfg.Push.Enabled {
		t.Fatal("template features should default off")
	}
}
