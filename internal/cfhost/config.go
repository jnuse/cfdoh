package cfhost

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Config is the client configuration loaded from config.json. Runtime paths
// (ConfigPath/StatePath/HostsPath) are derived, never JSON configurable.
type Config struct {
	Schedule ScheduleConfig `json:"schedule"`
	IPv4     FamilyConfig   `json:"ipv4"`
	IPv6     FamilyConfig   `json:"ipv6"`
	Hosts    HostsConfig    `json:"hosts"`
	Push     PushConfig     `json:"push"`

	ConfigPath string `json:"-"`
	StatePath  string `json:"-"`
	HostsPath  string `json:"-"`
}

type ScheduleConfig struct {
	Mode        string   `json:"mode"`
	IntervalMin int      `json:"interval_min"`
	Times       []string `json:"times"`
}

func (s ScheduleConfig) Interval() time.Duration {
	return time.Duration(s.IntervalMin) * time.Minute
}

type FamilyConfig struct {
	Sources []SourceConfig `json:"sources"`
}

type SourceConfig struct {
	Type    string   `json:"type"`
	Path    string   `json:"path,omitempty"`
	URL     string   `json:"url,omitempty"`
	ISP     string   `json:"isp,omitempty"`
	Domains []string `json:"domains,omitempty"`
	IPs     []string `json:"ips,omitempty"`
	Limit   int      `json:"limit"`
}

type HostsConfig struct {
	Enabled bool     `json:"enabled"`
	Domains []string `json:"domains,omitempty"`
}

type PushConfig struct {
	Enabled bool     `json:"enabled"`
	URL     string   `json:"url,omitempty"`
	Token   string   `json:"token,omitempty"`
	Source  string   `json:"source,omitempty"`
	TTL     int      `json:"ttl,omitempty"`
	CFHub   *bool    `json:"cfhub,omitempty"`
	ISPs    []string `json:"isps,omitempty"`
}

const (
	defaultIntervalMin = 60
	minIntervalMin     = 1
	maxIntervalMin     = 1440
	defaultPushTTL     = 86400
	minPushTTL         = 60
	maxPushTTL         = 86400
	defaultPushSource  = "cfhost"
	minSourceLimit     = 1
	maxSourceLimit     = 256
)

// configPath resolves the config file location: CFHOST_CONFIG when set,
// otherwise config.json next to the executable (portable layout). The second
// return reports whether CFHOST_CONFIG was explicitly set.
func configPath() (path string, explicit bool) {
	if p := strings.TrimSpace(os.Getenv("CFHOST_CONFIG")); p != "" {
		return p, true
	}
	return defaultConfigPath(), false
}

func defaultConfigPath() string {
	if exe, err := os.Executable(); err == nil {
		return filepath.Join(filepath.Dir(exe), "config.json")
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "cfdoh", "config.json")
}

func defaultStatePath(configPath string) string {
	return filepath.Join(filepath.Dir(configPath), "cfhost-state.json")
}

func resolveStatePath() string {
	if p := strings.TrimSpace(os.Getenv("CFHOST_STATE_PATH")); p != "" {
		return p
	}
	path, _ := configPath()
	return defaultStatePath(path)
}

func defaultHostsPath() string {
	if runtime.GOOS == "windows" {
		return `C:\Windows\System32\drivers\etc\hosts`
	}
	return "/etc/hosts"
}

func resolveHostsPath() string {
	if p := strings.TrimSpace(os.Getenv("CFHOST_HOSTS_PATH")); p != "" {
		return p
	}
	return defaultHostsPath()
}

// LoadConfig reads and validates config.json. Unknown JSON fields (including
// all removed legacy keys) are rejected.
func LoadConfig() (*Config, error) {
	path, _ := configPath()
	cfg, err := loadConfigFile(path)
	if err != nil {
		return nil, err
	}
	if p := strings.TrimSpace(os.Getenv("CFHOST_STATE_PATH")); p != "" {
		cfg.StatePath = p
	}
	return cfg, nil
}

func loadConfigFile(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("cfhost: read config %s: %w", path, err)
	}
	cfg := &Config{
		ConfigPath: path,
		StatePath:  defaultStatePath(path),
		HostsPath:  resolveHostsPath(),
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(cfg); err != nil {
		return nil, fmt.Errorf("cfhost: parse config %s: %w", path, err)
	}
	if err := ensureJSONEOF(dec); err != nil {
		return nil, fmt.Errorf("cfhost: parse config %s: %w", path, err)
	}
	if err := cfg.normalize(); err != nil {
		return nil, err
	}
	return cfg, nil
}

func ensureJSONEOF(dec *json.Decoder) error {
	var extra any
	if err := dec.Decode(&extra); err == io.EOF {
		return nil
	} else if err != nil {
		return err
	}
	return fmt.Errorf("unexpected trailing JSON value")
}

var ispNameRe = regexp.MustCompile(`^[a-z][a-z0-9-]{1,23}$`)

func (cfg *Config) normalize() error {
	// schedule
	cfg.Schedule.Mode = strings.ToLower(strings.TrimSpace(cfg.Schedule.Mode))
	if cfg.Schedule.Mode == "" {
		cfg.Schedule.Mode = "interval"
	}
	switch cfg.Schedule.Mode {
	case "interval":
		if cfg.Schedule.IntervalMin == 0 {
			cfg.Schedule.IntervalMin = defaultIntervalMin
		}
		if cfg.Schedule.IntervalMin < minIntervalMin {
			slog.Warn("cfhost: schedule.interval_min below minimum, clamped", "value", cfg.Schedule.IntervalMin, "min", minIntervalMin)
			cfg.Schedule.IntervalMin = minIntervalMin
		} else if cfg.Schedule.IntervalMin > maxIntervalMin {
			slog.Warn("cfhost: schedule.interval_min above maximum, clamped", "value", cfg.Schedule.IntervalMin, "max", maxIntervalMin)
			cfg.Schedule.IntervalMin = maxIntervalMin
		}
	case "times":
		times, err := normalizeTimes(cfg.Schedule.Times)
		if err != nil {
			return err
		}
		cfg.Schedule.Times = times
	default:
		return fmt.Errorf("cfhost: schedule.mode must be \"interval\" or \"times\", got %q", cfg.Schedule.Mode)
	}

	if err := normalizeFamily("ipv4", &cfg.IPv4); err != nil {
		return err
	}
	if err := normalizeFamily("ipv6", &cfg.IPv6); err != nil {
		return err
	}
	if err := cfg.normalizeHosts(); err != nil {
		return err
	}
	if err := cfg.normalizePush(); err != nil {
		return err
	}
	return nil
}

func normalizeFamily(name string, fam *FamilyConfig) error {
	for i := range fam.Sources {
		src := &fam.Sources[i]
		src.Type = strings.ToLower(strings.TrimSpace(src.Type))
		if src.Limit < minSourceLimit || src.Limit > maxSourceLimit {
			return fmt.Errorf("cfhost: %s.sources[%d] (%s): limit must be between %d and %d", name, i, src.Type, minSourceLimit, maxSourceLimit)
		}
		switch src.Type {
		case "file":
			src.Path = strings.TrimSpace(src.Path)
			if src.Path == "" {
				return fmt.Errorf("cfhost: %s.sources[%d] (file): path is required", name, i)
			}
		case "pool":
			src.URL = strings.TrimSpace(src.URL)
			if src.URL == "" {
				return fmt.Errorf("cfhost: %s.sources[%d] (pool): url is required", name, i)
			}
			if err := validateHTTPSURL(src.URL); err != nil {
				return fmt.Errorf("cfhost: %s.sources[%d] (pool): %w", name, i, err)
			}
			src.ISP = strings.ToLower(strings.TrimSpace(src.ISP))
			if src.ISP == "" {
				src.ISP = "national"
			}
			if src.ISP != "national" && !ispNameRe.MatchString(src.ISP) {
				return fmt.Errorf("cfhost: %s.sources[%d] (pool): invalid isp %q", name, i, src.ISP)
			}
		case "domains":
			if len(src.Domains) == 0 {
				return fmt.Errorf("cfhost: %s.sources[%d] (domains): domains is required", name, i)
			}
			for j := range src.Domains {
				d := strings.TrimSuffix(strings.TrimSpace(src.Domains[j]), ".")
				if !validDomain(d) {
					return fmt.Errorf("cfhost: %s.sources[%d] (domains): invalid domain %q", name, i, src.Domains[j])
				}
				src.Domains[j] = d
			}
		case "list":
			if len(src.IPs) == 0 {
				return fmt.Errorf("cfhost: %s.sources[%d] (list): ips is required", name, i)
			}
			for j := range src.IPs {
				raw := strings.TrimSpace(src.IPs[j])
				if _, err := netip.ParseAddr(raw); err != nil {
					return fmt.Errorf("cfhost: %s.sources[%d] (list): invalid ip %q", name, i, src.IPs[j])
				}
				src.IPs[j] = raw
			}
		default:
			return fmt.Errorf("cfhost: %s.sources[%d]: unknown source type %q", name, i, src.Type)
		}
	}
	return nil
}

func (cfg *Config) normalizeHosts() error {
	for i := range cfg.Hosts.Domains {
		d := strings.TrimSuffix(strings.TrimSpace(cfg.Hosts.Domains[i]), ".")
		if !validDomain(d) {
			return fmt.Errorf("cfhost: hosts.domains[%d]: invalid domain %q", i, cfg.Hosts.Domains[i])
		}
		cfg.Hosts.Domains[i] = d
	}
	if cfg.Hosts.Enabled && len(cfg.Hosts.Domains) == 0 {
		return fmt.Errorf("cfhost: hosts.domains is required when hosts.enabled is true")
	}
	return nil
}

func (cfg *Config) normalizePush() error {
	p := &cfg.Push
	p.URL = strings.TrimSpace(p.URL)
	p.Token = strings.TrimSpace(p.Token)
	p.Source = strings.TrimSpace(p.Source)
	if p.Source == "" {
		p.Source = defaultPushSource
	}
	if p.TTL == 0 {
		p.TTL = defaultPushTTL
	}
	if p.TTL < minPushTTL {
		slog.Warn("cfhost: push.ttl below minimum, clamped", "value", p.TTL, "min", minPushTTL)
		p.TTL = minPushTTL
	} else if p.TTL > maxPushTTL {
		slog.Warn("cfhost: push.ttl above maximum, clamped", "value", p.TTL, "max", maxPushTTL)
		p.TTL = maxPushTTL
	}
	seen := map[string]bool{}
	var isps []string
	for _, raw := range p.ISPs {
		name := strings.ToLower(strings.TrimSpace(raw))
		name = strings.TrimPrefix(name, "isp:")
		if name == "" {
			return fmt.Errorf("cfhost: push.isps contains an empty entry")
		}
		if name != "national" && !ispNameRe.MatchString(name) {
			return fmt.Errorf("cfhost: push.isps: invalid isp %q", raw)
		}
		if seen[name] {
			continue
		}
		seen[name] = true
		isps = append(isps, name)
	}
	p.ISPs = isps
	if p.Enabled {
		if p.URL == "" {
			return fmt.Errorf("cfhost: push.url is required when push.enabled is true")
		}
		if err := validateHTTPURL(p.URL); err != nil {
			return fmt.Errorf("cfhost: push.url: %w", err)
		}
		if p.Token == "" {
			return fmt.Errorf("cfhost: push.token is required when push.enabled is true")
		}
		if len(p.ISPs) == 0 {
			return fmt.Errorf("cfhost: push.isps is required when push.enabled is true")
		}
	} else if p.URL != "" {
		if err := validateHTTPURL(p.URL); err != nil {
			return fmt.Errorf("cfhost: push.url: %w", err)
		}
	}
	return nil
}

func validateHTTPSURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fmt.Errorf("must be an HTTPS URL without credentials or fragment")
	}
	return nil
}

func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("must be an http(s) URL")
	}
	return nil
}

func normalizeTimes(raw []string) ([]string, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("cfhost: schedule.times is required when schedule.mode is \"times\"")
	}
	seen := map[string]bool{}
	var out []string
	for _, v := range raw {
		s := strings.TrimSpace(v)
		t, err := time.Parse("15:04", s)
		if err != nil {
			return nil, fmt.Errorf("cfhost: schedule.times: invalid time %q (want HH:MM)", v)
		}
		norm := t.Format("15:04")
		if seen[norm] {
			continue
		}
		seen[norm] = true
		out = append(out, norm)
	}
	sort.Strings(out)
	return out, nil
}

// domainLabelRe matches a single DNS label: alphanumeric, hyphens inside,
// 1..63 bytes.
var domainLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func validDomain(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if name == "" {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if !domainLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}
