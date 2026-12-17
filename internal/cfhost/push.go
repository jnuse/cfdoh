package cfhost

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	pushRequestTimeout = 10 * time.Second
	maxPushAddrs       = 64 // matches the server's per-family cap
	maxBodyPreview     = 512
)

var pushHTTPClient = &http.Client{Timeout: pushRequestTimeout}

type preferredPayload struct {
	IPv4   []string `json:"ipv4"`
	IPv6   []string `json:"ipv6"`
	TTL    int      `json:"ttl"`
	Source string   `json:"source"`
	Scope  string   `json:"scope"`
	CFHub  *bool    `json:"cfhub,omitempty"`
}

func scopeForISP(name string) string {
	name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "isp:")
	return "isp:" + name
}

// uploadPreferred reports one scope to the server's preferred-pool endpoint.
// A failed scope does not stop the others; pushPools aggregates the failures.
func uploadPreferred(ctx context.Context, p PushConfig, scope string, v4, v6 []string) error {
	if v4 == nil {
		v4 = []string{}
	}
	if v6 == nil {
		v6 = []string{}
	}
	payload, err := json.Marshal(preferredPayload{
		IPv4:   v4,
		IPv6:   v6,
		TTL:    p.TTL,
		Source: p.Source,
		Scope:  scope,
		CFHub:  p.CFHub,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+p.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := pushHTTPClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxBodyPreview+1))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(body, &out); err != nil || !out.OK {
		return fmt.Errorf("unexpected response: %s", strings.TrimSpace(string(body)))
	}
	return nil
}

func addrStrings(addrs []netip.Addr) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out
}

// pushPools posts the same final filtered IPv4/IPv6 lists to every configured
// ISP scope, one POST per scope. A failed scope does not stop the rest; the
// returned error aggregates failures.
func pushPools(ctx context.Context, p PushConfig, v4, v6 []netip.Addr) error {
	if len(p.ISPs) == 0 {
		return errors.New("push has no configured ISPs")
	}
	if len(v4) > maxPushAddrs || len(v6) > maxPushAddrs {
		return fmt.Errorf("filtered addresses exceed the per-family push limit (%d)", maxPushAddrs)
	}
	v4s, v6s := addrStrings(v4), addrStrings(v6)
	failed := 0
	for _, name := range p.ISPs {
		scope := scopeForISP(name)
		if err := uploadPreferred(ctx, p, scope, v4s, v6s); err != nil {
			failed++
			slog.Warn("event", "event", "push_failed", "detail", fmt.Sprintf("scope=%s error=%v", scope, err))
			fmt.Fprintf(os.Stderr, "cfhost: push %s: %v\n", scope, err)
			continue
		}
		slog.Info("event", "event", "push_done", "detail",
			fmt.Sprintf("scope=%s v4=%d v6=%d ttl=%d", scope, len(v4s), len(v6s), p.TTL))
		fmt.Printf("cfhost: push %s: ok (v4=%d v6=%d ttl=%d)\n", scope, len(v4s), len(v6s), p.TTL)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d pools failed", failed, len(p.ISPs))
	}
	return nil
}

// Push performs the manual `cfhost push` command: it fetches/filters both
// families and pushes them to the configured scopes without touching hosts.
func Push(ctx context.Context, cfg *Config) error {
	if !cfg.Push.Enabled {
		return errors.New("push is disabled in config.json (push.enabled=false)")
	}
	v4 := fetchFamily(ctx, cfg, 4, defaultFetcher)
	v6 := fetchFamily(ctx, cfg, 6, defaultFetcher)
	if len(v4) == 0 && len(v6) == 0 {
		fmt.Println("cfhost: no IP addresses found, nothing pushed")
		return nil
	}
	if err := pushPools(ctx, cfg.Push, v4, v6); err != nil {
		return fmt.Errorf("push: %w", err)
	}
	return nil
}
