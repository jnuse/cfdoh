package cfhost

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"time"
)

// Main loop: fetch/filter sources on schedule -> update hosts and/or push ->
// save state -> wait until next run, watching for a reload trigger file.
// Reload never runs a pass immediately; it replaces the config and recomputes
// the next scheduled time from the reload moment.

func reloadTriggerPath(statePath string) string {
	return filepath.Join(filepath.Dir(statePath), "cfhost.reload")
}

// RequestReload validates the current config file and signals the running
// daemon by atomically publishing the reload trigger file. It fails when no
// live instance holds the lock.
func RequestReload() error {
	cfg, err := LoadConfig()
	if err != nil {
		return err
	}
	pid := readLockPID(cfg.StatePath)
	if pid <= 0 || !pidAlive(pid) {
		return errors.New("cfhost is not running")
	}
	dir := filepath.Dir(cfg.StatePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("reload dir: %w", err)
	}
	trigger := reloadTriggerPath(cfg.StatePath)
	tmp := trigger + ".tmp"
	if err := os.WriteFile(tmp, []byte(time.Now().Format(time.RFC3339Nano)), 0o644); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("write reload trigger: %w", err)
	}
	if err := os.Rename(tmp, trigger); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("publish reload trigger: %w", err)
	}
	return nil
}

// nextRunAfter computes the next scheduled run strictly after now.
func nextRunAfter(cfg *Config, now time.Time) time.Time {
	if cfg.Schedule.Mode == "times" {
		return nextDailyTime(cfg.Schedule.Times, now)
	}
	return now.Add(cfg.Schedule.Interval())
}

// nextDailyTime returns the earliest local daily HH:MM occurrence strictly
// after now.
func nextDailyTime(times []string, now time.Time) time.Time {
	var best time.Time
	loc := now.Location()
	for _, raw := range times {
		t, err := time.Parse("15:04", raw)
		if err != nil {
			continue
		}
		candidate := time.Date(now.Year(), now.Month(), now.Day(),
			t.Hour(), t.Minute(), 0, 0, loc)
		if !candidate.After(now) {
			candidate = candidate.AddDate(0, 0, 1)
		}
		if best.IsZero() || candidate.Before(best) {
			best = candidate
		}
	}
	return best
}

// RunPass executes one fetch/filter/hosts/push pass and saves state.
func RunPass(ctx context.Context, cfg *Config) error {
	st, _ := loadState(cfg.StatePath)

	v4 := fetchFamily(ctx, cfg, 4, defaultFetcher)
	v6 := fetchFamily(ctx, cfg, 6, defaultFetcher)
	if ctx.Err() != nil {
		return nil
	}
	next := nextRunAfter(cfg, time.Now()).Unix()
	st.NextRun = next

	hostsDecision := "hosts-off"
	pushDecision := "push-off"
	if len(v4) == 0 && len(v6) == 0 {
		hostsDecision = "no-ips"
		pushDecision = "no-ips"
	} else {
		if cfg.Hosts.Enabled {
			written, err := updateHosts(cfg.HostsPath, hostsSnapshotPath(cfg.StatePath),
				cfg.Hosts.Domains, v4, v6)
			switch {
			case err != nil:
				hostsDecision = "skipped"
			case written:
				hostsDecision = "written"
				flushDNS()
				slog.Info("event", "event", "hosts_updated", "detail",
					fmt.Sprintf("domains=%d v4=%d v6=%d", len(cfg.Hosts.Domains), len(v4), len(v6)))
			default:
				hostsDecision = "unchanged"
			}
			if err == nil {
				st.CurrentV4 = headAddrString(v4)
				st.CurrentV4s = addrStrings(v4)
				st.CurrentV6 = headAddrString(v6)
				st.CurrentV6s = addrStrings(v6)
			}
		}
		if cfg.Push.Enabled {
			if err := pushPools(ctx, cfg.Push, v4, v6); err != nil {
				pushDecision = "push-fail"
			} else {
				pushDecision = "push-ok"
			}
		}
	}

	st.LastSummary = fmt.Sprintf("v4=%d v6=%d hosts=%s push=%s",
		len(v4), len(v6), hostsDecision, pushDecision)
	slog.Info("event", "event", "pass_done", "detail", st.LastSummary)
	st.LogNote = logNote()
	if err := saveState(cfg.StatePath, st); err != nil {
		slog.Warn("cfhost: state save failed", "error", err.Error())
	}
	return nil
}

func headAddrString(addrs []netip.Addr) string {
	if len(addrs) == 0 {
		return ""
	}
	return addrs[0].String()
}

// RunOnceLocked is kept for internal callers/tests: one pass under the lock.
func RunOnceLocked(ctx context.Context, cfg *Config) error {
	release, err := acquireLock(cfg.StatePath)
	if err != nil {
		return err
	}
	defer release()
	return RunPass(ctx, cfg)
}

// RunLoop acquires the single-instance lock and repeats passes on schedule.
func RunLoop(ctx context.Context, cfg *Config) error {
	initLogging(cfg.stateDir())
	return runSupervised(ctx, cfg)
}

// loopWithLock is the plain (non-service) loop body, shared by both platforms.
func loopWithLock(ctx context.Context, cfg *Config) error {
	release, err := acquireLock(cfg.StatePath)
	if err != nil {
		return err
	}
	defer release()
	return runLoop(ctx, cfg)
}

// runLoop is the schedule/reload state machine; callers already hold the lock.
func runLoop(ctx context.Context, cfg *Config) error {
	immediate := cfg.Schedule.Mode != "times"
	var next time.Time
	if !immediate {
		next = nextRunAfter(cfg, time.Now())
	}
	for {
		if ctx.Err() != nil {
			return nil
		}
		if immediate {
			if err := RunPass(ctx, cfg); err != nil {
				return err
			}
			next = nextRunAfter(cfg, time.Now())
			immediate = false
			publishNextRun(cfg, next)
			continue
		}
		reloaded, fresh := waitNextRun(ctx, cfg, next)
		if ctx.Err() != nil {
			return nil
		}
		if reloaded {
			cfg = fresh
			next = nextRunAfter(cfg, time.Now())
			slog.Info("event", "event", "config_reloaded", "detail",
				fmt.Sprintf("mode=%s next=%s", cfg.Schedule.Mode, next.Format(time.RFC3339)))
			publishNextRun(cfg, next)
			continue
		}
		if err := RunPass(ctx, cfg); err != nil {
			return err
		}
		next = nextRunAfter(cfg, time.Now())
		publishNextRun(cfg, next)
	}
}

// publishNextRun keeps the state file's next_run in sync with the live
// schedule (best effort; no state file is created just for this).
func publishNextRun(cfg *Config, next time.Time) {
	st, found := loadState(cfg.StatePath)
	if !found {
		return
	}
	st.NextRun = next.Unix()
	if err := saveState(cfg.StatePath, st); err != nil {
		slog.Warn("cfhost: state save failed", "error", err.Error())
	}
}

// waitNextRun waits until next or until a valid reload trigger arrives. On
// ctx cancellation it returns (false, nil). An invalid reloaded config keeps
// the old config and keeps waiting.
func waitNextRun(ctx context.Context, cfg *Config, next time.Time) (bool, *Config) {
	timer := time.NewTimer(time.Until(next))
	defer timer.Stop()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return false, nil
		case <-timer.C:
			return false, nil
		case <-ticker.C:
			trigger := reloadTriggerPath(cfg.StatePath)
			if _, err := os.Stat(trigger); err != nil {
				continue
			}
			if err := os.Remove(trigger); err != nil && !errors.Is(err, os.ErrNotExist) {
				slog.Warn("cfhost: reload trigger removal failed", "error", err.Error())
			}
			fresh, err := LoadConfig()
			if err != nil {
				slog.Warn("cfhost: config reload failed, keeping the previous configuration", "error", err.Error())
				continue
			}
			return true, fresh
		}
	}
}

func (cfg *Config) stateDir() string {
	return stateDirOf(cfg.StatePath)
}
