package cfhost

import (
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

func TestStateRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "state.json")
	st := clientState{
		CurrentV4:   "1.2.3.4",
		CurrentV6:   "2606:4700::1",
		CurrentV4s:  []string{"1.2.3.4", "5.6.7.8"},
		CurrentV6s:  []string{"2606:4700::1"},
		LastSummary: "v4=2 v6=1 hosts=written push=push-ok",
		NextRun:     1730000000,
	}
	if err := saveState(path, st); err != nil {
		t.Fatal(err)
	}
	got, found := loadState(path)
	if !found {
		t.Fatal("state file should be found")
	}
	if got.CurrentV4 != st.CurrentV4 || got.CurrentV6 != st.CurrentV6 ||
		got.LastSummary != st.LastSummary || got.NextRun != st.NextRun ||
		len(got.CurrentV4s) != 2 || len(got.CurrentV6s) != 1 {
		t.Fatalf("round trip mismatch: %+v", got)
	}
}

func TestLoadStateMissingAndCorrupt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	if _, found := loadState(path); found {
		t.Fatal("missing file must not be found")
	}
	if err := os.WriteFile(path, []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	st, found := loadState(path)
	if !found {
		t.Fatal("corrupt file still counts as found")
	}
	if st.CurrentV4 != "" || st.CurrentV4s != nil {
		t.Fatalf("corrupt file must decode to empty state: %+v", st)
	}
}

func TestLockRejectsLivePID(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	lock := lockPathFor(statePath)
	if err := os.WriteFile(lock, []byte(strconv.Itoa(os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := acquireLock(statePath); err == nil {
		t.Fatal("live pid in lock must be rejected")
	}
}

func TestLockOverwritesDeadAndCorrupt(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	lock := lockPathFor(statePath)

	// Dead pid: overwritten.
	if err := os.WriteFile(lock, []byte("999999"), 0o644); err != nil {
		t.Fatal(err)
	}
	release, err := acquireLock(statePath)
	if err != nil {
		t.Fatalf("dead pid must be overwritten: %v", err)
	}
	if got, _ := os.ReadFile(lock); string(got) != strconv.Itoa(os.Getpid()) {
		t.Fatalf("lock content wrong: %s", got)
	}
	release()
	if _, err := os.Stat(lock); !os.IsNotExist(err) {
		t.Fatal("release must remove the lock file")
	}

	// Corrupt lock: overwritten.
	if err := os.WriteFile(lock, []byte("not-a-pid"), 0o644); err != nil {
		t.Fatal(err)
	}
	release, err = acquireLock(statePath)
	if err != nil {
		t.Fatalf("corrupt lock must be overwritten: %v", err)
	}
	release()
}

func TestLockConcurrentStartSingleWinner(t *testing.T) {
	// O_EXCL creation must let exactly one of many simultaneous starters win
	// the lock; the rest fail (previously check-then-write let all win).
	statePath := filepath.Join(t.TempDir(), "state.json")
	const n = 8
	start := make(chan struct{})
	var wg sync.WaitGroup
	errs := make([]error, n)
	releases := make([]func(), n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			releases[i], errs[i] = acquireLock(statePath)
		}(i)
	}
	close(start)
	wg.Wait()
	winners := 0
	for i := 0; i < n; i++ {
		if errs[i] == nil {
			winners++
			releases[i]()
		} else if releases[i] != nil {
			releases[i]()
		}
	}
	if winners != 1 {
		t.Fatalf("exactly one lock winner expected, got %d", winners)
	}
}

func TestReadLockPID(t *testing.T) {
	statePath := filepath.Join(t.TempDir(), "state.json")
	if pid := readLockPID(statePath); pid != 0 {
		t.Fatalf("missing lock should read 0, got %d", pid)
	}
	if err := os.WriteFile(lockPathFor(statePath), []byte(" 4242\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if pid := readLockPID(statePath); pid != 4242 {
		t.Fatalf("lock pid should be 4242, got %d", pid)
	}
}
