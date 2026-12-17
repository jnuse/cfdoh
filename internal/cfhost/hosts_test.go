package cfhost

import (
	"bytes"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var (
	td = []string{"d1.example.com", "d2.example.com"}
	v4 = netip.MustParseAddr("1.2.3.4")
	v6 = netip.MustParseAddr("2606:4700::1111")
)

func hostsFileWithBlock(t *testing.T, dir string) string {
	t.Helper()
	path := filepath.Join(dir, "hosts")
	old := renderBlock(td, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, nil)
	if err := os.WriteFile(path, old, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func snapshotPath(t *testing.T, dir string) string {
	t.Helper()
	return filepath.Join(dir, "hosts.snapshot")
}

func TestSpliceBlockPreservesOutsideBytes(t *testing.T) {
	prefix := "user entry\r\n# manual mapping\r\n"
	suffix := "tail without newline"
	old := renderBlock(td, []netip.Addr{netip.MustParseAddr("9.9.9.9")}, nil)
	data := append([]byte(prefix), old...)
	data = append(data, suffix...)

	newBlock := renderBlock(td, []netip.Addr{v4}, []netip.Addr{v6})
	out, changed := spliceBlock(data, newBlock)
	if !changed {
		t.Fatal("address change must alter content")
	}
	if !bytes.HasPrefix(out, []byte(prefix)) {
		t.Fatalf("prefix not preserved:\n%q", out)
	}
	if !bytes.HasSuffix(out, []byte(suffix)) {
		t.Fatalf("suffix not preserved:\n%q", out)
	}
	if !bytes.Contains(out, newBlock) {
		t.Fatalf("new block missing:\n%q", out)
	}
	if bytes.Contains(out, []byte("9.9.9.9")) {
		t.Fatalf("old address still present:\n%q", out)
	}
}

func TestSpliceBlockAppendsWithoutMarker(t *testing.T) {
	data := []byte("entry")
	out, changed := spliceBlock(data, renderBlock(td, []netip.Addr{v4}, nil))
	if !changed {
		t.Fatal("append must change content")
	}
	if !bytes.HasPrefix(out, []byte("entry\n")) {
		t.Fatalf("missing newline inserted:\n%q", out)
	}
	if !bytes.HasSuffix(out, renderBlock(td, []netip.Addr{v4}, nil)) {
		t.Fatalf("block not appended:\n%q", out)
	}
	out, _ = spliceBlock(nil, renderBlock(td, []netip.Addr{v4}, nil))
	if !bytes.Equal(out, renderBlock(td, []netip.Addr{v4}, nil)) {
		t.Fatalf("empty file splice wrong:\n%q", out)
	}
}

func TestSpliceBlockMissingEndMarker(t *testing.T) {
	data := []byte("keep\n# BEGIN cfhost\n1.1.1.1 old\n")
	out, _ := spliceBlock(data, renderBlock(td, []netip.Addr{v4}, nil))
	if !bytes.HasPrefix(out, []byte("keep\n")) {
		t.Fatalf("prefix lost:\n%q", out)
	}
	if !bytes.Equal(out, append([]byte("keep\n"), renderBlock(td, []netip.Addr{v4}, nil)...)) {
		t.Fatalf("unterminated block should be rebuilt:\n%q", out)
	}
}

func TestUpdateHostsRoundTripAndMode(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	if err := os.WriteFile(path, []byte("user 127.0.0.1 mapping\r\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o600); err != nil {
		t.Fatal(err)
	}

	written, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, []netip.Addr{v6})
	if err != nil || !written {
		t.Fatalf("first update: written=%v err=%v", written, err)
	}
	st, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("mode not preserved: %v", st.Mode().Perm())
	}
	data, _ := os.ReadFile(path)
	if !bytes.HasPrefix(data, []byte("user 127.0.0.1 mapping\r\n")) {
		t.Fatalf("outside block lost:\n%q", data)
	}
	want := renderBlock(td, []netip.Addr{v4}, []netip.Addr{v6})
	if !bytes.Contains(data, want) {
		t.Fatalf("block content wrong:\n%q", data)
	}

	before, _ := os.Stat(path)
	time.Sleep(10 * time.Millisecond)
	written, err = updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, []netip.Addr{v6})
	if err != nil {
		t.Fatal(err)
	}
	if written {
		t.Fatal("unchanged content must not rewrite")
	}
	after, _ := os.Stat(path)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("mtime changed despite no write")
	}

	// Removing v6 must rewrite the block with IPv4 lines only.
	written, err = updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{netip.MustParseAddr("5.6.7.8")}, nil)
	if err != nil || !written {
		t.Fatalf("changed update: written=%v err=%v", written, err)
	}
	data, _ = os.ReadFile(path)
	if bytes.Contains(data, []byte("2606:4700::1111")) {
		t.Fatalf("old v6 line must be removed:\n%q", data)
	}
	if !bytes.Contains(data, renderBlock(td, []netip.Addr{netip.MustParseAddr("5.6.7.8")}, nil)) {
		t.Fatalf("block not rebuilt:\n%q", data)
	}
}

func TestUpdateHostsMissingFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts")
	written, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, nil)
	if err != nil || !written {
		t.Fatalf("missing hosts file should be created: written=%v err=%v", written, err)
	}
	data, _ := os.ReadFile(path)
	if !bytes.Equal(data, renderBlock(td, []netip.Addr{v4}, nil)) {
		t.Fatalf("created file wrong:\n%q", data)
	}
	if _, err := os.Stat(filepath.Join(dir, "hosts.snapshot")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("empty pre-write state must not snapshot, stat err=%v", err)
	}
}

func TestUpdateHostsTransientReadErrorSkips(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "hosts-as-dir")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	written, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, nil)
	if !errors.Is(err, errHostsSkipped) {
		t.Fatalf("expected skip signal, got %v", err)
	}
	if written {
		t.Fatal("skip must not write anything")
	}
}

func TestUpdateHostsSnapshotKeepsPreWriteBytes(t *testing.T) {
	dir := t.TempDir()
	path := hostsFileWithBlock(t, dir)
	first, _ := os.ReadFile(path)

	if _, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, nil); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "hosts.snapshot"))
	if err != nil {
		t.Fatalf("snapshot missing after write: %v", err)
	}
	if !bytes.Equal(got, first) {
		t.Fatalf("snapshot must hold exact pre-write bytes:\n%q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "hosts.snapshot.tmp")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("snapshot tmp leftover: %v", err)
	}

	second, _ := os.ReadFile(path)
	if _, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{netip.MustParseAddr("5.6.7.8")}, nil); err != nil {
		t.Fatal(err)
	}
	got, err = os.ReadFile(filepath.Join(dir, "hosts.snapshot"))
	if err != nil || !bytes.Equal(got, second) {
		t.Fatalf("second snapshot wrong (err=%v):\n%q", err, got)
	}
	got, err = os.ReadFile(filepath.Join(dir, "hosts.snapshot.1"))
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("rotated generation must hold the first pre-write state (err=%v):\n%q", err, got)
	}
}

func TestUpdateHostsSnapshotFailureSkipsWrite(t *testing.T) {
	dir := t.TempDir()
	path := hostsFileWithBlock(t, dir)
	orig, _ := os.ReadFile(path)

	written, err := updateHosts(path, filepath.Join(dir, "no-such-dir", "hosts.snapshot"), td, []netip.Addr{v4}, nil)
	if !errors.Is(err, errHostsSkipped) {
		t.Fatalf("snapshot failure must skip, got %v", err)
	}
	if written {
		t.Fatal("skip must not report a write")
	}
	got, _ := os.ReadFile(path)
	if !bytes.Equal(got, orig) {
		t.Fatalf("hosts must stay untouched after snapshot failure:\n%q", got)
	}
}

func TestUpdateHostsUnchangedLeavesSnapshotAlone(t *testing.T) {
	dir := t.TempDir()
	path := hostsFileWithBlock(t, dir)
	if _, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, nil); err != nil {
		t.Fatal(err)
	}
	snap := filepath.Join(dir, "hosts.snapshot")
	before, _ := os.Stat(snap)
	time.Sleep(10 * time.Millisecond)

	if written, err := updateHosts(path, snapshotPath(t, dir), td, []netip.Addr{v4}, nil); err != nil || written {
		t.Fatalf("unchanged update: written=%v err=%v", written, err)
	}
	after, _ := os.Stat(snap)
	if !after.ModTime().Equal(before.ModTime()) {
		t.Fatal("unchanged update must not touch the snapshot")
	}
}

func TestRenderBlockOrder(t *testing.T) {
	block := string(renderBlock(td, []netip.Addr{v4}, []netip.Addr{v6}))
	want := "# BEGIN cfhost\n1.2.3.4 d1.example.com\n1.2.3.4 d2.example.com\n" +
		"2606:4700::1111 d1.example.com\n2606:4700::1111 d2.example.com\n# END cfhost\n"
	if block != want {
		t.Fatalf("block render wrong:\n%q\nwant\n%q", block, want)
	}
	noV6 := string(renderBlock(td, []netip.Addr{v4}, nil))
	if strings.Contains(noV6, "2606:") {
		t.Fatalf("v4-only block must not contain v6 lines:\n%q", noV6)
	}
	noV4 := string(renderBlock(td, nil, []netip.Addr{v6}))
	if strings.Contains(noV4, "1.2.3.4") || !strings.Contains(noV4, "2606:4700::1111 d1.example.com") {
		t.Fatalf("v6-only block wrong:\n%q", noV4)
	}
}

func TestRenderBlockListOrder(t *testing.T) {
	ip1 := netip.MustParseAddr("1.1.1.1")
	ip2 := netip.MustParseAddr("2.2.2.2")
	v6a := netip.MustParseAddr("2606:4700::1")
	v6b := netip.MustParseAddr("2606:4700::2")
	block := string(renderBlock(td, []netip.Addr{ip1, ip2}, []netip.Addr{v6a, v6b}))
	want := "# BEGIN cfhost\n" +
		"1.1.1.1 d1.example.com\n1.1.1.1 d2.example.com\n" +
		"2.2.2.2 d1.example.com\n2.2.2.2 d2.example.com\n" +
		"2606:4700::1 d1.example.com\n2606:4700::1 d2.example.com\n" +
		"2606:4700::2 d1.example.com\n2606:4700::2 d2.example.com\n" +
		"# END cfhost\n"
	if block != want {
		t.Fatalf("render order wrong:\n%q\nwant\n%q", block, want)
	}
}
