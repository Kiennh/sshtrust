package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const testHostCA = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBDc36XK1"

func readKnownHosts(t *testing.T, dir string) (string, bool) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "known_hosts"))
	if os.IsNotExist(err) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b), true
}

// The CA publishes no host_pattern: a known_hosts file left by an older version
// (which fell back to "*") is removed, so no Host CA is trusted for any host.
func TestSyncKnownHostsNoPatternRemovesStarFallback(t *testing.T) {
	dir := t.TempDir()
	if _, err := WriteKnownHosts(dir, "*", testHostCA); err != nil {
		t.Fatal(err)
	}
	p, err := SyncKnownHosts(dir, "", "")
	if err != nil || p != "" {
		t.Fatalf("path=%q err=%v", p, err)
	}
	if _, ok := readKnownHosts(t, dir); ok {
		t.Fatal("known_hosts with '*' survived")
	}
}

// Without a file and without a pattern nothing is created.
func TestSyncKnownHostsNoPatternNoFile(t *testing.T) {
	dir := t.TempDir()
	if p, err := SyncKnownHosts(dir, "", testHostCA); err != nil || p != "" {
		t.Fatalf("path=%q err=%v", p, err)
	}
	if _, ok := readKnownHosts(t, dir); ok {
		t.Fatal("known_hosts created without a host_pattern")
	}
}

func TestSyncKnownHostsWritesPatternAndKey(t *testing.T) {
	dir := t.TempDir()
	p, err := SyncKnownHosts(dir, "*.prod.evg.internal", testHostCA)
	if err != nil || p != filepath.Join(dir, "known_hosts") {
		t.Fatalf("path=%q err=%v", p, err)
	}
	got, _ := readKnownHosts(t, dir)
	if got != "@cert-authority *.prod.evg.internal,[*.prod.evg.internal]:* "+testHostCA+"\n" {
		t.Fatalf("known_hosts = %q", got)
	}
}

// A stored key with a type and a base64 blob (two fields) must survive a sync
// that only corrects the pattern: splitting it wrongly would drop the file.
func TestSyncKnownHostsKeepsStoredKeyWhenPatternUnchanged(t *testing.T) {
	dir := t.TempDir()
	if _, err := WriteKnownHosts(dir, "db1.prod.example.com", testHostCA); err != nil {
		t.Fatal(err)
	}
	p, err := SyncKnownHosts(dir, "db1.prod.example.com", "")
	if err != nil || p == "" {
		t.Fatalf("path=%q err=%v: stored Host CA dropped", p, err)
	}
	got, _ := readKnownHosts(t, dir)
	if got != "@cert-authority db1.prod.example.com,[db1.prod.example.com]:* "+testHostCA+"\n" {
		t.Fatalf("known_hosts changed: %q", got)
	}
}

// A stale pattern (old "*") is corrected with the stored key, not dropped.
func TestSyncKnownHostsCorrectsStalePattern(t *testing.T) {
	dir := t.TempDir()
	if _, err := WriteKnownHosts(dir, "*", testHostCA); err != nil {
		t.Fatal(err)
	}
	p, err := SyncKnownHosts(dir, "*.prod.evg.internal", "")
	if err != nil || p == "" {
		t.Fatalf("path=%q err=%v", p, err)
	}
	got, _ := readKnownHosts(t, dir)
	if got != "@cert-authority *.prod.evg.internal,[*.prod.evg.internal]:* "+testHostCA+"\n" {
		t.Fatalf("known_hosts = %q", got)
	}
}

// A file that is not exactly one @cert-authority line is not trusted: removed.
func TestSyncKnownHostsDropsMalformedFile(t *testing.T) {
	cases := map[string]string{
		"two lines": "@cert-authority * " + testHostCA + "\n@cert-authority * " + testHostCA + "\n",
		"garbage":   "hello\n",
		"short":     "@cert-authority *\n",
	}
	for name, content := range cases {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "known_hosts"), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		p, err := SyncKnownHosts(dir, "*.example.com", "")
		if err != nil || p != "" {
			t.Errorf("%s: path=%q err=%v", name, p, err)
		}
		if _, ok := readKnownHosts(t, dir); ok {
			t.Errorf("%s: file kept", name)
		}
	}
}

// Refusing an empty pattern on the write path keeps "*" out of every writer.
func TestWriteKnownHostsRefusesEmptyPattern(t *testing.T) {
	dir := t.TempDir()
	if p, err := WriteKnownHosts(dir, "", testHostCA); err == nil || p != "" {
		t.Fatalf("path=%q err=%v", p, err)
	}
	if strings.Contains(readOr(dir), "@cert-authority") {
		t.Fatal("line written")
	}
}

func readOr(dir string) string {
	b, _ := os.ReadFile(filepath.Join(dir, "known_hosts"))
	return string(b)
}
