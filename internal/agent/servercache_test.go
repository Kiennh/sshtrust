package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestServerCacheRoundTripAndPerms(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state") // does not exist yet
	c := &ServerCache{CAURL: "https://ca", FetchedAt: testNow, Servers: sampleServers()}
	if err := SaveServerCache(dir, c); err != nil {
		t.Fatal(err)
	}
	got, err := LoadServerCache(dir, "https://ca")
	if err != nil || len(got.Servers) != 4 || !got.FetchedAt.Equal(testNow) || got.Servers[1].Accounts[1].Account != "root" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if runtime.GOOS != "windows" {
		st, _ := os.Stat(filepath.Join(dir, "servers.json"))
		if st.Mode().Perm() != 0o600 {
			t.Fatalf("cache mode = %v, want 0600", st.Mode().Perm())
		}
		if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
			t.Fatalf("state dir mode = %v, want 0700", st.Mode().Perm())
		}
	}
	// Atomic write leaves no temp files behind.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Fatalf("temp file left behind: %s", e.Name())
		}
	}
	// Overwriting an existing cache works (rename over an existing file).
	c.Servers = c.Servers[:1]
	if err := SaveServerCache(dir, c); err != nil {
		t.Fatal(err)
	}
	if got, _ := LoadServerCache(dir, "https://ca"); len(got.Servers) != 1 {
		t.Fatalf("overwrite: %+v", got)
	}
}

func TestServerCacheOtherCAAndCorruption(t *testing.T) {
	dir := t.TempDir()
	if _, err := LoadServerCache(dir, "https://ca"); !errors.Is(err, ErrNoCache) {
		t.Fatalf("missing cache: %v", err)
	}
	_ = SaveServerCache(dir, &ServerCache{CAURL: "https://ca-a", FetchedAt: testNow})
	if _, err := LoadServerCache(dir, "https://ca-b"); !errors.Is(err, ErrNoCache) {
		t.Fatalf("a cache written for another CA must be ignored: %v", err)
	}
	if _, err := LoadServerCache(dir, ""); err != nil {
		t.Fatalf("no CA configured: cache usable for completion: %v", err)
	}
	_ = os.WriteFile(filepath.Join(dir, "servers.json"), []byte("{not json"), 0o600)
	if _, err := LoadServerCache(dir, "https://ca-a"); !errors.Is(err, ErrNoCache) {
		t.Fatalf("corrupt cache: %v", err)
	}
}

func TestServerCacheFreshness(t *testing.T) {
	c := &ServerCache{FetchedAt: testNow}
	if !c.Fresh(testNow.Add(CacheTTL-time.Second), CacheTTL) {
		t.Fatal("younger than the TTL is fresh")
	}
	if c.Fresh(testNow.Add(CacheTTL+time.Second), CacheTTL) {
		t.Fatal("older than the TTL is stale")
	}
	if (*ServerCache)(nil).Fresh(testNow, CacheTTL) {
		t.Fatal("nil cache is stale")
	}
	future := &ServerCache{FetchedAt: testNow.Add(time.Hour)}
	if future.Fresh(testNow, CacheTTL) {
		t.Fatal("a cache dated in the future (clock change) must not be trusted")
	}
}

func TestRemoveCachesDeletesLegacyAdminCache(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []string{serverCacheFile, adminCacheFile} {
		if err := os.WriteFile(filepath.Join(dir, f), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	RemoveCaches(dir)
	for _, f := range []string{serverCacheFile, adminCacheFile} {
		if _, err := os.Stat(filepath.Join(dir, f)); err == nil {
			t.Errorf("%s must be removed", f)
		}
	}
}
