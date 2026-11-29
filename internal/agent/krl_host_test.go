package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// testKRL builds a structurally valid, empty KRL (PROTOCOL.krl header) with the
// given krl_version and comment. The comment makes two KRLs of one version
// differ in bytes.
func testKRL(version uint64, comment string) []byte {
	var b []byte
	b = append(b, krlMagic...)
	b = binary.BigEndian.AppendUint32(b, krlFormatVersion)
	b = binary.BigEndian.AppendUint64(b, version)
	b = binary.BigEndian.AppendUint64(b, 1_700_000_000) // generated_date
	b = binary.BigEndian.AppendUint64(b, 0)             // flags
	b = appendTestStr(b, "")                            // reserved
	b = appendTestStr(b, comment)
	return b
}

func appendTestStr(b []byte, s string) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
	return append(b, s...)
}

// fakeKRLCA serves /v1/krl/host with a settable status and body and counts the
// requests it gets.
type fakeKRLCA struct {
	mu     sync.Mutex
	status int
	body   []byte
	hits   int
}

func (f *fakeKRLCA) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.hits++
	if r.URL.Path != "/v1/krl/host" {
		http.NotFound(w, r)
		return
	}
	if f.status != http.StatusOK {
		w.WriteHeader(f.status)
		return
	}
	_, _ = w.Write(f.body)
}

func (f *fakeKRLCA) set(status int, body []byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status, f.body = status, body
}

func (f *fakeKRLCA) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.hits
}

// krlTestStore wires a HostKRLStore to a fake CA with a controllable clock.
type krlTestStore struct {
	*HostKRLStore
	ca    *fakeKRLCA
	now   *time.Time
	warns *[]string
}

func newKRLTestStore(t *testing.T, dir string) krlTestStore {
	t.Helper()
	ca := &fakeKRLCA{status: http.StatusOK, body: testKRL(200, "v200")}
	srv := httptest.NewServer(ca)
	t.Cleanup(srv.Close)
	now := time.Unix(1_800_000_000, 0)
	var warns []string
	s := &HostKRLStore{
		Dir: dir, CAURL: srv.URL,
		Now:  func() time.Time { return now },
		Warn: func(msg string) { warns = append(warns, msg) },
	}
	return krlTestStore{HostKRLStore: s, ca: ca, now: &now, warns: &warns}
}

func (k krlTestStore) advance(d time.Duration) { *k.now = k.now.Add(d) }

func TestParseKRL(t *testing.T) {
	v, err := ParseKRL(testKRL(42, "c"))
	if err != nil || v != 42 {
		t.Fatalf("valid KRL: version=%d err=%v", v, err)
	}
	valid := testKRL(42, "c")
	cases := map[string][]byte{
		"empty":          {},
		"bad magic":      append([]byte("NOTKRL\n\x00"), valid[len(krlMagic):]...),
		"bad format":     append(append([]byte{}, krlMagic...), 0, 0, 0, 2),
		"truncated head": valid[:len(krlMagic)+10],
		"truncated sec":  append(append([]byte{}, valid...), 0x01),
		"bad section":    append(append([]byte{}, valid...), 0x01, 0, 0, 0, 9, 'x'),
	}
	for name, b := range cases {
		if _, err := ParseKRL(b); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestHostKRLCachesAndSkipsNetworkWithinTTL(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	p := k.Refresh(context.Background())
	if p != k.Path() {
		t.Fatalf("path = %q", p)
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, testKRL(200, "v200")) {
		t.Fatalf("stored KRL differs: %v", err)
	}
	if runtime.GOOS != "windows" {
		for _, f := range []string{p, filepath.Join(k.Dir, hostKRLMetaFile)} {
			if st, err := os.Stat(f); err != nil || st.Mode().Perm() != 0o600 {
				t.Fatalf("%s mode: %v %v", f, st, err)
			}
		}
	}
	k.Refresh(context.Background())
	if n := k.ca.count(); n != 1 {
		t.Fatalf("requests within TTL: %d, want 1", n)
	}
	k.advance(HostKRLTTL + time.Second)
	k.Refresh(context.Background())
	if n := k.ca.count(); n != 2 {
		t.Fatalf("requests after TTL: %d, want 2", n)
	}
	if len(*k.warns) != 0 {
		t.Fatalf("unexpected warnings: %v", *k.warns)
	}
}

func TestHostKRLStaleCacheUsedWithWarning(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	k.Refresh(context.Background())
	k.ca.set(http.StatusInternalServerError, nil)
	k.advance(HostKRLTTL + time.Minute)
	if p := k.Refresh(context.Background()); p != k.Path() {
		t.Fatalf("stale cache not used: %q", p)
	}
	if len(*k.warns) != 1 || !strings.Contains((*k.warns)[0], "không làm mới được KRL") {
		t.Fatalf("warnings: %v", *k.warns)
	}
	k.advance(25 * time.Hour)
	k.Refresh(context.Background())
	if n := len(*k.warns); n != 3 || !strings.Contains((*k.warns)[2], "cũ hơn 24 giờ") {
		t.Fatalf("very old cache must warn strongly: %v", *k.warns)
	}
}

func TestHostKRLNoCacheWarnsLoudly(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	k.ca.set(http.StatusNotFound, nil)
	if p := k.Refresh(context.Background()); p != "" {
		t.Fatalf("path without any KRL: %q", p)
	}
	if len(*k.warns) != 1 || !strings.Contains((*k.warns)[0], "KHÔNG kiểm host cert đã thu hồi") {
		t.Fatalf("warnings: %v", *k.warns)
	}
	if _, err := os.Stat(k.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("a KRL file was written for a 404")
	}
}

func TestHostKRLRejectsEmptyAndInvalidBodies(t *testing.T) {
	for name, body := range map[string][]byte{"empty": {}, "not a KRL": []byte("hello world")} {
		k := newKRLTestStore(t, t.TempDir())
		k.ca.set(http.StatusOK, body)
		if p := k.Refresh(context.Background()); p != "" {
			t.Errorf("%s: path %q", name, p)
		}
		if _, err := os.Stat(k.Path()); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s: file written", name)
		}
	}
}

func TestHostKRLRollbackKeepsNewerCache(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	k.Refresh(context.Background())
	k.ca.set(http.StatusOK, testKRL(100, "old"))
	k.advance(HostKRLTTL + time.Second)
	if p := k.Refresh(context.Background()); p != k.Path() {
		t.Fatalf("path = %q", p)
	}
	got, _ := os.ReadFile(k.Path())
	if !bytes.Equal(got, testKRL(200, "v200")) {
		t.Fatal("older KRL replaced the newer one")
	}
	if len(*k.warns) != 1 || !strings.Contains((*k.warns)[0], "krl_version 100 < 200") {
		t.Fatalf("warnings: %v", *k.warns)
	}
	// The warning says how to accept the served KRL on purpose (R2-01).
	if !strings.Contains((*k.warns)[0], filepath.Join(k.Dir, hostKRLMetaFile)) {
		t.Fatalf("rollback warning lacks the way out: %s", (*k.warns)[0])
	}
}

// R2-01: a CA clock that jumped ahead must not pin the anchor. The KRL is
// applied, the anchor is clamped to now+5m, the KRL that comes once the clock
// is right is accepted, and a real rollback is still refused.
func TestHostKRLFutureVersionClamped(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	base := uint64(k.now.Unix())
	future := base + 365*24*3600
	k.ca.set(http.StatusOK, testKRL(future, "future"))
	if p := k.Refresh(context.Background()); p != k.Path() {
		t.Fatalf("future KRL not applied: %q", p)
	}
	if got, _ := os.ReadFile(k.Path()); !bytes.Equal(got, testKRL(future, "future")) {
		t.Fatal("future KRL not stored")
	}
	c := k.load()
	if c.meta == nil || c.meta.KRLVersion != base+uint64(hostKRLMaxFutureSkew/time.Second) {
		t.Fatalf("anchor not clamped to now+5m: %+v", c.meta)
	}
	if len(*k.warns) != 1 || !strings.Contains((*k.warns)[0], "mốc chống lùi") {
		t.Fatalf("clamp not reported: %v", *k.warns)
	}
	// Inside the TTL the cache answers without asking the CA.
	k.Refresh(context.Background())
	if n := k.ca.count(); n != 1 {
		t.Fatalf("requests inside TTL: %d, want 1", n)
	}
	// Six minutes on, the CA serves a KRL at the current time: above the clamp.
	k.advance(HostKRLTTL + time.Minute)
	normal := uint64(k.now.Unix())
	k.ca.set(http.StatusOK, testKRL(normal, "normal"))
	k.Refresh(context.Background())
	if got, _ := os.ReadFile(k.Path()); !bytes.Equal(got, testKRL(normal, "normal")) {
		t.Fatal("KRL after the clamp window was not applied")
	}
	if len(*k.warns) != 1 {
		t.Fatalf("unexpected warnings after the window: %v", *k.warns)
	}
	// A KRL older than the anchor is still a rollback.
	k.ca.set(http.StatusOK, testKRL(normal-3600, "old"))
	k.advance(HostKRLTTL + time.Second)
	k.Refresh(context.Background())
	if got, _ := os.ReadFile(k.Path()); !bytes.Equal(got, testKRL(normal, "normal")) {
		t.Fatal("rollback replaced the newer KRL")
	}
	if last := (*k.warns)[len(*k.warns)-1]; !strings.Contains(last, "krl_version") || !strings.Contains(last, hostKRLMetaFile) {
		t.Fatalf("rollback not reported: %s", last)
	}
}

// R2-03: a missing, corrupt or non-matching host_krl.json does not make the KRL
// file unusable. It is passed to ssh with a warning and without an anchor, and
// the next successful fetch rebuilds the meta file.
func TestHostKRLDamagedMetaUsesFile(t *testing.T) {
	damages := map[string]func(t *testing.T, k krlTestStore){
		"missing": func(t *testing.T, k krlTestStore) {
			if err := os.Remove(filepath.Join(k.Dir, hostKRLMetaFile)); err != nil {
				t.Fatal(err)
			}
		},
		"corrupt": func(t *testing.T, k krlTestStore) {
			if err := os.WriteFile(filepath.Join(k.Dir, hostKRLMetaFile), []byte("{not json"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
		"mismatch": func(t *testing.T, k krlTestStore) {
			// The KRL file changed under its meta (an interrupted save, a hand edit).
			if err := os.WriteFile(k.Path(), testKRL(300, "edited"), 0o600); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range damages {
		t.Run(name, func(t *testing.T) {
			k := newKRLTestStore(t, t.TempDir())
			k.Refresh(context.Background())
			damage(t, k)
			k.ca.set(http.StatusInternalServerError, nil)
			k.advance(HostKRLTTL + time.Second)
			if p := k.Refresh(context.Background()); p != k.Path() {
				t.Fatalf("KRL file not used with damaged meta: %q", p)
			}
			if len(*k.warns) != 1 || !strings.Contains((*k.warns)[0], "không rõ tuổi") {
				t.Fatalf("warnings: %v", *k.warns)
			}
			k.ca.set(http.StatusOK, testKRL(300, "back"))
			k.Refresh(context.Background())
			if k.load().meta == nil {
				t.Fatal("meta not rebuilt by the next successful fetch")
			}
		})
	}
}

func TestHostKRLCacheAge(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	if _, ok := k.CacheAge(); ok {
		t.Fatal("age reported without a cache")
	}
	k.Refresh(context.Background())
	if age, ok := k.CacheAge(); !ok || age != 0 {
		t.Fatalf("fresh cache: age=%v ok=%v", age, ok)
	}
	k.advance(HostKRLStaleAfter + time.Hour)
	if age, ok := k.CacheAge(); !ok || age <= HostKRLStaleAfter {
		t.Fatalf("old cache: age=%v ok=%v", age, ok)
	}
}

func TestHostKRLEqualVersionAccepted(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	k.Refresh(context.Background())
	k.ca.set(http.StatusOK, testKRL(200, "same version, new content"))
	k.advance(HostKRLTTL + time.Second)
	k.Refresh(context.Background())
	got, _ := os.ReadFile(k.Path())
	if !bytes.Equal(got, testKRL(200, "same version, new content")) {
		t.Fatal("KRL with the same krl_version was not applied")
	}
	if len(*k.warns) != 0 {
		t.Fatalf("warnings: %v", *k.warns)
	}
}

func TestHostKRLCacheIsPerCA(t *testing.T) {
	dir := t.TempDir()
	a := newKRLTestStore(t, dir)
	a.Refresh(context.Background())
	// Another CA URL: the cache of the first one must not be reused.
	other := newKRLTestStore(t, dir)
	other.HostKRLStore.CAURL = "http://127.0.0.1:1"
	other.ca.set(http.StatusNotFound, nil)
	if p := other.Refresh(context.Background()); p != "" {
		t.Fatalf("foreign cache reused: %q", p)
	}
}

func TestHostKRLRefusesPlainHTTPOutsideLoopback(t *testing.T) {
	k := newKRLTestStore(t, t.TempDir())
	k.HostKRLStore.CAURL = "http://ca.example.com"
	if p := k.Refresh(context.Background()); p != "" {
		t.Fatalf("path %q", p)
	}
	if len(*k.warns) != 1 {
		t.Fatalf("warnings: %v", *k.warns)
	}
}

func TestSSHArgsRevokedHostKeysAndNoHostPattern(t *testing.T) {
	srv := goodServer()
	args, err := SSHArgs(SSHParams{Server: srv, Account: "ubuntu", KeyPath: "/h/id", CertPath: "/h/c-cert.pub",
		KnownHosts: "/h/.sshtrust/known_hosts", RevokedHostKeys: "/h/.sshtrust/host_krl"})
	if err != nil {
		t.Fatal(err)
	}
	line := strings.Join(args, " ")
	if !strings.Contains(line, "-o RevokedHostKeys=/h/.sshtrust/host_krl") {
		t.Fatalf("RevokedHostKeys missing: %s", line)
	}
	// Without a CA host_pattern the host is not forced to strict checking.
	if strings.Contains(line, "StrictHostKeyChecking") {
		t.Fatalf("strict checking without host_pattern: %s", line)
	}
	if args, _ := SSHArgs(SSHParams{Server: srv, Account: "ubuntu", KeyPath: "/h/id", CertPath: "/h/c-cert.pub"}); strings.Contains(strings.Join(args, " "), "RevokedHostKeys") {
		t.Fatalf("RevokedHostKeys without a KRL: %v", args)
	}
}

func TestRenderSSHConfigRevokedHostKeys(t *testing.T) {
	srv := goodServer()
	out, _, err := RenderSSHConfig(SSHConfigParams{Servers: []api.MyServer{srv}, Dir: "/h/.sshtrust", KeyPath: "/h/id",
		KnownHosts: "/h/.sshtrust/known_hosts", RevokedHostKeys: "/h/.sshtrust/host_krl", Now: testNow})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "    RevokedHostKeys /h/.sshtrust/host_krl\n") {
		t.Fatalf("config lacks RevokedHostKeys:\n%s", out)
	}
}

// A state dir that cannot be created: the KRL is not written, and with no file
// at all nothing is passed to ssh (no RevokedHostKeys pointing nowhere).
func TestHostKRLUnwritableStateDirPassesNothing(t *testing.T) {
	blocker := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	k := newKRLTestStore(t, filepath.Join(blocker, "state"))
	if p := k.Refresh(context.Background()); p != "" {
		t.Fatalf("path %q for a KRL that was not stored", p)
	}
	if len(*k.warns) != 1 || !strings.Contains((*k.warns)[0], "không lưu được KRL") {
		t.Fatalf("warnings: %v", *k.warns)
	}
}

// R3-03: concurrent adopts of different versions (as from two sshtrust processes
// refreshing at once) end with the newest KRL and anchor on disk, and an older
// KRL adopted after a newer one is not written. Without the lock the read of
// the anchor and the save could interleave, letting an old KRL overwrite a new.
func TestHostKRLConcurrentAdoptKeepsNewest(t *testing.T) {
	dir := t.TempDir()
	s := &HostKRLStore{Dir: dir, CAURL: "https://ca.example.com", Now: func() time.Time { return time.Unix(1000, 0) }}
	const n = 40
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(v uint64) {
			defer wg.Done()
			s.adopt(testKRL(v, "c"), v, time.Unix(1000, 0))
		}(uint64(1000 + (i*17)%n)) // a permutation of 1000..1039
	}
	wg.Wait()
	c := s.load()
	if c.meta == nil || c.meta.KRLVersion != 1039 {
		t.Fatalf("anchor = %+v, want 1039", c.meta)
	}
	if got, _ := os.ReadFile(s.Path()); !bytes.Equal(got, testKRL(1039, "c")) {
		t.Fatal("file on disk is not the newest KRL")
	}
}

// An older KRL served after a newer one is kept out of the cache under the lock.
func TestHostKRLAdoptRefusesOlderUnderLock(t *testing.T) {
	var warns []string
	s := &HostKRLStore{Dir: t.TempDir(), CAURL: "https://ca.example.com",
		Warn: func(m string) { warns = append(warns, m) }}
	now := time.Unix(1000, 0)
	s.adopt(testKRL(1020, "new"), 1020, now)
	if p := s.adopt(testKRL(1010, "old"), 1010, now); p != s.Path() {
		t.Fatalf("path = %q", p)
	}
	if got, _ := os.ReadFile(s.Path()); !bytes.Equal(got, testKRL(1020, "new")) {
		t.Fatal("older KRL overwrote the newer one")
	}
	if c := s.load(); c.meta == nil || c.meta.KRLVersion != 1020 {
		t.Fatalf("anchor = %+v, want 1020", c.meta)
	}
	if len(warns) != 1 || !strings.Contains(warns[0], "cũ hơn bản đã lưu") {
		t.Fatalf("warnings: %v", warns)
	}
}
