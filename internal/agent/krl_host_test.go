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
