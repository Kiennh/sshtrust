package server

import (
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// krlStore counts the KRL queries and can fail them.
type krlStore struct {
	registry.Store
	userCalls, hostCalls atomic.Int32
	failNext             atomic.Bool
}

func (c *krlStore) RevokedSerials(ctx context.Context, now time.Time) ([]uint64, error) {
	c.userCalls.Add(1)
	if c.failNext.CompareAndSwap(true, false) {
		return nil, errors.New("db down")
	}
	return c.Store.RevokedSerials(ctx, now)
}

func (c *krlStore) RevokedHostSerials(ctx context.Context, now time.Time) ([]uint64, error) {
	c.hostCalls.Add(1)
	return c.Store.RevokedHostSerials(ctx, now)
}

func needSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
}

type krlFixture struct {
	srv            *Server
	h              http.Handler
	store          *krlStore
	mem            *registry.MemoryStore
	now            *time.Time
	userCA, hostCA ssh.Signer
}

func newKRLFixture(t *testing.T, limits Limits) *krlFixture {
	t.Helper()
	needSSHKeygen(t)
	pol := &policy.Config{}
	pol.Defaults()
	mem := registry.NewMemoryStore()
	cs := &krlStore{Store: mem}
	now := time.Unix(1767225600, 0)
	userCA, hostCA := signer(t), signer(t)
	srv := &Server{Tokens: fakeTokens{}, Issuer: ca.NewLocalIssuerFromSigners(userCA, hostCA), Store: cs, Policy: pol,
		Now: func() time.Time { return now }, Limits: limits}
	return &krlFixture{srv: srv, h: srv.Handler(), store: cs, mem: mem, now: &now, userCA: userCA, hostCA: hostCA}
}

func (f *krlFixture) get(t *testing.T, path, remote string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", path, nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

// Security review M2: the KRL is built at most once per krlCacheTTL, however
// many requests come in, and a revocation shows up once the entry expires.
func TestKRLIsCached(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: -1})
	first := f.get(t, "/v1/krl", "")
	if first.Code != http.StatusOK {
		t.Fatalf("krl: %d %s", first.Code, first.Body)
	}
	if cc := first.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	for range 4 { // up to 4s < krlCacheTTL
		*f.now = f.now.Add(time.Second)
		if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusOK || rec.Body.String() != first.Body.String() {
			t.Fatalf("cached response differs: %d", rec.Code)
		}
	}
	if n := f.store.userCalls.Load(); n != 1 {
		t.Fatalf("RevokedSerials called %d times within the TTL, want 1", n)
	}
	// A serial revoked now is not in the cached KRL yet...
	if err := f.mem.RecordCert(context.Background(), &registry.IssuedCert{Serial: 99, KeyID: "a@b", OwnerSub: "u", DeviceID: "d",
		ValidAfter: *f.now, ValidUntil: f.now.Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := f.mem.RevokeSerial(context.Background(), 99); err != nil {
		t.Fatal(err)
	}
	if rec := f.get(t, "/v1/krl", ""); rec.Body.String() != first.Body.String() {
		t.Fatal("KRL changed inside the cache TTL")
	}
	// ...and is once the entry is older than the TTL.
	*f.now = f.now.Add(krlCacheTTL)
	rec := f.get(t, "/v1/krl", "")
	if rec.Body.String() == first.Body.String() || f.store.userCalls.Load() != 2 {
		t.Fatalf("KRL not rebuilt after the TTL (calls %d)", f.store.userCalls.Load())
	}
	if !krlRevokes(t, rec.Body.Bytes(), testCert(t, f.userCA, ssh.UserCert, 99)) ||
		krlRevokes(t, rec.Body.Bytes(), testCert(t, f.userCA, ssh.UserCert, 98)) {
		t.Fatal("rebuilt KRL must revoke exactly serial 99")
	}
}

// krlRevokes asks ssh-keygen whether krl revokes cert (`ssh-keygen -Q`: exit
// status 1 when it does).
func krlRevokes(t *testing.T, krl []byte, cert *ssh.Certificate) bool {
	t.Helper()
	dir := t.TempDir()
	krlPath, certPath := filepath.Join(dir, "krl"), filepath.Join(dir, "cert.pub")
	if err := os.WriteFile(krlPath, krl, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, ssh.MarshalAuthorizedKey(cert), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command("ssh-keygen", "-Q", "-f", krlPath, certPath).CombinedOutput()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return false
	case errors.As(err, &ee) && ee.ExitCode() == 1:
		return true
	}
	t.Fatalf("ssh-keygen -Q: %v %s", err, out)
	return false
}

// testCert is a cert of the given type and serial signed by ca.
func testCert(t *testing.T, ca ssh.Signer, typ uint32, serial uint64) *ssh.Certificate {
	t.Helper()
	c := &ssh.Certificate{Key: signer(t).PublicKey(), Serial: serial, CertType: typ, KeyId: "x", ValidPrincipals: []string{"x"},
		ValidAfter: 0, ValidBefore: ssh.CertTimeInfinity}
	if err := c.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestKRLCacheSharesOneBuildAcrossConcurrentRequests(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: -1})
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusOK {
				t.Errorf("krl: %d", rec.Code)
			}
		})
	}
	wg.Wait()
	if n := f.store.userCalls.Load(); n != 1 {
		t.Fatalf("%d builds for 40 concurrent requests, want 1", n)
	}
}

// R2-03: a failed build is remembered for krlErrorTTL only: requests inside
// it share the failure without a new build, later ones rebuild.
func TestKRLBuildErrorIsCachedBriefly(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: -1})
	f.store.failNext.Store(true)
	if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "db down") {
		t.Fatalf("failing build: %d %s", rec.Code, rec.Body)
	}
	*f.now = f.now.Add(krlErrorTTL - time.Millisecond)
	if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("inside the error TTL: %d %s", rec.Code, rec.Body)
	}
	if n := f.store.userCalls.Load(); n != 1 {
		t.Fatalf("%d builds inside the error TTL, want 1", n)
	}
	*f.now = f.now.Add(time.Millisecond)
	if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusOK {
		t.Fatalf("after the error TTL the request must rebuild: %d %s", rec.Code, rec.Body)
	}
	if n := f.store.userCalls.Load(); n != 2 {
		t.Fatalf("%d builds, want 2", n)
	}
	// Success replaces the remembered failure.
	if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusOK {
		t.Fatalf("after success: %d", rec.Code)
	}
}

// R2-03: requests queued behind a slow failing build share its failure
// instead of running a build each.
func TestKRLCacheQueuedRequestsShareAFailedBuild(t *testing.T) {
	var c krlCache
	now := time.Unix(1767225600, 0)
	var builds atomic.Int32
	release := make(chan struct{})
	build := func() ([]byte, error) {
		builds.Add(1)
		<-release
		return nil, errors.New("ssh-keygen hung")
	}
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() {
			_, err := c.get(context.Background(), func() time.Time { return now }, build)
			errs <- err
		})
	}
	time.Sleep(100 * time.Millisecond) // everyone queued behind the first build
	close(release)
	wg.Wait()
	close(errs)
	for err := range errs {
		if err == nil || err.Error() != "ssh-keygen hung" {
			t.Fatalf("waiter got %v", err)
		}
	}
	if n := builds.Load(); n != 1 {
		t.Fatalf("%d builds for 8 queued requests, want 1", n)
	}
}

// R2-03: a request whose client went away stops waiting for the build ahead
// of it and never starts one of its own.
func TestKRLCacheWaiterLeavesWhenClientGoes(t *testing.T) {
	var c krlCache
	now := time.Unix(1767225600, 0)
	clock := func() time.Time { return now }
	var builds atomic.Int32
	release := make(chan struct{})
	started := make(chan struct{})
	first := make(chan error, 1)
	go func() {
		_, err := c.get(context.Background(), clock, func() ([]byte, error) {
			builds.Add(1)
			close(started)
			<-release
			return []byte("krl"), nil
		})
		first <- err
	}()
	<-started

	ctx, cancel := context.WithCancel(context.Background())
	waiter := make(chan error, 1)
	go func() {
		_, err := c.get(ctx, clock, func() ([]byte, error) { builds.Add(1); return []byte("other"), nil })
		waiter <- err
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-waiter:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("waiter: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("waiter still blocked after its client went away (the build ahead of it has not finished)")
	}
	close(release)
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	// Already-cancelled context when the slot is free: no build either, even
	// with an empty cache.
	var fresh krlCache
	dead, kill := context.WithCancel(context.Background())
	kill()
	if _, err := fresh.get(dead, clock, func() ([]byte, error) { builds.Add(1); return []byte("x"), nil }); !errors.Is(err, context.Canceled) {
		t.Fatalf("dead context: %v", err)
	}
	if n := builds.Load(); n != 1 {
		t.Fatalf("%d builds, want only the first", n)
	}
}

func TestHostKRLCachedSeparatelyFromUserKRL(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: -1})
	for range 3 {
		if rec := f.get(t, "/v1/krl/host", ""); rec.Code != http.StatusOK {
			t.Fatalf("host krl: %d %s", rec.Code, rec.Body)
		}
	}
	if f.store.hostCalls.Load() != 1 || f.store.userCalls.Load() != 0 {
		t.Fatalf("host builds %d, user builds %d", f.store.hostCalls.Load(), f.store.userCalls.Load())
	}
	if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	if f.store.hostCalls.Load() != 1 || f.store.userCalls.Load() != 1 {
		t.Fatalf("host builds %d, user builds %d", f.store.hostCalls.Load(), f.store.userCalls.Load())
	}
}

// Security review M2: both KRL endpoints share a per-IP budget.
func TestKRLRateLimitedPerIP(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: 4})
	paths := []string{"/v1/krl", "/v1/krl/host", "/v1/krl", "/v1/krl/host"}
	for i, p := range paths {
		if rec := f.get(t, p, "198.51.100.7:1000"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	for _, p := range []string{"/v1/krl", "/v1/krl/host"} {
		rec := f.get(t, p, "198.51.100.7:2000") // same IP, other port
		if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
			t.Fatalf("%s over budget: %d %v", p, rec.Code, rec.Header())
		}
	}
	// Another address is not affected.
	if rec := f.get(t, "/v1/krl", "198.51.100.8:1000"); rec.Code != http.StatusOK {
		t.Fatalf("other IP: %d", rec.Code)
	}
	// The window passes.
	*f.now = f.now.Add(time.Minute)
	if rec := f.get(t, "/v1/krl", "198.51.100.7:1000"); rec.Code != http.StatusOK {
		t.Fatalf("after the window: %d", rec.Code)
	}
	// X-Forwarded-For is not trusted: it cannot buy a fresh budget.
	for range 3 {
		f.get(t, "/v1/krl", "198.51.100.9:1")
	}
	req := httptest.NewRequest("GET", "/v1/krl", nil)
	req.RemoteAddr = "198.51.100.9:1"
	req.Header.Set("X-Forwarded-For", "203.0.113.1")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	req = httptest.NewRequest("GET", "/v1/krl", nil)
	req.RemoteAddr = "198.51.100.9:1"
	req.Header.Set("X-Forwarded-For", "203.0.113.2")
	rec = httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("X-Forwarded-For changed the limit key: %d", rec.Code)
	}
}

// No host CA configured: no host KRL.
type noHostCAIssuer struct{ ca.Issuer }

func (noHostCAIssuer) HostCAPublicKey() ssh.PublicKey { return nil }

func TestHostKRLNotFoundWithoutHostCA(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: -1})
	f.srv.Issuer = noHostCAIssuer{f.srv.Issuer}
	rec := f.get(t, "/v1/krl/host", "")
	if rec.Code != http.StatusNotFound {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if f.store.hostCalls.Load() != 0 {
		t.Fatal("store queried without a host CA")
	}
}

// R2-03: a request whose client already went away builds nothing and writes
// nothing.
func TestKRLRequestOfGoneClientBuildsNothing(t *testing.T) {
	f := newKRLFixture(t, Limits{KRLPerMinute: -1})
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, p := range []string{"/v1/krl", "/v1/krl/host"} {
		req := httptest.NewRequest("GET", p, nil).WithContext(ctx)
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if rec.Body.Len() != 0 {
			t.Errorf("%s answered a gone client: %d %q", p, rec.Code, rec.Body)
		}
	}
	if f.store.userCalls.Load() != 0 || f.store.hostCalls.Load() != 0 {
		t.Fatalf("builds for gone clients: user %d host %d", f.store.userCalls.Load(), f.store.hostCalls.Load())
	}
	if rec := f.get(t, "/v1/krl", ""); rec.Code != http.StatusOK {
		t.Fatalf("a live client afterwards: %d", rec.Code)
	}
}
