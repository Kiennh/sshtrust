package ca

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

const testVaultToken = "hvs.SECRET-ca-token-must-not-leak"

type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func (l *lockedBuf) count(sub string) int { return strings.Count(l.String(), sub) }

// tokenVault fakes Vault's token endpoints and the sign endpoint. Each
// handler returns (status, body); requests without the CA token get 403.
type tokenVault struct {
	mu     sync.Mutex
	lookup func() (int, string)
	renew  func(n int) (int, string)
	sign   func() (int, string)
	renews int
}

func (f *tokenVault) serve(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		if r.Header.Get("X-Vault-Token") != testVaultToken {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		var status int
		var body string
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/auth/token/lookup-self" && f.lookup != nil:
			status, body = f.lookup()
		case r.Method == http.MethodPost && r.URL.Path == "/v1/auth/token/renew-self" && f.renew != nil:
			f.renews++
			status, body = f.renew(f.renews)
		case r.Method == http.MethodPost && strings.Contains(r.URL.Path, "/sign/") && f.sign != nil:
			status, body = f.sign()
		default:
			status, body = http.StatusNotFound, `{"errors":[]}`
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func (f *tokenVault) renewCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.renews
}

// fakeClock: sleep advances time instantly and records the requested delay;
// onSleep may cancel the context to end the loop.
type fakeClock struct {
	mu      sync.Mutex
	t       time.Time
	sleeps  []time.Duration
	onSleep func(n int)
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) sleep(ctx context.Context, d time.Duration) bool {
	c.mu.Lock()
	c.sleeps = append(c.sleeps, d)
	if d > 0 {
		c.t = c.t.Add(d)
	}
	n := len(c.sleeps)
	hook := c.onSleep
	c.mu.Unlock()
	if hook != nil {
		hook(n)
	}
	return ctx.Err() == nil
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

func newTokenIssuer(t *testing.T, f *tokenVault) (*VaultIssuer, *fakeClock, *lockedBuf) {
	t.Helper()
	srv := f.serve(t)
	clk := &fakeClock{t: time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)}
	buf := &lockedBuf{}
	v := &VaultIssuer{
		Addr: srv.URL, Token: testVaultToken, UserMount: "ssh-user", UserRole: "sshtrust-user",
		HTTP: srv.Client(), Log: slog.New(slog.NewJSONHandler(buf, nil)),
		clock: clk.now, sleep: clk.sleep,
	}
	return v, clk, buf
}

func assertNoToken(t *testing.T, s string) {
	t.Helper()
	if strings.Contains(s, testVaultToken) || strings.Contains(s, "SECRET-ca-token") {
		t.Fatalf("vault token leaked: %s", s)
	}
}

const periodicLookup = `{"data":{"id":"` + testVaultToken + `","ttl":2764800,"renewable":true,"period":2764800,
	"explicit_max_ttl":0,"creation_ttl":2764800,"policies":["default","sshtrust-ca"],"display_name":"token-sshtrust-ca"}}`

func renewOK(lease int) string {
	return `{"auth":{"client_token":"` + testVaultToken + `","lease_duration":` + strconv.Itoa(lease) + `,"renewable":true}}`
}

func runUntilRenews(t *testing.T, v *VaultIssuer, f *tokenVault, clk *fakeClock, renews int) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	clk.onSleep = func(int) {
		if f.renewCount() >= renews {
			cancel()
		}
	}
	done := make(chan struct{})
	go func() { v.RunTokenRenewal(ctx); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal loop did not stop")
	}
}

func TestTokenRenewalSchedule(t *testing.T) {
	const period = 768 * time.Hour
	f := &tokenVault{
		lookup: func() (int, string) { return 200, periodicLookup },
		renew:  func(int) (int, string) { return 200, renewOK(int(period / time.Second)) },
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 3)

	if got := f.renewCount(); got != 3 {
		t.Fatalf("renewals = %d, want 3", got)
	}
	// Half the period before each renewal, no retries.
	want := []time.Duration{period / 2, period / 2, period / 2, period / 2}
	if len(clk.sleeps) != len(want) {
		t.Fatalf("sleeps = %v, want %v", clk.sleeps, want)
	}
	for i, d := range want {
		if clk.sleeps[i] != d {
			t.Fatalf("sleep[%d] = %v, want %v", i, clk.sleeps[i], d)
		}
	}
	if buf.count(`"msg":"vault token renewal enabled"`) != 1 || buf.count(`"msg":"vault token renewed"`) != 3 {
		t.Fatalf("missing renewal logs: %s", buf)
	}
	if strings.Contains(buf.String(), `"level":"ERROR"`) || strings.Contains(buf.String(), `"level":"WARN"`) {
		t.Fatalf("unexpected WARN/ERROR: %s", buf)
	}
	assertNoToken(t, buf.String())
}

func TestTokenRenewalImmediateWhenLessThanHalfLeft(t *testing.T) {
	// CA restarted late in the period: 100h of 768h left, renew at once.
	f := &tokenVault{
		lookup: func() (int, string) {
			return 200, strings.Replace(periodicLookup, `"ttl":2764800`, `"ttl":360000`, 1)
		},
		renew: func(int) (int, string) { return 200, renewOK(2764800) },
	}
	v, clk, _ := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 1)
	if len(clk.sleeps) == 0 || clk.sleeps[0] > 0 {
		t.Fatalf("first wait = %v, want immediate renewal", clk.sleeps)
	}
	if clk.sleeps[1] != 384*time.Hour {
		t.Fatalf("second wait = %v, want half the renewed lease", clk.sleeps[1])
	}
}

func TestTokenRenewalNotStarted(t *testing.T) {
	cases := []struct {
		name, lookup, want string
	}{
		{"root", `{"data":{"ttl":0,"renewable":false,"policies":["root"],"explicit_max_ttl":0,"creation_ttl":0}}`,
			"vault token is a root token"},
		{"ttl0", `{"data":{"ttl":0,"renewable":false,"policies":["default","sshtrust-ca"]}}`,
			"vault token never expires"},
		{"not renewable", `{"data":{"ttl":3600,"renewable":false,"policies":["default","sshtrust-ca"]}}`,
			"vault token is not renewable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &tokenVault{
				lookup: func() (int, string) { return 200, tc.lookup },
				renew:  func(int) (int, string) { return 200, renewOK(3600) },
			}
			v, clk, buf := newTokenIssuer(t, f)
			done := make(chan struct{})
			go func() { v.RunTokenRenewal(context.Background()); close(done) }()
			select {
			case <-done:
			case <-time.After(5 * time.Second):
				t.Fatal("RunTokenRenewal must return when the token cannot be renewed")
			}
			if f.renewCount() != 0 || len(clk.sleeps) != 0 {
				t.Fatalf("renewals=%d sleeps=%v, want none", f.renewCount(), clk.sleeps)
			}
			if !strings.Contains(buf.String(), `"level":"WARN"`) || !strings.Contains(buf.String(), tc.want) {
				t.Fatalf("want WARN %q, got %s", tc.want, buf)
			}
			assertNoToken(t, buf.String())
		})
	}
}

func TestTokenRenewalRetriesAndRecovers(t *testing.T) {
	// 403 (e.g. transient policy issue), 503 (sealed), then unsealed: OK.
	f := &tokenVault{
		lookup: func() (int, string) { return 200, periodicLookup },
		renew: func(n int) (int, string) {
			switch n {
			case 1:
				return 403, `{"errors":["permission denied"]}`
			case 2:
				return 503, `{"errors":["Vault is sealed"]}`
			default:
				return 200, renewOK(2764800)
			}
		},
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 4)

	want := []time.Duration{384 * time.Hour, tokenRetryMin, 2 * tokenRetryMin, 384 * time.Hour}
	for i, d := range want {
		if i >= len(clk.sleeps) || clk.sleeps[i] != d {
			t.Fatalf("sleeps = %v, want prefix %v", clk.sleeps, want)
		}
	}
	out := buf.String()
	if buf.count(`"msg":"vault token renewal failed; retrying`) != 2 {
		t.Fatalf("want 2 renewal ERRORs: %s", out)
	}
	if !strings.Contains(out, `"level":"ERROR"`) || !strings.Contains(out, `"token_remaining_estimate":"384h0m0s"`) ||
		!strings.Contains(out, "Vault is sealed") {
		t.Fatalf("ERROR must carry the vault error and remaining time: %s", out)
	}
	if buf.count(`"msg":"vault token renewal recovered"`) != 1 {
		t.Fatalf("missing recovery log: %s", out)
	}
	assertNoToken(t, out)
}

func TestTokenRenewalLookupRetriesUntilUnsealed(t *testing.T) {
	var lookups int
	f := &tokenVault{
		lookup: func() (int, string) {
			lookups++
			if lookups <= 3 {
				return 503, `{"errors":["Vault is sealed"]}`
			}
			return 200, periodicLookup
		},
		renew: func(int) (int, string) { return 200, renewOK(2764800) },
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 1)
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 384 * time.Hour}
	for i, d := range want {
		if i >= len(clk.sleeps) || clk.sleeps[i] != d {
			t.Fatalf("sleeps = %v, want prefix %v", clk.sleeps, want)
		}
	}
	if buf.count("vault token lookup-self failed") != 3 {
		t.Fatalf("want 3 lookup ERRORs: %s", buf)
	}
}

func TestTokenRenewalRetryBoundedByRemainingTTL(t *testing.T) {
	// Short period (60s): renewal at 30s left; while sealed, retries must
	// come within half of the remaining lifetime, not after 30s/60s.
	f := &tokenVault{
		lookup: func() (int, string) {
			return 200, `{"data":{"ttl":60,"renewable":true,"period":60,"creation_ttl":60,"policies":["default","sshtrust-ca"]}}`
		},
		renew: func(n int) (int, string) {
			if n <= 3 {
				return 503, `{"errors":["Vault is sealed"]}`
			}
			return 200, renewOK(60)
		},
	}
	v, clk, _ := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 4)
	// 30s wait, then retries at left/2: 15s (30s left), 7.5s (15s left), floor 5s.
	want := []time.Duration{30 * time.Second, 15 * time.Second, 7500 * time.Millisecond, tokenRetryFloor, 30 * time.Second}
	for i, d := range want {
		if i >= len(clk.sleeps) || clk.sleeps[i] != d {
			t.Fatalf("sleeps = %v, want prefix %v", clk.sleeps, want)
		}
	}
}

func TestRetryDelayCapped(t *testing.T) {
	for attempt, want := range map[int]time.Duration{1: 30 * time.Second, 2: time.Minute, 3: 2 * time.Minute,
		4: 4 * time.Minute, 5: tokenRetryMax, 50: tokenRetryMax} {
		if got := retryDelay(attempt); got != want {
			t.Fatalf("retryDelay(%d) = %v, want %v", attempt, got, want)
		}
	}
}

func TestTokenRenewalStopsAtMaxTTL(t *testing.T) {
	// Non-periodic token: ttl 1h, explicit max 2h. The second renewal is
	// capped by Vault, after which renewal stops with a WARN.
	issue := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	f := &tokenVault{
		lookup: func() (int, string) {
			return 200, `{"data":{"ttl":3600,"renewable":true,"period":0,"explicit_max_ttl":7200,"creation_ttl":3600,
				"issue_time":"` + issue.Format(time.RFC3339Nano) + `","policies":["default","sshtrust-ca"]}}`
		},
		renew: func(n int) (int, string) {
			if n == 1 {
				return 200, renewOK(3600) // at t=30m: expires 1h30m
			}
			return 200, renewOK(3570) // at t=1h: capped to ~2h (within tokenCapTolerance of the 2h max)
		},
	}
	v, _, buf := newTokenIssuer(t, f)
	done := make(chan struct{})
	go func() { v.RunTokenRenewal(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal must stop once the max TTL is reached")
	}
	if f.renewCount() != 2 {
		t.Fatalf("renewals = %d, want 2", f.renewCount())
	}
	out := buf.String()
	if !strings.Contains(out, "approaches its explicit max TTL") || !strings.Contains(out, "reached its maximum TTL") {
		t.Fatalf("missing max TTL WARNs: %s", out)
	}
}

func TestTokenRenewalStopsOnCancel(t *testing.T) {
	cases := map[string]*tokenVault{
		// Waiting for the next renewal (real timer, 384h).
		"waiting": {lookup: func() (int, string) { return 200, periodicLookup }},
		// In lookup backoff (real timer, 30s).
		"lookup backoff": {lookup: func() (int, string) { return 503, `{"errors":["Vault is sealed"]}` }},
	}
	for name, f := range cases {
		t.Run(name, func(t *testing.T) {
			v, _, _ := newTokenIssuer(t, f)
			v.clock, v.sleep = nil, nil // real time
			ctx, cancel := context.WithCancel(context.Background())
			done := make(chan struct{})
			go func() { v.RunTokenRenewal(ctx); close(done) }()
			time.Sleep(50 * time.Millisecond)
			cancel()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("goroutine did not stop after cancel")
			}
		})
	}
}

func TestVaultSignRejectedToken(t *testing.T) {
	f := &tokenVault{sign: func() (int, string) { return 403, `{"errors":["permission denied"]}` }}
	v, clk, buf := newTokenIssuer(t, f)
	req := UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "alice@dev1", Principals: []string{"alice"}, TTL: time.Hour}

	for range 3 {
		_, err := v.IssueUser(context.Background(), req)
		if !errors.Is(err, ErrVaultTokenRejected) {
			t.Fatalf("err = %v, want ErrVaultTokenRejected", err)
		}
		for _, s := range []string{"hết hạn", "thu hồi", "SSHTRUST_VAULT_TOKEN", "403"} {
			if !strings.Contains(err.Error(), s) {
				t.Fatalf("error %q lacks %q", err, s)
			}
		}
		assertNoToken(t, err.Error())
	}
	const msg = `"msg":"vault rejected the CA token`
	if n := buf.count(msg); n != 1 {
		t.Fatalf("token rejection logged %d times within the window, want 1: %s", n, buf)
	}
	clk.advance(authRejectLogWindow + time.Second)
	if _, err := v.IssueUser(context.Background(), req); err == nil {
		t.Fatal("want error")
	}
	if n := buf.count(msg); n != 2 {
		t.Fatalf("want a new ERROR after the window, got %d", n)
	}
	if !strings.Contains(buf.String(), `"level":"ERROR"`) {
		t.Fatalf("want ERROR level: %s", buf)
	}
	assertNoToken(t, buf.String())
}

func TestVaultSignOtherErrorNotTokenRejected(t *testing.T) {
	f := &tokenVault{sign: func() (int, string) { return 503, `{"errors":["Vault is sealed"]}` }}
	v, _, buf := newTokenIssuer(t, f)
	_, err := v.IssueHost(context.Background(), HostCertRequest{PublicKey: newSigner(t).PublicKey(), Hostnames: []string{"h"}, TTL: time.Hour})
	if err == nil || errors.Is(err, ErrVaultTokenRejected) || !strings.Contains(err.Error(), "503") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(buf.String(), "vault rejected the CA token") {
		t.Fatal("503 must not be reported as a rejected token")
	}
	assertNoToken(t, err.Error())
	assertNoToken(t, buf.String())
}

func TestVaultUnauthorizedIsTokenRejected(t *testing.T) {
	const denied = `{"errors":["permission denied"]}`
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		f := &tokenVault{
			sign:   func() (int, string) { return status, denied },
			lookup: func() (int, string) { return status, denied },
			renew:  func(int) (int, string) { return status, denied },
		}
		v, _, buf := newTokenIssuer(t, f)
		_, signErr := v.IssueUser(context.Background(), UserCertRequest{PublicKey: newSigner(t).PublicKey(),
			KeyID: "alice@dev1", Principals: []string{"alice"}, TTL: time.Hour})
		_, lookupErr := v.lookupSelf(context.Background())
		_, renewErr := v.renewSelf(context.Background())
		for name, err := range map[string]error{"sign": signErr, "lookup-self": lookupErr, "renew-self": renewErr} {
			if !errors.Is(err, ErrVaultTokenRejected) || !strings.Contains(err.Error(), strconv.Itoa(status)) {
				t.Fatalf("%d %s: err = %v, want ErrVaultTokenRejected", status, name, err)
			}
			assertNoToken(t, err.Error())
		}
		if buf.count(`"msg":"vault rejected the CA token`) != 1 {
			t.Fatalf("%d: want one rejection ERROR: %s", status, buf)
		}
	}
}

func TestVaultTokenErrorsDoNotContainToken(t *testing.T) {
	// lookup-self's data carries the token ("id"); neither decode nor
	// status errors may echo it.
	cases := map[string][2]any{
		"type error":  {200, `{"data":{"id":"` + testVaultToken + `","ttl":"` + testVaultToken + `"}}`},
		"bad json":    {200, `{"data":{"id":"` + testVaultToken + `",`},
		"no data":     {200, `{"wrap_info":{"token":"` + testVaultToken + `"}}`},
		"500":         {500, `{"errors":["internal error"],"data":{"id":"` + testVaultToken + `"}}`},
		"403":         {403, `{"errors":["permission denied"]}`},
		"auth string": {200, `{"auth":"` + testVaultToken + `"}`},
	}
	for name, c := range cases {
		status, body := c[0].(int), c[1].(string)
		f := &tokenVault{
			lookup: func() (int, string) { return status, body },
			renew:  func(int) (int, string) { return status, body },
		}
		v, _, _ := newTokenIssuer(t, f)
		_, lerr := v.lookupSelf(context.Background())
		_, rerr := v.renewSelf(context.Background())
		if lerr == nil || rerr == nil {
			t.Fatalf("%s: want errors, got lookup=%v renew=%v", name, lerr, rerr)
		}
		assertNoToken(t, lerr.Error())
		assertNoToken(t, rerr.Error())
	}
}

func TestVaultResponseBodyBounded(t *testing.T) {
	// An endless 200 body: the CA reads at most 1 MiB and gives up instead
	// of reading (and buffering) forever.
	var sent atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		chunk := bytes.Repeat([]byte("a"), 64<<10)
		for sent.Load() < 256<<20 {
			n, err := w.Write(chunk)
			sent.Add(int64(n))
			if err != nil {
				return
			}
		}
	}))
	t.Cleanup(srv.Close)
	v := &VaultIssuer{Addr: srv.URL, Token: testVaultToken, UserMount: "ssh-user", UserRole: "sshtrust-user",
		HTTP: srv.Client(), Log: slog.New(slog.DiscardHandler)}
	done := make(chan error, 1)
	go func() {
		_, err := v.IssueUser(context.Background(), UserCertRequest{PublicKey: newSigner(t).PublicKey(),
			KeyID: "alice@dev1", Principals: []string{"alice"}, TTL: time.Hour})
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("want an error for a truncated body")
		}
		assertNoToken(t, err.Error())
	case <-time.After(10 * time.Second):
		t.Fatal("CA kept reading an endless response body")
	}
	if got := sent.Load(); got >= 256<<20 {
		t.Fatalf("server wrote %d bytes: body not bounded", got)
	}
}

func TestVaultSignRejectedConcurrentLogLimit(t *testing.T) {
	f := &tokenVault{sign: func() (int, string) { return 403, `{"errors":["permission denied"]}` }}
	v, _, buf := newTokenIssuer(t, f)
	req := UserCertRequest{PublicKey: newSigner(t).PublicKey(), KeyID: "alice@dev1", Principals: []string{"alice"}, TTL: time.Hour}
	var wg sync.WaitGroup
	for range 32 {
		wg.Go(func() {
			if _, err := v.IssueUser(context.Background(), req); !errors.Is(err, ErrVaultTokenRejected) {
				t.Errorf("err = %v", err)
			}
		})
	}
	wg.Wait()
	if n := buf.count(`"msg":"vault rejected the CA token`); n != 1 {
		t.Fatalf("concurrent rejections logged %d times, want 1", n)
	}
}

func TestVaultSignStillWorks(t *testing.T) {
	caSigner := newSigner(t)
	f := &tokenVault{}
	v, clk, _ := newTokenIssuer(t, f)
	v.userCA = caSigner.PublicKey() // as Init would have loaded it
	f.sign = func() (int, string) {
		now := clk.now()
		cert := &ssh.Certificate{Key: caSigner.PublicKey(), Serial: 7, CertType: ssh.UserCert, KeyId: "alice@dev1",
			ValidPrincipals: []string{"alice"}, ValidAfter: uint64(now.Add(-30 * time.Second).Unix()),
			ValidBefore: uint64(now.Add(time.Hour).Unix()),
			Permissions: ssh.Permissions{Extensions: DefaultUserExtensions()}}
		if err := cert.SignCert(rand.Reader, caSigner); err != nil {
			return 500, `{"errors":["test"]}`
		}
		return 200, `{"data":{"signed_key":"` + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))) + `"}}`
	}
	cert, err := v.IssueUser(context.Background(), UserCertRequest{PublicKey: caSigner.PublicKey(), KeyID: "alice@dev1",
		Principals: []string{"alice"}, TTL: time.Hour})
	if err != nil || cert.KeyId != "alice@dev1" {
		t.Fatalf("cert=%v err=%v", cert, err)
	}
}
