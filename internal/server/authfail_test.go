package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/registry"
)

type authFailEnv struct {
	srv  *Server
	h    http.Handler
	logs *bytes.Buffer
	now  *time.Time
}

func newAuthFailEnv(t *testing.T, limits Limits) *authFailEnv {
	t.Helper()
	var buf bytes.Buffer
	now := time.Unix(1_700_000_000, 0)
	srv := &Server{
		Tokens: fakeTokens{"good": {Subject: "u1", PreferredUsername: "kien"}},
		Store:  registry.NewMemoryStore(),
		Log:    slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Limits: limits,
		Now:    func() time.Time { return now },
	}
	return &authFailEnv{srv: srv, h: srv.Handler(), logs: &buf, now: &now}
}

// req sends GET /v1/devices from ip with the given bearer token ("" = none).
func (e *authFailEnv) req(ip, token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("GET", "/v1/devices", nil)
	r.RemoteAddr = ip + ":4000"
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, r)
	return rec
}

func (e *authFailEnv) entries(t *testing.T, msg string) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(e.logs.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("bad log line %q: %v", l, err)
		}
		if m["msg"] == msg {
			out = append(out, m)
		}
	}
	return out
}

// R6-01a: a flood of wrong tokens from one address writes one log line per
// window, and the next window's line reports how many were folded.
func TestAuthFailureLogCollapsedPerIP(t *testing.T) {
	e := newAuthFailEnv(t, Limits{AuthFailedPerMinute: -1})
	for range 500 {
		if rec := e.req("203.0.113.9", "x"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("want 401, got %d", rec.Code)
		}
	}
	got := e.entries(t, "token rejected")
	if len(got) != 1 {
		t.Fatalf("want 1 line for 500 failures in one window, got %d", len(got))
	}
	if _, ok := got[0]["suppressed_previous"]; ok {
		t.Fatalf("first window must not report suppressed: %v", got[0])
	}
	// Another address has its own line.
	e.req("203.0.113.10", "x")
	if n := len(e.entries(t, "token rejected")); n != 2 {
		t.Fatalf("second IP must log its own first failure, lines=%d", n)
	}
	// Next window: first failure logs again, with the count of the folded ones.
	*e.now = e.now.Add(authLogWindow + time.Second)
	e.req("203.0.113.9", "x")
	got = e.entries(t, "token rejected")
	if len(got) != 3 {
		t.Fatalf("want a new line in the next window, got %d", len(got))
	}
	if got[2]["suppressed_previous"] != float64(499) {
		t.Fatalf("suppressed_previous = %v, want 499", got[2]["suppressed_previous"])
	}
}

func TestAuthFailureMissingBearerLogGated(t *testing.T) {
	e := newAuthFailEnv(t, Limits{AuthFailedPerMinute: -1})
	for range 50 {
		if rec := e.req("203.0.113.9", ""); rec.Code != http.StatusUnauthorized {
			t.Fatalf("want 401, got %d", rec.Code)
		}
	}
	if n := len(e.entries(t, "missing bearer token")); n != 1 {
		t.Fatalf("want 1 line, got %d", n)
	}
}

// Past the per-IP failure budget a failed request gets 429 with Retry-After,
// but a VALID token from the same address is still served (NAT/proxy case),
// and another address is unaffected.
func TestAuthFailureLimiterNeverBlocksValidToken(t *testing.T) {
	e := newAuthFailEnv(t, Limits{AuthFailedPerMinute: 5})
	const ip = "203.0.113.9"
	for i := range 5 {
		if rec := e.req(ip, "x"); rec.Code != http.StatusUnauthorized {
			t.Fatalf("failure %d: want 401, got %d", i, rec.Code)
		}
	}
	rec := e.req(ip, "x")
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("want 429 + Retry-After 60, got %d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
	if !strings.Contains(rec.Body.String(), "quá nhiều") {
		t.Fatalf("429 body not Vietnamese: %s", rec.Body)
	}
	// Missing bearer is a failure too.
	if rec := e.req(ip, ""); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("missing bearer past budget: want 429, got %d", rec.Code)
	}
	// Valid token from the same, exhausted address: served, and not counted.
	for range 20 {
		if rec := e.req(ip, "good"); rec.Code != http.StatusOK {
			t.Fatalf("valid token blocked: %d %s", rec.Code, rec.Body)
		}
	}
	if rec := e.req("203.0.113.77", "x"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("other IP must keep its own budget, got %d", rec.Code)
	}
	// 429 responses are flagged in the (gated) log and the budget refills.
	if got := e.entries(t, "token rejected"); len(got) < 1 {
		t.Fatal("no log line")
	}
	*e.now = e.now.Add(time.Minute + time.Second)
	if rec := e.req(ip, "x"); rec.Code != http.StatusUnauthorized {
		t.Fatalf("after the window: want 401, got %d", rec.Code)
	}
}

func TestAuthFailureLimiterAppliesToAdminAndSign(t *testing.T) {
	e := newAuthFailEnv(t, Limits{AuthFailedPerMinute: 2})
	do := func(method, path string) int {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "198.51.100.5:1"
		r.Header.Set("Authorization", "Bearer x")
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		return rec.Code
	}
	codes := []int{do("POST", "/v1/devices"), do("POST", "/v1/ssh/sign"), do("GET", "/v1/admin/devices")}
	if codes[0] != 401 || codes[1] != 401 || codes[2] != 429 {
		t.Fatalf("one budget across endpoints: got %v", codes)
	}
}

// Distinct addresses cannot lift the global log cap; the excess is counted
// and reported on the next window.
func TestAuthFailureLogGlobalCap(t *testing.T) {
	e := newAuthFailEnv(t, Limits{AuthFailedPerMinute: -1})
	n := authLogGlobal + 200
	for i := range n {
		e.req(fmt.Sprintf("10.%d.%d.1", i/250, i%250), "x")
	}
	if got := len(e.entries(t, "token rejected")); got != authLogGlobal {
		t.Fatalf("want %d lines (global cap), got %d", authLogGlobal, got)
	}
	*e.now = e.now.Add(authLogWindow + time.Second)
	e.req("192.0.2.200", "x")
	got := e.entries(t, "token rejected")
	last := got[len(got)-1]
	if last["suppressed_global_previous"] != float64(200) {
		t.Fatalf("suppressed_global_previous = %v, want 200", last["suppressed_global_previous"])
	}
}

func TestLogGateKeyCap(t *testing.T) {
	g := newLogGate(1, time.Minute, 100)
	t0 := time.Unix(1_700_000_000, 0)
	for i := range 20_000 {
		g.allow(fmt.Sprintf("k%d", i), t0)
	}
	if n := len(g.entries); n > 101 {
		t.Fatalf("log gate grew to %d keys (cap 100 + overflow)", n)
	}
	// Tracked keys keep working; overflowed keys share one slot.
	if ok, _ := g.allow("k0", t0); ok {
		t.Fatal("tracked key must be limited within its window")
	}
	if ok, _ := g.allow("brand-new", t0); ok {
		t.Fatal("overflow slot already used its line")
	}
	// After the window, entries are swept to make room for new keys.
	t1 := t0.Add(2 * time.Minute)
	if ok, _ := g.allow("fresh", t1); !ok {
		t.Fatal("fresh key must log after expiry")
	}
	if _, ok := g.entries["fresh"]; !ok {
		t.Fatal("fresh key must get its own slot once expired entries are swept")
	}
	if n := len(g.entries); n > 101 {
		t.Fatalf("log gate grew to %d keys", n)
	}
}

// Address churn cannot grow the failure counter or the log gate past their caps.
func TestAuthFailureServerMemoryBounded(t *testing.T) {
	e := newAuthFailEnv(t, Limits{})
	for i := range publicMaxKeys + 3000 {
		e.req(fmt.Sprintf("10.%d.%d.%d", i/62500, (i/250)%250, i%250+1), "x")
	}
	if n := len(e.srv.lim.authLog.entries); n > publicMaxKeys+1 {
		t.Fatalf("authLog holds %d keys", n)
	}
	if n := len(e.srv.lim.authFailed.buckets); n > publicMaxKeys+1 {
		t.Fatalf("authFailed holds %d keys", n)
	}
	if n := len(e.srv.lim.authLogAll.entries); n != 1 {
		t.Fatalf("authLogAll holds %d keys", n)
	}
	// A real user behind the flooded budget still gets served.
	if rec := e.req("172.16.0.1", "good"); rec.Code != http.StatusOK {
		t.Fatalf("valid token refused during churn: %d", rec.Code)
	}
}
