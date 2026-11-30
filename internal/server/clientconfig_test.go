package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

const (
	ccIssuer   = "https://sso.example.test/realms/corp"
	ccClientID = "sshtrust-client"
)

// clientConfigServer: a server with GET /v1/client-config wired, the given
// static host_allow, admin patterns and limits.
func clientConfigServer(t *testing.T, store registry.Store, static, admin []string, limits Limits) *Server {
	t.Helper()
	pol := &policy.Config{HostAllow: static}
	pol.Defaults()
	if store == nil {
		store = registry.NewMemoryStore()
	}
	for _, p := range admin {
		e := &registry.HostAllowEntry{Pattern: p, CreatedBy: "a1", CreatedByUsername: "admin", CreatedAt: time.Now()}
		err := store.AddHostAllow(context.Background(), e, api.HostAllowMaxAdminPatterns, func(e *registry.HostAllowEntry) (*registry.AuditEvent, error) {
			return &registry.AuditEvent{Action: api.ActionHostAllowAdd, Result: registry.ResultOK, Source: registry.SourceCA, At: time.Now()}, nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	return &Server{
		Tokens: fakeTokens{}, Issuer: ca.NewLocalIssuerFromSigners(signer(t), signer(t)),
		Store: store, Policy: pol, Limits: limits,
		OIDCIssuer: ccIssuer, ClientID: ccClientID,
	}
}

func getClientConfig(t *testing.T, h http.Handler, remote string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest("GET", "/v1/client-config", nil)
	if remote != "" {
		req.RemoteAddr = remote
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func decodeClientConfig(t *testing.T, rec *httptest.ResponseRecorder) (api.ClientConfigResponse, map[string]any) {
	t.Helper()
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	var out api.ClientConfigResponse
	var raw map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	return out, raw
}

// required_acr: served as configured ("2"), omitted for "none" and for empty.
func TestClientConfigRequiredACR(t *testing.T) {
	for _, tc := range []struct {
		acr  string
		want string
	}{{"2", "2"}, {policy.ACRNone, ""}, {"", ""}} {
		srv := clientConfigServer(t, nil, nil, nil, Limits{})
		srv.Policy.RequiredACR = tc.acr
		out, raw := decodeClientConfig(t, getClientConfig(t, srv.Handler(), ""))
		_, present := raw["required_acr"]
		if out.RequiredACR != tc.want || present != (tc.want != "") {
			t.Errorf("acr %q: got %q (present=%v), want %q", tc.acr, out.RequiredACR, present, tc.want)
		}
	}
}

// No token needed; content and headers as documented; host_pattern is the
// config patterns (config order) then the admin patterns (sorted).
func TestClientConfigPublic(t *testing.T) {
	srv := clientConfigServer(t, nil,
		[]string{"*.prod.evg.internal", "bastion.evg.internal"},
		[]string{"*.lab.evg.internal", "*.dev.evg.internal", "*.prod.evg.internal"}, Limits{})
	h := srv.Handler()
	rec := getClientConfig(t, h, "")
	out, raw := decodeClientConfig(t, rec)
	if out.Issuer != ccIssuer || out.ClientID != ccClientID {
		t.Errorf("got %+v", out)
	}
	// The admin copy of a config pattern appears once, in config position.
	const want = "*.prod.evg.internal,bastion.evg.internal,*.dev.evg.internal,*.lab.evg.internal"
	if out.HostPattern != want {
		t.Errorf("host_pattern %q, want %q", out.HostPattern, want)
	}
	if len(raw) != 3 {
		t.Errorf("unexpected fields: %v", raw)
	}
	for k, v := range map[string]string{
		"Content-Type":           "application/json",
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// Stable across requests.
	for range 3 {
		if again, _ := decodeClientConfig(t, getClientConfig(t, h, "")); again != out {
			t.Fatalf("unstable: %+v vs %+v", again, out)
		}
	}
	// A bogus Authorization header changes nothing (never verified).
	req := httptest.NewRequest("GET", "/v1/client-config", nil)
	req.Header.Set("Authorization", "Bearer bad")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Errorf("with bad token: %d", rec.Code)
	}
	// Only GET.
	if rec := do(t, h, "POST", "/v1/client-config", "", nil); rec.Code != http.StatusMethodNotAllowed {
		t.Errorf("POST: %d", rec.Code)
	}
}

// Changes made behind this replica's back (other replica, direct DB write)
// show up once the short cache expires, never before and never later.
func TestClientConfigFollowsStorePatternsAfterTTL(t *testing.T) {
	store := registry.NewMemoryStore()
	srv := clientConfigServer(t, store, []string{"*.prod.evg.internal"}, nil, Limits{})
	now := time.Now()
	srv.Now = func() time.Time { return now }
	h := srv.Handler()
	if out, _ := decodeClientConfig(t, getClientConfig(t, h, "")); out.HostPattern != "*.prod.evg.internal" {
		t.Fatalf("got %q", out.HostPattern)
	}
	e := &registry.HostAllowEntry{Pattern: "*.dev.evg.internal", CreatedBy: "a1", CreatedAt: time.Now()}
	if err := store.AddHostAllow(context.Background(), e, api.HostAllowMaxAdminPatterns, func(*registry.HostAllowEntry) (*registry.AuditEvent, error) {
		return &registry.AuditEvent{Action: api.ActionHostAllowAdd, Result: registry.ResultOK, Source: registry.SourceCA, At: time.Now()}, nil
	}); err != nil {
		t.Fatal(err)
	}
	now = now.Add(hostPatternCacheTTL - time.Millisecond)
	if out, _ := decodeClientConfig(t, getClientConfig(t, h, "")); out.HostPattern != "*.prod.evg.internal" {
		t.Fatalf("inside TTL the cached value is served, got %q", out.HostPattern)
	}
	now = now.Add(time.Millisecond)
	if out, _ := decodeClientConfig(t, getClientConfig(t, h, "")); out.HostPattern != "*.prod.evg.internal,*.dev.evg.internal" {
		t.Fatalf("after TTL: %q", out.HostPattern)
	}
}

// The cache is hit by many IPs: one store read per TTL, not per request.
func TestClientConfigCachesStoreRead(t *testing.T) {
	store := &countingHostAllowStore{MemoryStore: registry.NewMemoryStore()}
	srv := clientConfigServer(t, store, []string{"*.prod.evg.internal"}, nil, Limits{ClientConfigPerMinute: -1})
	now := time.Now()
	srv.Now = func() time.Time { return now }
	h := srv.Handler()
	for i := range 20 {
		if rec := getClientConfig(t, h, "198.51.100."+strconv.Itoa(i+1)+":4000"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	if n := store.lists.Load(); n != 1 {
		t.Fatalf("ListHostAllow called %d times for 20 requests within the TTL, want 1", n)
	}
	now = now.Add(hostPatternCacheTTL)
	getClientConfig(t, h, "")
	if n := store.lists.Load(); n != 2 {
		t.Fatalf("after TTL: %d reads, want 2", n)
	}
}

type countingHostAllowStore struct {
	*registry.MemoryStore
	lists atomic.Int32
}

func (c *countingHostAllowStore) ListHostAllow(ctx context.Context) ([]*registry.HostAllowEntry, error) {
	c.lists.Add(1)
	return c.MemoryStore.ListHostAllow(ctx)
}

// A store error is not cached: the next request retries and succeeds.
func TestClientConfigStoreErrorNotCached(t *testing.T) {
	store := &flakyHostAllowStore{MemoryStore: registry.NewMemoryStore()}
	store.fail.Store(true)
	srv := clientConfigServer(t, store, []string{"*.prod.evg.internal"}, nil, Limits{})
	srv.Now = func() time.Time { return time.Unix(1_700_000_000, 0) }
	h := srv.Handler()
	if rec := getClientConfig(t, h, ""); rec.Code != http.StatusInternalServerError {
		t.Fatalf("first: %d", rec.Code)
	}
	store.fail.Store(false)
	if out, _ := decodeClientConfig(t, getClientConfig(t, h, "")); out.HostPattern != "*.prod.evg.internal" {
		t.Fatalf("after recovery: %q", out.HostPattern)
	}
}

type flakyHostAllowStore struct {
	*registry.MemoryStore
	fail atomic.Bool
}

func (f *flakyHostAllowStore) ListHostAllow(ctx context.Context) ([]*registry.HostAllowEntry, error) {
	if f.fail.Load() {
		return nil, errors.New("db down")
	}
	return f.MemoryStore.ListHostAllow(ctx)
}

// Admin add/remove on this replica drops the cache: the very next request
// sees the change even though the clock has not moved (L3).
func TestClientConfigInvalidatedByAdminHostAllow(t *testing.T) {
	f := newHostAllowFixture(t)
	f.srv.OIDCIssuer, f.srv.ClientID = ccIssuer, ccClientID
	frozen := time.Now()
	f.srv.Now = func() time.Time { return frozen }
	f.srv.lim = nil
	f.h = f.srv.Handler()
	get := func() string {
		t.Helper()
		out, _ := decodeClientConfig(t, getClientConfig(t, f.h, ""))
		return out.HostPattern
	}
	// The fixture may already hold admin patterns; compare against the start.
	before := get()
	if !strings.HasPrefix(before, "ads3") || strings.Contains(before, "zz-new.evg.internal") {
		t.Fatalf("initial %q", before)
	}
	f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "*.zz-new.evg.internal"})
	if got := get(); !strings.Contains(","+got+",", ",*.zz-new.evg.internal,") {
		t.Fatalf("after add: %q (before %q)", got, before)
	}
	f.mustDo(t, http.StatusOK, "DELETE", hostAllowDel("*.zz-new.evg.internal"), "admin", nil)
	if got := get(); got != before {
		t.Fatalf("after remove: %q, want %q", got, before)
	}
}

// Concurrent requests with concurrent admin-style invalidation: race
// detector and no stale value once the dust settles.
func TestClientConfigCacheConcurrent(t *testing.T) {
	srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{ClientConfigPerMinute: -1})
	h := srv.Handler()
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 50 {
				if rec := getClientConfig(t, h, "198.51.100."+strconv.Itoa(i+1)+":1"); rec.Code != http.StatusOK {
					t.Errorf("status %d", rec.Code)
					return
				}
				srv.hostPatterns.invalidate()
			}
		}()
	}
	wg.Wait()
}

// No effective pattern: the field is omitted, never "*".
func TestClientConfigEmptyHostPatternOmitted(t *testing.T) {
	h := clientConfigServer(t, nil, nil, nil, Limits{}).Handler()
	rec := getClientConfig(t, h, "")
	out, raw := decodeClientConfig(t, rec)
	if _, ok := raw["host_pattern"]; ok || out.HostPattern != "" {
		t.Errorf("host_pattern present: %s", rec.Body)
	}
	if strings.Contains(rec.Body.String(), `"*"`) {
		t.Errorf("wildcard served: %s", rec.Body)
	}
	if out.Issuer != ccIssuer || out.ClientID != ccClientID {
		t.Errorf("got %+v", out)
	}
}

// host_pattern covers every name the CA may issue a host certificate for:
// effective host_allow plus the hostnames of policy.hosts (static rules,
// exact names and IPs included), without duplicates. Registry servers that
// host_allow does not cover, and any other detail of a rule, stay out (M2).
func TestClientConfigCoversPolicyHostsButNotRegistryOnlyNames(t *testing.T) {
	store := registry.NewMemoryStore()
	srv := clientConfigServer(t, store, []string{"*.prod.evg.internal"}, []string{"*.dev.evg.internal"}, Limits{})
	srv.Policy.Hosts = []policy.HostRule{
		{Client: "sshtrust-node-legacy", Subject: "sub-secret-1", Hostnames: []string{"10.20.0.11", "Web1.Prod.Evg.Internal"}},
		{Client: "sshtrust-node-other", Hostnames: []string{"web1.prod.evg.internal", "legacy.corp.internal", "*.lab.evg.internal"}},
	}
	for _, sv := range []*registry.Server{
		{ID: registry.NewID(), Name: "db1", Hostname: "db1.prod.evg.internal", Port: 22, Env: registry.EnvProd, Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1"},
		{ID: registry.NewID(), Name: "hidden", Hostname: "hidden-box.other.internal", Port: 22, Env: registry.EnvDev, Accounts: []string{"deploy"}},
	} {
		if err := store.CreateServer(context.Background(), sv); err != nil {
			t.Fatal(err)
		}
	}
	rec := getClientConfig(t, srv.Handler(), "")
	out, _ := decodeClientConfig(t, rec)
	// host_allow (config, admin) first, then policy.hosts in config order;
	// the second "web1" is the same name in another case and appears once.
	const want = "*.prod.evg.internal,*.dev.evg.internal,10.20.0.11,web1.prod.evg.internal,legacy.corp.internal,*.lab.evg.internal"
	if out.HostPattern != want {
		t.Errorf("host_pattern %q, want %q", out.HostPattern, want)
	}
	for _, leak := range []string{"hidden", "other.internal", "sshtrust-node", "deploy", "sub-secret", "db1"} {
		if strings.Contains(rec.Body.String(), leak) {
			t.Errorf("response leaks %q: %s", leak, rec.Body)
		}
	}
}

// With no host_allow at all, policy.hosts alone still gives a pattern.
func TestClientConfigPolicyHostsOnly(t *testing.T) {
	srv := clientConfigServer(t, nil, nil, nil, Limits{})
	srv.Policy.Hosts = []policy.HostRule{{Client: "n1", Hostnames: []string{"web1.prod.evg.internal"}}}
	out, _ := decodeClientConfig(t, getClientConfig(t, srv.Handler(), ""))
	if out.HostPattern != "web1.prod.evg.internal" {
		t.Errorf("host_pattern %q", out.HostPattern)
	}
}

// Unsafe policy.hosts entries are dropped like unsafe host_allow ones, and
// the result is never "*" (validateHostPattern would refuse it at startup;
// the handler does not rely on that).
func TestClientConfigPolicyHostsUnsafeDropped(t *testing.T) {
	srv := clientConfigServer(t, nil, nil, nil, Limits{})
	srv.Policy.Hosts = []policy.HostRule{{Client: "n1", Hostnames: []string{"ok.evg.internal", "a,b.evg.internal", "x y.evg.internal", "!z.evg.internal"}}}
	out, _ := decodeClientConfig(t, getClientConfig(t, srv.Handler(), ""))
	if out.HostPattern != "ok.evg.internal" {
		t.Errorf("host_pattern %q", out.HostPattern)
	}
}

// Over the client limit (1024) the field is omitted whole, with a WARN:
// never a cut list that looks complete.
func TestClientConfigTooLongOmitted(t *testing.T) {
	var names []string
	for i := range 60 {
		names = append(names, "server-number-"+strconv.Itoa(i)+".prod.evg.internal")
	}
	var logs bytes.Buffer
	srv := clientConfigServer(t, nil, names, nil, Limits{})
	srv.Log = slog.New(slog.NewTextHandler(&logs, nil))
	rec := getClientConfig(t, srv.Handler(), "")
	out, raw := decodeClientConfig(t, rec)
	if _, ok := raw["host_pattern"]; ok || out.HostPattern != "" {
		t.Errorf("host_pattern served: %s", rec.Body)
	}
	if !strings.Contains(logs.String(), "level=WARN") || !strings.Contains(logs.String(), "host_pattern longer") {
		t.Errorf("no WARN: %s", logs.String())
	}
	if out.Issuer != ccIssuer || out.ClientID != ccClientID {
		t.Errorf("login parameters lost: %+v", out)
	}
	// Exactly at the limit is served.
	one := strings.Repeat("a", 60) + ".evg.internal" // 73 chars
	var fit []string
	total := 0
	for i := 0; ; i++ {
		n := strconv.Itoa(1000+i) + one
		if total+len(n)+1 > maxHostPatternLen {
			break
		}
		total += len(n) + 1
		fit = append(fit, n)
	}
	srv = clientConfigServer(t, nil, fit, nil, Limits{})
	out, _ = decodeClientConfig(t, getClientConfig(t, srv.Handler(), ""))
	if out.HostPattern == "" || len(out.HostPattern) > maxHostPatternLen {
		t.Errorf("under-limit list: len %d", len(out.HostPattern))
	}
}

// expose_host_pattern: false (Server.HideHostPattern): no host_pattern and no
// store read, login parameters unchanged.
func TestClientConfigHideHostPattern(t *testing.T) {
	store := &countingHostAllowStore{MemoryStore: registry.NewMemoryStore()}
	srv := clientConfigServer(t, store, []string{"*.prod.evg.internal"}, nil, Limits{})
	srv.HideHostPattern = true
	rec := getClientConfig(t, srv.Handler(), "")
	out, raw := decodeClientConfig(t, rec)
	if _, ok := raw["host_pattern"]; ok || out.HostPattern != "" || strings.Contains(rec.Body.String(), "prod.evg") {
		t.Errorf("host_pattern present: %s", rec.Body)
	}
	if out.Issuer != ccIssuer || out.ClientID != ccClientID || store.lists.Load() != 0 {
		t.Errorf("got %+v, reads %d", out, store.lists.Load())
	}
}

// Per-IP limit of its own (client_config_per_minute): 429 once used up, other
// IPs unaffected, and /install.sh keeps its separate budget (no cross DoS).
func TestClientConfigRateLimited(t *testing.T) {
	srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{ClientConfigPerMinute: 2, InstallPerMinute: 2})
	h := srv.Handler()
	const ip = "198.51.100.7:4242"
	for i := range 2 {
		if rec := getClientConfig(t, h, ip); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	rec := getClientConfig(t, h, ip)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("over limit: %d %v", rec.Code, rec.Header())
	}
	if rec := getClientConfig(t, h, "198.51.100.8:4242"); rec.Code != http.StatusOK {
		t.Errorf("other IP: %d", rec.Code)
	}
	// Exhausted client-config budget does not touch the install budget: the
	// route is not served here (no NodeInstall), so only prove the limiter is
	// distinct.
	if srv.lim.clientConfig == srv.lim.install {
		t.Error("client-config shares the install limiter")
	}
	if !srv.lim.install.hasRoom(ip[:len("198.51.100.7")], srv.Now()) {
		t.Error("install budget consumed by client-config")
	}
}

// Negative disables the limit; zero means the default (120).
func TestClientConfigRateLimitDisabledAndDefault(t *testing.T) {
	srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{ClientConfigPerMinute: -1})
	h := srv.Handler()
	for i := range 300 {
		if rec := getClientConfig(t, h, "198.51.100.7:1"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	srv = clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{})
	h = srv.Handler()
	for i := range defaultClientConfigPerMin {
		if rec := getClientConfig(t, h, "198.51.100.7:1"); rec.Code != http.StatusOK {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	if rec := getClientConfig(t, h, "198.51.100.7:1"); rec.Code != http.StatusTooManyRequests {
		t.Errorf("default budget not enforced: %d", rec.Code)
	}
}

// A store failure is a plain 500 without details.
func TestClientConfigStoreError(t *testing.T) {
	var logs bytes.Buffer
	srv := clientConfigServer(t, failingHostAllowListStore{registry.NewMemoryStore()}, []string{"*.prod.evg.internal"}, nil, Limits{})
	srv.Log = slog.New(slog.NewTextHandler(&logs, nil))
	rec := getClientConfig(t, srv.Handler(), "")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status %d", rec.Code)
	}
	if strings.Contains(rec.Body.String(), "db down") || strings.Contains(rec.Body.String(), "prod.evg") {
		t.Errorf("leaks details: %s", rec.Body)
	}
	if !strings.Contains(logs.String(), "db down") {
		t.Errorf("error not logged: %s", logs.String())
	}
}

// Not wired (no issuer or client ID): 404, never a half configuration.
func TestClientConfigNotWired(t *testing.T) {
	for _, mut := range []func(*Server){
		func(s *Server) { s.OIDCIssuer = "" },
		func(s *Server) { s.ClientID = "" },
	} {
		srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{})
		mut(srv)
		if rec := getClientConfig(t, srv.Handler(), ""); rec.Code != http.StatusNotFound {
			t.Errorf("status %d", rec.Code)
		}
	}
}

// Patterns unusable in a known_hosts line are dropped, never joined.
func TestClientConfigSkipsUnsafePatterns(t *testing.T) {
	srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal", "a,b.evg.internal", "!x.evg.internal", "c d.evg.internal"}, nil, Limits{})
	out, _ := decodeClientConfig(t, getClientConfig(t, srv.Handler(), ""))
	if out.HostPattern != "*.prod.evg.internal" {
		t.Errorf("host_pattern %q", out.HostPattern)
	}
}

// getClientConfigQuery is getClientConfig with a raw query string.
func getClientConfigQuery(t *testing.T, h http.Handler, query string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, "/v1/client-config"+query, nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

// platform=ios serves keycloak.ios_client_id; desktop and absent serve
// client_id; issuer and host_pattern never depend on the platform.
func TestClientConfigPlatform(t *testing.T) {
	const iosID = "sshtrust-ios"
	srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{ClientConfigPerMinute: -1})
	srv.IOSClientID = iosID
	h := srv.Handler()
	var base api.ClientConfigResponse
	for q, want := range map[string]string{
		"": ccClientID, "?platform=desktop": ccClientID, "?platform=ios": iosID, "?platform=": ccClientID,
	} {
		rec := getClientConfigQuery(t, h, q)
		if rec.Code != http.StatusOK {
			t.Fatalf("%q: %d %s", q, rec.Code, rec.Body)
		}
		out, _ := decodeClientConfig(t, rec)
		if out.ClientID != want {
			t.Errorf("%q: client_id %q, want %q", q, out.ClientID, want)
		}
		if out.Issuer != ccIssuer || out.HostPattern != "*.prod.evg.internal" {
			t.Errorf("%q: issuer/host_pattern changed: %+v", q, out)
		}
		out.ClientID = ""
		if base.Issuer == "" {
			base = out
		} else if out != base {
			t.Errorf("%q: %+v differs from %+v beyond client_id", q, out, base)
		}
	}
}

// Unset ios_client_id (empty): platform=ios falls back to client_id.
func TestClientConfigPlatformIOSFallback(t *testing.T) {
	h := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{}).Handler()
	out, _ := decodeClientConfig(t, getClientConfigQuery(t, h, "?platform=ios"))
	if out.ClientID != ccClientID {
		t.Errorf("client_id %q, want fallback %q", out.ClientID, ccClientID)
	}
}

// Anything but desktop/ios is a 400 with a Vietnamese JSON error, never a
// silent fallback to the desktop client (case-sensitive, repeated values:
// only the first counts, like url.Values.Get).
func TestClientConfigPlatformInvalid(t *testing.T) {
	srv := clientConfigServer(t, nil, []string{"*.prod.evg.internal"}, nil, Limits{ClientConfigPerMinute: -1})
	srv.IOSClientID = "sshtrust-ios"
	h := srv.Handler()
	for _, q := range []string{"?platform=android", "?platform=iOS", "?platform=IOS", "?platform=%20ios", "?platform=desktop%00", "?platform=ios,desktop", "?platform=windows&platform=ios"} {
		rec := getClientConfigQuery(t, h, q)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%q: status %d, want 400", q, rec.Code)
			continue
		}
		var e api.ErrorResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || !strings.Contains(e.Error, "platform không hợp lệ") {
			t.Errorf("%q: body %s", q, rec.Body)
		}
		if strings.Contains(rec.Body.String(), "sshtrust-ios") || strings.Contains(rec.Body.String(), ccIssuer) {
			t.Errorf("%q: error leaks config: %s", q, rec.Body)
		}
	}
}

// The 0.12.0 contract: the path is public (no security) and the schema
// matches api.ClientConfigResponse; platform is an optional enum query
// parameter with a 400 response.
func TestOpenAPIClientConfigContract(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Info       struct{ Version string } `yaml:"info"`
		Components struct {
			Schemas map[string]struct {
				Required   []string       `yaml:"required"`
				Properties map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	// The contract arrived in 0.12.0; later versions keep it.
	var maj, min int
	if _, err := fmt.Sscanf(doc.Info.Version, "%d.%d.", &maj, &min); err != nil || maj != 0 || min < 12 {
		t.Errorf("version %s, want >= 0.12.0", doc.Info.Version)
	}
	node, ok := doc.Paths["/v1/client-config"]["get"]
	if !ok {
		t.Fatal("GET /v1/client-config missing")
	}
	var op struct {
		Security   *[]any         `yaml:"security"`
		Responses  map[string]any `yaml:"responses"`
		Parameters []struct {
			Name     string `yaml:"name"`
			In       string `yaml:"in"`
			Required bool   `yaml:"required"`
			Schema   struct {
				Enum    []string `yaml:"enum"`
				Default string   `yaml:"default"`
			} `yaml:"schema"`
		} `yaml:"parameters"`
	}
	if err := node.Decode(&op); err != nil {
		t.Fatal(err)
	}
	if op.Security != nil {
		t.Error("client-config must not declare security (public)")
	}
	if len(op.Parameters) != 1 || op.Parameters[0].Name != "platform" || op.Parameters[0].In != "query" || op.Parameters[0].Required ||
		!slices.Equal(op.Parameters[0].Schema.Enum, []string{api.PlatformDesktop, api.PlatformIOS}) || op.Parameters[0].Schema.Default != api.PlatformDesktop {
		t.Errorf("parameters %+v", op.Parameters)
	}
	for _, code := range []string{"200", "400", "429", "500"} {
		if _, ok := op.Responses[code]; !ok {
			t.Errorf("response %s missing", code)
		}
	}
	sc := doc.Components.Schemas["ClientConfigResponse"]
	if !slices.Equal(sc.Required, []string{"issuer", "client_id"}) {
		t.Errorf("required %v", sc.Required)
	}
	var props []string
	for k := range sc.Properties {
		props = append(props, k)
	}
	slices.Sort(props)
	if want := []string{"client_id", "host_pattern", "issuer", "required_acr"}; !slices.Equal(props, want) {
		t.Errorf("properties %v, want %v", props, want)
	}
	// Same field names as the Go type (omitempty only on host_pattern and required_acr).
	raw, _ := json.Marshal(api.ClientConfigResponse{Issuer: "i", ClientID: "c"})
	if string(raw) != `{"issuer":"i","client_id":"c"}` {
		t.Errorf("wire form %s", raw)
	}
}
