package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
)

const discoBody = `{"issuer":"https://sso.example/realms/x","client_id":"ca-client","host_pattern":"*.prod.evg.internal,localhost"}`

// retiredEnvNames are the variables of older versions that set the CA's values.
var retiredEnvNames = []string{"SSHTRUST_ISSUER", "SSHTRUST_CLIENT_ID", "SSHTRUST_HOST_PATTERN"}

// discoCA is a CA that only knows /v1/client-config.
func discoCA(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts, &hits
}

// fakeIssuer serves OIDC discovery (which the login always does first) and
// counts every other request: a token or revocation request would be a bug.
func fakeIssuer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var ts *httptest.Server
	var other atomic.Int32
	ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			other.Add(1)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"issuer":%q,"authorization_endpoint":%q,"token_endpoint":%q,"jwks_uri":%q,`+
			`"end_session_endpoint":%q,"response_types_supported":["code"],"subject_types_supported":["public"],`+
			`"id_token_signing_alg_values_supported":["RS256"]}`,
			ts.URL, ts.URL+"/auth", ts.URL+"/token", ts.URL+"/keys", ts.URL+"/logout")
	}))
	t.Cleanup(ts.Close)
	return ts, &other
}

// countingServer answers every request with 500 and counts it: it stands for
// an issuer that must never be contacted.
func countingServer(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(ts.Close)
	return ts, &hits
}

func discoApp(t *testing.T, cfg *clientConfig) (*app, string, *bytes.Buffer) {
	t.Helper()
	return discoAppIn(t, filepath.Join(t.TempDir(), "state"), cfg)
}

// discoAppIn is discoApp for a state dir the test prepared already (a cache
// seeded there is visible to the app's snapshot, see apply).
func discoAppIn(t *testing.T, dir string, cfg *clientConfig) (*app, string, *bytes.Buffer) {
	t.Helper()
	t.Setenv(agent.KeyProtectionEnv, "software")
	for _, k := range retiredEnvNames {
		t.Setenv(k, "")
	}
	out, errw := &bytes.Buffer{}, &bytes.Buffer{}
	return newApp(dir, cfg, out, errw), dir, errw
}

// clearRetiredEnv unsets the retired variables for the duration of the test.
func clearRetiredEnv(t *testing.T) {
	t.Helper()
	for _, k := range retiredEnvNames {
		t.Setenv(k, "")
	}
	t.Setenv("SSHTRUST_CA_URL", "")
}

// rawConfigKeys returns the keys of config.json in dir.
func rawConfigKeys(t *testing.T, dir string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		t.Fatal(err)
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// seedDiscoveryCache writes ~/.sshtrust/discovery.json as an earlier run left it.
func seedDiscoveryCache(t *testing.T, dir, caURL, issuer, clientID string, fetchedAt time.Time) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	c := &agent.DiscoveryCache{CAURL: caURL, FetchedAt: fetchedAt,
		ClientDiscovery: agent.ClientDiscovery{Issuer: issuer, ClientID: clientID}}
	if err := agent.SaveDiscoveryCache(dir, c); err != nil {
		t.Fatal(err)
	}
}

func TestDiscoveryOnlyCAURLIsEnough(t *testing.T) {
	ca, hits := discoCA(t, 200, discoBody)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.Issuer != "https://sso.example/realms/x" || a.login.ClientID != "ca-client" || a.caHostPattern() != "*.prod.evg.internal,localhost" {
		t.Fatalf("issuer=%q client=%q host=%q", a.login.Issuer, a.login.ClientID, a.caHostPattern())
	}
	// Discovered values are never persisted into config.json.
	if err := saveConfig(dir, a.cfg); err != nil {
		t.Fatal(err)
	}
	m := rawConfigKeys(t, dir)
	if len(m) != 1 || m["ca_url"] != ca.URL {
		t.Fatalf("config.json = %v, want only ca_url", m)
	}
	// Same command again: memoized, no second request.
	if err := a.ensureConfig(context.Background(), false); err != nil || hits.Load() != 1 {
		t.Fatalf("hits=%d err=%v", hits.Load(), err)
	}
}

// A CA without host_pattern is known, and the client never substitutes "*".
func TestDiscoveryHostPatternAbsentIsNotDefaulted(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"https://sso.example/r","client_id":"ca-client"}`)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if p, known := a.hostPatternState(); !known || p != "" {
		t.Fatalf("host = %q known=%v, want \"\" and known", p, known)
	}
}

func TestDiscoveryClientIDRequired(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"https://sso.example/r"}`)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	err := a.ensureConfig(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "client_id không hợp lệ") || a.login.Issuer != "" {
		t.Fatalf("err=%v issuer=%q", err, a.login.Issuer)
	}
}

// A CA without the endpoint: a Vietnamese error that says what to do, and no
// hint to set anything on the client (the values are not settable any more).
func TestDiscoveryCA404SaysCAMustBeUpgraded(t *testing.T) {
	ca, _ := discoCA(t, 404, "")
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	err := a.ensureConfig(context.Background(), false)
	if err == nil {
		t.Fatal("a CA without client-config must fail")
	}
	want := "CA " + ca.URL + " không cung cấp /v1/client-config: cần CA mới (API ≥ 0.11.0)"
	if err.Error() != want {
		t.Fatalf("error = %q, want %q", err.Error(), want)
	}
	for _, gone := range []string{"SSHTRUST_ISSUER", "config.json", "đặt issuer"} {
		if strings.Contains(err.Error(), gone) {
			t.Errorf("error still hints at %q: %v", gone, err)
		}
	}
	if a.login.Issuer != "" {
		t.Fatalf("issuer = %q", a.login.Issuer)
	}
}

func TestDiscoveryInsecureCAURLRefused(t *testing.T) {
	a, _, _ := discoApp(t, &clientConfig{CAURL: "http://ca.example.com"})
	err := a.ensureConfig(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "https") {
		t.Fatalf("%v", err)
	}
	if a.login.Issuer != "" {
		t.Fatalf("issuer = %q", a.login.Issuer)
	}
}

func TestDiscoveryBadPayloadRefused(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"not a url","client_id":"x y","host_pattern":"a b"}`)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err == nil || a.login.Issuer != "" {
		t.Fatalf("err=%v issuer=%q", err, a.login.Issuer)
	}
}

// The CA's issuer is the password prompt the user sees: plain http is refused
// unless it is loopback (the same rule as for ca_url).
func TestDiscoveryPlainHTTPIssuerRefused(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"http://sso.example/realms/x","client_id":"ca-client"}`)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	err := a.ensureConfig(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "https") || a.login.Issuer != "" {
		t.Fatalf("err=%v issuer=%q", err, a.login.Issuer)
	}
}

func TestDiscoveryLoopbackHTTPIssuerAccepted(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"http://localhost:8180/realms/x","client_id":"ca-client"}`)
	a, _, errw := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil || a.login.Issuer != "http://localhost:8180/realms/x" {
		t.Fatalf("err=%v issuer=%q", err, a.login.Issuer)
	}
	if errw.Len() != 0 {
		t.Fatalf("unexpected output: %q", errw.String())
	}
}

func TestDiscoveryCrossHostRedirectRefused(t *testing.T) {
	evil, evilHits := discoCA(t, 200, discoBody)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	t.Cleanup(redir.Close)
	a, _, _ := discoApp(t, &clientConfig{CAURL: redir.URL})
	if err := a.ensureConfig(context.Background(), false); err == nil || a.login.Issuer != "" || evilHits.Load() != 0 {
		t.Fatalf("err=%v issuer=%q hits=%d", err, a.login.Issuer, evilHits.Load())
	}
}

func TestDiscoveryCacheFreshStaleAndURLChange(t *testing.T) {
	ca, hits := discoCA(t, 200, discoBody)
	a, dir, errw := discoApp(t, &clientConfig{CAURL: ca.URL})
	now := time.Now()
	a.now = func() time.Time { return now }
	ctx := context.Background()
	if err := a.ensureConfig(ctx, false); err != nil || hits.Load() != 1 {
		t.Fatalf("%v hits=%d", err, hits.Load())
	}
	// A new process within the TTL: served from discovery.json, no request.
	b := newApp(dir, &clientConfig{CAURL: ca.URL}, &bytes.Buffer{}, errw)
	b.now = func() time.Time { return now.Add(time.Hour) }
	if err := b.ensureConfig(ctx, false); err != nil || hits.Load() != 1 || b.login.Issuer == "" {
		t.Fatalf("%v hits=%d", err, hits.Load())
	}
	// login always refreshes.
	c := newApp(dir, &clientConfig{CAURL: ca.URL}, &bytes.Buffer{}, errw)
	if err := c.ensureConfig(ctx, true); err != nil || hits.Load() != 2 {
		t.Fatalf("%v hits=%d", err, hits.Load())
	}
	// Expired and the CA is gone: the stale cache is used with a short warning.
	url := ca.URL
	ca.Close()
	d := newApp(dir, &clientConfig{CAURL: url}, &bytes.Buffer{}, errw)
	d.now = func() time.Time { return now.Add(13 * time.Hour) }
	if err := d.ensureConfig(ctx, false); err != nil || d.login.Issuer != "https://sso.example/realms/x" {
		t.Fatalf("%v issuer=%q", err, d.login.Issuer)
	}
	if !strings.Contains(errw.String(), "cảnh báo") {
		t.Errorf("no warning: %q", errw.String())
	}
	// Another ca_url: the old cache is not used.
	e := newApp(dir, &clientConfig{CAURL: "http://127.0.0.1:1"}, &bytes.Buffer{}, errw)
	e.now = d.now
	if err := e.ensureConfig(ctx, false); err == nil || e.login.Issuer != "" {
		t.Fatalf("err=%v issuer=%q", err, e.login.Issuer)
	}
}

func TestLoadConfigOnlyCAURLRequired(t *testing.T) {
	dir := t.TempDir()
	clearRetiredEnv(t)
	_, err := loadConfig(dir)
	if err == nil || !strings.Contains(err.Error(), "ca_url") {
		t.Fatalf("%v", err)
	}
	t.Setenv("SSHTRUST_CA_URL", "https://ca.example")
	cfg, err := loadConfig(dir)
	if err != nil || cfg.CAURL != "https://ca.example" || cfg.DeviceID != "" {
		t.Fatalf("%+v %v", cfg, err)
	}
}

// config.json of older versions may still hold issuer, client_id and
// host_pattern: they are ignored on read and gone after the next write, while
// the device state is kept.
func TestConfigRetiredKeysIgnoredAndDropped(t *testing.T) {
	clearRetiredEnv(t)
	dir := t.TempDir()
	old := `{"ca_url":"https://ca.example","issuer":"https://old.example/r","client_id":"old-client",` +
		`"host_pattern":"*.old","device_id":"dev-1","key_protection":"software"}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatalf("old keys must not be an error: %v", err)
	}
	if cfg.CAURL != "https://ca.example" || cfg.DeviceID != "dev-1" || cfg.KeyProtection != "software" {
		t.Fatalf("%+v", cfg)
	}
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	m := rawConfigKeys(t, dir)
	if len(m) != 3 || m["ca_url"] != "https://ca.example" || m["device_id"] != "dev-1" || m["key_protection"] != "software" {
		t.Fatalf("config.json after write = %v", m)
	}
	for _, k := range []string{"issuer", "client_id", "host_pattern"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s survived the write: %v", k, m)
		}
	}
}

// Old keys in config.json must not reach the login: the CA's answer wins.
func TestConfigRetiredKeysDoNotOverrideCA(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	clearRetiredEnv(t)
	dir := t.TempDir()
	t.Setenv("SSHTRUST_HOME", dir)
	old := `{"ca_url":"` + ca.URL + `","issuer":"https://old.example/r","client_id":"old-client","host_pattern":"*.old"}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(dir, cfg, &bytes.Buffer{}, &bytes.Buffer{})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.Issuer != "https://sso.example/realms/x" || a.login.ClientID != "ca-client" || a.caHostPattern() != "*.prod.evg.internal,localhost" {
		t.Fatalf("issuer=%q client=%q host=%q", a.login.Issuer, a.login.ClientID, a.caHostPattern())
	}
}

// Environment variables of older versions are ignored, with one warning per run.
func TestRetiredEnvIgnoredAndWarnedOnce(t *testing.T) {
	ca, hits := discoCA(t, 200, discoBody)
	a, _, errw := discoApp(t, &clientConfig{CAURL: ca.URL})
	// discoApp clears them: they are set only now, as a user's shell would have them.
	t.Setenv("SSHTRUST_ISSUER", "https://evil.example/r")
	t.Setenv("SSHTRUST_CLIENT_ID", "evil")
	t.Setenv("SSHTRUST_HOST_PATTERN", "*.evil")
	ctx := context.Background()
	for i := 0; i < 2; i++ {
		if err := a.ensureConfig(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.ensureConfig(ctx, true); err != nil {
		t.Fatal(err)
	}
	if a.login.Issuer != "https://sso.example/realms/x" || a.login.ClientID != "ca-client" || a.caHostPattern() != "*.prod.evg.internal,localhost" {
		t.Fatalf("env leaked into the login: issuer=%q client=%q host=%q", a.login.Issuer, a.login.ClientID, a.caHostPattern())
	}
	if n := strings.Count(errw.String(), "đã bỏ, tự lấy từ CA"); n != 1 {
		t.Fatalf("warning count %d: %q", n, errw.String())
	}
	for _, k := range retiredEnvNames {
		if !strings.Contains(errw.String(), k) {
			t.Errorf("warning does not name %s: %q", k, errw.String())
		}
	}
	if hits.Load() != 2 { // one fetch, then login forces a second
		t.Fatalf("hits = %d", hits.Load())
	}
}

func TestRetiredEnvSilentWhenUnset(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	a, _, errw := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if errw.Len() != 0 {
		t.Fatalf("unexpected output: %q", errw.String())
	}
}

// Commands that need no issuer must run with only a dead ca_url set.
func TestOfflineCommandsIgnoreDiscovery(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SSHTRUST_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SSHTRUST_CA_URL", "http://127.0.0.1:1") // nothing listens here
	addTestProfile(t, home, "dead", "http://127.0.0.1:1")
	t.Setenv(agent.KeyProtectionEnv, "software")
	for _, args := range [][]string{
		{"version"},
		{"completion", "bash"},
		{"__complete", "sshtrust", ""},
		{"logout", "--local"},
		{"unenroll", "--local", "--yes"},
	} {
		var out, errw bytes.Buffer
		start := time.Now()
		if code := run(context.Background(), args, &out, &errw); code != 0 {
			t.Errorf("%v: code %d: %s", args, code, errw.String())
		}
		if strings.Contains(errw.String(), "không lấy được cấu hình") {
			t.Errorf("%v: discovery error: %s", args, errw.String())
		}
		if time.Since(start) > 5*time.Second {
			t.Errorf("%v took %v", args, time.Since(start))
		}
	}
	// Nothing was cached or written by them.
	if _, err := os.Stat(filepath.Join(home, "discovery.json")); err == nil {
		t.Error("offline commands wrote discovery.json")
	}
}

// A command that needs the issuer reports the CA's problem, not a setting.
func TestStatusAndLoginReportCAWithoutEndpoint(t *testing.T) {
	ca, _ := discoCA(t, 404, "")
	home := t.TempDir()
	t.Setenv("SSHTRUST_HOME", home)
	addTestProfile(t, home, "dead", ca.URL) // the env var only selects a CA that is listed
	t.Setenv("SSHTRUST_CA_URL", ca.URL)
	t.Setenv(agent.KeyProtectionEnv, "software")
	for _, k := range retiredEnvNames {
		t.Setenv(k, "")
	}
	want := "cần CA mới (API ≥ 0.11.0)"
	var out, errw bytes.Buffer
	run(context.Background(), []string{"status"}, &out, &errw)
	if !strings.Contains(out.String(), want) {
		t.Fatalf("status out=%q err=%q", out.String(), errw.String())
	}
	out.Reset()
	errw.Reset()
	if code := run(context.Background(), []string{"login"}, &out, &errw); code == 0 || !strings.Contains(errw.String(), want) {
		t.Fatalf("login: code=%d err=%q", code, errw.String())
	}
}

// status --json: the existing fields keep their names; the values in force
// (issuer, client_id, host_pattern) come from the CA, also when offline.
func TestStatusJSONShowsResolvedValues(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	home := t.TempDir()
	t.Setenv("SSHTRUST_HOME", home)
	addTestProfile(t, home, "test", ca.URL)
	t.Setenv("SSHTRUST_CA_URL", ca.URL)
	t.Setenv(agent.KeyProtectionEnv, "software")
	t.Setenv("HOME", home)
	for _, k := range retiredEnvNames {
		t.Setenv(k, "")
	}
	var out, errw bytes.Buffer
	// Not logged in: reported as logged_in=false, exit 0, values resolved.
	if code := run(context.Background(), []string{"status", "--json"}, &out, &errw); code != 0 {
		t.Fatalf("code %d: %s", code, errw.String())
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(out.Bytes(), &m); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"ca_url", "issuer", "client_id", "host_pattern", "device_id", "key_protection", "logged_in", "devices"} {
		if _, ok := m[k]; !ok {
			t.Errorf("status --json lacks %q: %s", k, out.String())
		}
	}
	var st statusJSON
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st.Issuer != "https://sso.example/realms/x" || st.ClientID != "ca-client" ||
		st.HostPattern != "*.prod.evg.internal,localhost" || st.LoggedIn {
		t.Fatalf("%v %+v", err, st)
	}
	// Now offline with the cache: the values still show.
	ca.Close()
	out.Reset()
	if code := run(context.Background(), []string{"status", "--json"}, &out, &errw); code != 0 {
		t.Fatalf("code %d: %s", code, errw.String())
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st.Issuer != "https://sso.example/realms/x" || st.ClientID != "ca-client" {
		t.Fatalf("%v %+v", err, st)
	}
}

func TestHostPatternUsesCacheWithoutNetwork(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if p, known := a.hostPatternState(); known || p != "" {
		t.Fatalf("no cache yet: %q known=%v", p, known)
	}
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	b := newApp(dir, &clientConfig{CAURL: ca.URL}, &bytes.Buffer{}, &bytes.Buffer{})
	ca.Close()
	if got := b.caHostPattern(); got != "*.prod.evg.internal,localhost" {
		t.Fatalf("from cache: %q", got)
	}
}

// ---- token bound to the issuer (M1) ----

func seedBoundToken(t *testing.T, a *app, dir, issuer, clientID string) {
	t.Helper()
	store := agent.FileTokenStore{Dir: dir}
	a.login.Store = store
	l := &agent.Login{Issuer: issuer, ClientID: clientID, Store: store}
	expired := &oauth2.Token{AccessToken: "old-access", RefreshToken: "old-refresh", Expiry: time.Now().Add(-time.Hour)}
	if err := l.Save(expired); err != nil {
		t.Fatal(err)
	}
}

// seedLegacyToken writes a token of an older version: no issuer, no client_id.
func seedLegacyToken(t *testing.T, a *app, dir, expiry string) {
	t.Helper()
	a.login.Store = agent.FileTokenStore{Dir: dir}
	legacy := `{"access_token":"a","token_type":"Bearer","refresh_token":"r","expiry":"` + expiry + `"}`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tokenGone(t *testing.T, dir string) {
	t.Helper()
	if _, err := os.Stat(filepath.Join(dir, "token.json")); !os.IsNotExist(err) {
		t.Fatalf("token.json must be deleted: %v", err)
	}
}

func TestIssuerChangeNeverSendsTokenToNewIssuer(t *testing.T) {
	newIssuer, hits := countingServer(t)
	// The CA now publishes the new issuer; the token was obtained from the old one.
	ca, _ := discoCA(t, 200, `{"issuer":"`+newIssuer.URL+`","client_id":"sshtrust-client"}`)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	seedBoundToken(t, a, dir, "https://old-sso.example/realms/x", "sshtrust-client")

	_, err := a.token(context.Background())
	if !errors.Is(err, agent.ErrLoginRequired) {
		t.Fatalf("want login required, got %v", err)
	}
	for _, want := range []string{"issuer đổi từ https://old-sso.example/realms/x sang " + newIssuer.URL, "sshtrust login"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("message lacks %q: %v", want, err)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("the new issuer got %d requests", hits.Load())
	}
	tokenGone(t, dir)
}

func TestIssuerChangeStatusJSONReportsLoggedOut(t *testing.T) {
	newIssuer, hits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+newIssuer.URL+`","client_id":"sshtrust-client"}`)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	seedBoundToken(t, a, dir, "https://old-sso.example/realms/x", "sshtrust-client")
	if err := a.cmdStatusJSON(context.Background()); err != nil {
		t.Fatal(err)
	}
	var st statusJSON
	if err := json.Unmarshal(a.out.(*bytes.Buffer).Bytes(), &st); err != nil || st.LoggedIn || st.Issuer != newIssuer.URL {
		t.Fatalf("%v %+v", err, st)
	}
	if hits.Load() != 0 {
		t.Fatalf("the new issuer got %d requests", hits.Load())
	}
	tokenGone(t, dir)
}

func TestLogoutAfterIssuerChangeSendsNothing(t *testing.T) {
	newIssuer, hits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+newIssuer.URL+`","client_id":"sshtrust-client"}`)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	seedBoundToken(t, a, dir, "https://old-sso.example/realms/x", "sshtrust-client")
	opened := 0
	a.login.OpenURL = func(string) { opened++ }
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if err := a.login.Logout(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if hits.Load() != 0 || opened != 0 {
		t.Fatalf("hits=%d opened=%d", hits.Load(), opened)
	}
	if out := a.out.(*bytes.Buffer).String(); !strings.Contains(out, "issuer đổi từ") || strings.Contains(out, "old-refresh") {
		t.Fatalf("out = %q", out)
	}
	tokenGone(t, dir)
}

// A token from an older version (no record of its issuer) is used only when
// the CA's values are confirmed by the answer cached before this run.
func TestLegacyTokenWithoutCachedAnswerIsDeleted(t *testing.T) {
	issuer, hits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+issuer.URL+`","client_id":"sshtrust-client"}`)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")
	if _, err := a.token(context.Background()); !errors.Is(err, agent.ErrLoginRequired) || !strings.Contains(err.Error(), "chưa ghi nhận issuer/client_id") {
		t.Fatalf("%v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("hits=%d", hits.Load())
	}
	tokenGone(t, dir)
}

func TestLegacyTokenAdoptedWhenCachedAnswerMatches(t *testing.T) {
	issuer, hits := fakeIssuer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+issuer.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	seedDiscoveryCache(t, dir, ca.URL, issuer.URL, "sshtrust-client", time.Now())
	a, _, _ := discoAppIn(t, dir, &clientConfig{CAURL: ca.URL})
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")
	got, err := a.token(context.Background())
	if err != nil || got != "a" {
		t.Fatalf("%q %v", got, err)
	}
	if hits.Load() != 0 {
		t.Fatalf("hits=%d", hits.Load())
	}
	if iss, cid := storedBinding(t, dir); iss != issuer.URL || cid != "sshtrust-client" {
		t.Fatalf("binding not recorded on first use: %q %q", iss, cid)
	}
}

// The CA moved to another issuer after the cached answer was written: the old
// token is not confirmed by the new issuer and is not sent to it.
func TestLegacyTokenIssuerMovedSinceCacheIsDeleted(t *testing.T) {
	newIssuer, hits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+newIssuer.URL+`","client_id":"sshtrust-client"}`)
	dir := filepath.Join(t.TempDir(), "state")
	seedDiscoveryCache(t, dir, ca.URL, "https://old-sso.example/realms/x", "sshtrust-client", time.Now().Add(-13*time.Hour))
	a, _, _ := discoAppIn(t, dir, &clientConfig{CAURL: ca.URL})
	seedLegacyToken(t, a, dir, "2999-01-01T00:00:00Z")
	if _, err := a.token(context.Background()); !errors.Is(err, agent.ErrLoginRequired) {
		t.Fatalf("want login required, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("the new issuer got %d requests", hits.Load())
	}
	tokenGone(t, dir)
}

// storedBinding reads the issuer and client_id recorded in token.json.
func storedBinding(t *testing.T, dir string) (string, string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "token.json"))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Issuer   string `json:"issuer"`
		ClientID string `json:"client_id"`
	}
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	return s.Issuer, s.ClientID
}

// ---- known_hosts gets the resolved pattern ----

func TestSSHWritesResolvedHostPatternToKnownHosts(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	// The CA's pattern applies.
	e.a.disc, e.a.discDone = &agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: "*.prod.evg.internal,localhost"}, true
	e.a.apply()
	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	b, err := os.ReadFile(filepath.Join(e.a.dir, "known_hosts"))
	if err != nil || !strings.HasPrefix(string(b), "@cert-authority *.prod.evg.internal,[*.prod.evg.internal]:*,localhost,[localhost]:* ecdsa-sha2-") {
		t.Fatalf("known_hosts = %q %v", b, err)
	}
}
