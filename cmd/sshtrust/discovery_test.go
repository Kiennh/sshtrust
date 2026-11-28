package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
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

func discoApp(t *testing.T, cfg *clientConfig) (*app, string, *bytes.Buffer) {
	t.Helper()
	t.Setenv(agent.KeyProtectionEnv, "software")
	dir := filepath.Join(t.TempDir(), "state")
	out, errw := &bytes.Buffer{}, &bytes.Buffer{}
	return newApp(dir, cfg, out, errw), dir, errw
}

func TestDiscoveryOnlyCAURLIsEnough(t *testing.T) {
	ca, hits := discoCA(t, 200, discoBody)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.Issuer != "https://sso.example/realms/x" || a.login.ClientID != "ca-client" || a.hostPattern() != "*.prod.evg.internal,localhost" {
		t.Fatalf("issuer=%q client=%q host=%q", a.login.Issuer, a.login.ClientID, a.hostPattern())
	}
	// Discovered values are never persisted into config.json.
	if err := saveConfig(dir, a.cfg); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "config.json"))
	for _, k := range []string{"issuer", "client_id", "host_pattern", "sso.example"} {
		if strings.Contains(string(b), k) {
			t.Errorf("config.json contains %q: %s", k, b)
		}
	}
	// Same command again: memoized, no second request.
	if err := a.ensureConfig(context.Background(), false); err != nil || hits.Load() != 1 {
		t.Fatalf("hits=%d err=%v", hits.Load(), err)
	}
}

func TestDiscoveryPrecedenceExplicitOverCAOverDefault(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	// Explicit issuer only: client_id and host_pattern come from the CA.
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL, Issuer: "https://mine.example/r"})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.Issuer != "https://mine.example/r" || a.login.ClientID != "ca-client" || a.hostPattern() != "*.prod.evg.internal,localhost" {
		t.Fatalf("issuer=%q client=%q host=%q", a.login.Issuer, a.login.ClientID, a.hostPattern())
	}
	// Everything explicit: the CA is not even asked.
	ca2, hits := discoCA(t, 200, discoBody)
	a, _, _ = discoApp(t, &clientConfig{CAURL: ca2.URL, Issuer: "https://mine.example/r", ClientID: "mine", HostPattern: "*.mine"})
	if err := a.ensureConfig(context.Background(), true); err != nil || hits.Load() != 0 {
		t.Fatalf("hits=%d err=%v", hits.Load(), err)
	}
	if a.login.ClientID != "mine" || a.hostPattern() != "*.mine" {
		t.Fatalf("client=%q host=%q", a.login.ClientID, a.hostPattern())
	}
}

func TestDiscoveryHostPatternAbsentKeepsDefault(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"https://sso.example/r","client_id":"ca-client"}`)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.hostPattern() != "*" {
		t.Fatalf("host = %q", a.hostPattern())
	}
}

func TestDiscoveryDefaultsWhenNothingSet(t *testing.T) {
	a, _, _ := discoApp(t, &clientConfig{CAURL: "https://ca.example", Issuer: "https://mine.example/r"})
	if a.login.ClientID != "sshtrust-client" || a.hostPattern() != "*" {
		t.Fatalf("client=%q host=%q", a.login.ClientID, a.hostPattern())
	}
}

func TestDiscoveryCA404FallsBackToExplicitIssuer(t *testing.T) {
	ca, _ := discoCA(t, 404, "")
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	err := a.ensureConfig(context.Background(), false)
	if err == nil {
		t.Fatal("missing issuer must fail")
	}
	for _, want := range []string{"không lấy được cấu hình từ CA " + ca.URL, "SSHTRUST_ISSUER", filepath.Join(dir, "config.json")} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q: %v", want, err)
		}
	}
	// With the issuer set (old behaviour) a CA without the endpoint is fine.
	a, _, _ = discoApp(t, &clientConfig{CAURL: ca.URL, Issuer: "https://mine.example/r"})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.Issuer != "https://mine.example/r" || a.login.ClientID != "sshtrust-client" || a.hostPattern() != "*" {
		t.Fatalf("%q %q %q", a.login.Issuer, a.login.ClientID, a.hostPattern())
	}
}

func TestDiscoveryInsecureCAURLRefused(t *testing.T) {
	a, _, _ := discoApp(t, &clientConfig{CAURL: "http://ca.example.com"})
	err := a.ensureConfig(context.Background(), false)
	if err == nil || !strings.Contains(err.Error(), "https") || !strings.Contains(err.Error(), "SSHTRUST_ISSUER") {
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
	t.Setenv("SSHTRUST_CA_URL", "")
	t.Setenv("SSHTRUST_ISSUER", "")
	_, err := loadConfig(dir)
	if err == nil || !strings.Contains(err.Error(), "ca_url") {
		t.Fatalf("%v", err)
	}
	t.Setenv("SSHTRUST_CA_URL", "https://ca.example")
	cfg, err := loadConfig(dir)
	if err != nil || cfg.Issuer != "" || cfg.ClientID != "" || cfg.HostPattern != "" {
		t.Fatalf("%+v %v", cfg, err)
	}
	t.Setenv("SSHTRUST_ISSUER", "https://env.example/r")
	t.Setenv("SSHTRUST_CLIENT_ID", "envc")
	t.Setenv("SSHTRUST_HOST_PATTERN", "*.env")
	cfg, _ = loadConfig(dir)
	if cfg.Issuer != "https://env.example/r" || cfg.ClientID != "envc" || cfg.HostPattern != "*.env" {
		t.Fatalf("%+v", cfg)
	}
}

// Commands that need no issuer must run with only a dead ca_url set.
func TestOfflineCommandsIgnoreDiscovery(t *testing.T) {
	home := t.TempDir()
	t.Setenv("SSHTRUST_HOME", home)
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("SSHTRUST_CA_URL", "http://127.0.0.1:1") // nothing listens here
	t.Setenv("SSHTRUST_ISSUER", "")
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

// A command that really needs the issuer fails with the Vietnamese hint.
func TestStatusNeedsIssuerReportsHint(t *testing.T) {
	ca, _ := discoCA(t, 404, "")
	home := t.TempDir()
	t.Setenv("SSHTRUST_HOME", home)
	t.Setenv("SSHTRUST_CA_URL", ca.URL)
	t.Setenv("SSHTRUST_ISSUER", "")
	t.Setenv(agent.KeyProtectionEnv, "software")
	var out, errw bytes.Buffer
	run(context.Background(), []string{"status"}, &out, &errw)
	if !strings.Contains(out.String(), "không lấy được cấu hình từ CA "+ca.URL) || !strings.Contains(out.String(), "SSHTRUST_ISSUER") {
		t.Fatalf("out=%q err=%q", out.String(), errw.String())
	}
	out.Reset()
	errw.Reset()
	if code := run(context.Background(), []string{"login"}, &out, &errw); code == 0 || !strings.Contains(errw.String(), "SSHTRUST_ISSUER") {
		t.Fatalf("login: code=%d err=%q", code, errw.String())
	}
}

func TestStatusJSONShowsResolvedIssuer(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	home := t.TempDir()
	t.Setenv("SSHTRUST_HOME", home)
	t.Setenv("SSHTRUST_CA_URL", ca.URL)
	t.Setenv("SSHTRUST_ISSUER", "")
	t.Setenv("SSHTRUST_CLIENT_ID", "")
	t.Setenv("SSHTRUST_HOST_PATTERN", "")
	t.Setenv(agent.KeyProtectionEnv, "software")
	t.Setenv("HOME", home)
	var out, errw bytes.Buffer
	// Not logged in: reported as logged_in=false, exit 0, issuer resolved.
	if code := run(context.Background(), []string{"status", "--json"}, &out, &errw); code != 0 {
		t.Fatalf("code %d: %s", code, errw.String())
	}
	var st statusJSON
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st.Issuer != "https://sso.example/realms/x" || st.LoggedIn {
		t.Fatalf("%v %+v", err, st)
	}
	// Now offline with the cache: the issuer still shows.
	ca.Close()
	out.Reset()
	if code := run(context.Background(), []string{"status", "--json"}, &out, &errw); code != 0 {
		t.Fatalf("code %d: %s", code, errw.String())
	}
	if err := json.Unmarshal(out.Bytes(), &st); err != nil || st.Issuer != "https://sso.example/realms/x" {
		t.Fatalf("%v %+v", err, st)
	}
}

func TestHostPatternUsesCacheWithoutNetwork(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if got := a.hostPattern(); got != "*" {
		t.Fatalf("no cache yet: %q", got)
	}
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	b := newApp(dir, &clientConfig{CAURL: ca.URL}, &bytes.Buffer{}, &bytes.Buffer{})
	ca.Close()
	if got := b.hostPattern(); got != "*.prod.evg.internal,localhost" {
		t.Fatalf("from cache: %q", got)
	}
}

// ---- explicit values: validation and persistence (L5) ----

func clearConfigEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{"SSHTRUST_CA_URL", "SSHTRUST_ISSUER", "SSHTRUST_CLIENT_ID", "SSHTRUST_HOST_PATTERN"} {
		t.Setenv(k, "")
	}
}

func TestLoadConfigRejectsInvalidExplicitValues(t *testing.T) {
	cases := []struct {
		name, env, val, want string
	}{
		{"host_pattern xuống dòng", "SSHTRUST_HOST_PATTERN", "*\n@cert-authority * ssh-ed25519 EVIL", "xuống dòng"},
		{"host_pattern điều khiển", "SSHTRUST_HOST_PATTERN", "a\x07b", "điều khiển"},
		{"host_pattern khoảng trắng", "SSHTRUST_HOST_PATTERN", "a b", "khoảng trắng"},
		{"client_id lạ", "SSHTRUST_CLIENT_ID", "a b;rm", "client_id không hợp lệ"},
		{"client_id bắt đầu -", "SSHTRUST_CLIENT_ID", "-x", "client_id không hợp lệ"},
		{"client_id dài", "SSHTRUST_CLIENT_ID", strings.Repeat("a", 129), "client_id không hợp lệ"},
		{"issuer scheme lạ", "SSHTRUST_ISSUER", "ftp://sso.example/r", "issuer không hợp lệ"},
		{"issuer userinfo", "SSHTRUST_ISSUER", "https://u:p@sso.example/r", "issuer không hợp lệ"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			clearConfigEnv(t)
			t.Setenv("SSHTRUST_CA_URL", "https://ca.example")
			t.Setenv(c.env, c.val)
			_, err := loadConfig(t.TempDir())
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), c.env) {
				t.Fatalf("err = %v (want %q naming %s)", err, c.want, c.env)
			}
		})
	}
	// The same checks apply to config.json, and the error names the file key.
	clearConfigEnv(t)
	t.Setenv("SSHTRUST_CA_URL", "https://ca.example")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(`{"host_pattern":"a\nb"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(dir); err == nil || !strings.Contains(err.Error(), "host_pattern trong config.json") {
		t.Fatalf("%v", err)
	}
	// Nothing is used before it is validated: the command fails with exit 2.
	t.Setenv("SSHTRUST_HOME", dir)
	var out, errw bytes.Buffer
	if code := run(context.Background(), []string{"status"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "host_pattern") {
		t.Fatalf("code=%d err=%q", code, errw.String())
	}
}

func TestLoadConfigAcceptsHTTPIssuerAndWarnsOnce(t *testing.T) {
	// Dev stacks (README: http://keycloak:8080) keep working: explicit values are
	// only warned about, never blocked.
	clearConfigEnv(t)
	t.Setenv("SSHTRUST_CA_URL", "http://localhost:8443")
	t.Setenv("SSHTRUST_ISSUER", "http://keycloak:8080/realms/sshtrust")
	cfg, err := loadConfig(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a, _, errw := discoApp(t, cfg)
	for i := 0; i < 2; i++ {
		if err := a.ensureConfig(context.Background(), false); err != nil {
			t.Fatal(err)
		}
	}
	if n := strings.Count(errw.String(), "http không mã hóa"); n != 1 {
		t.Fatalf("warning count %d: %q", n, errw.String())
	}
	if a.login.Issuer != "http://keycloak:8080/realms/sshtrust" {
		t.Fatalf("issuer = %q", a.login.Issuer)
	}
	// Loopback http: no warning.
	b, _, errw2 := discoApp(t, &clientConfig{CAURL: "http://localhost:8443", Issuer: "http://localhost:8180/realms/x"})
	if err := b.ensureConfig(context.Background(), false); err != nil || errw2.Len() != 0 {
		t.Fatalf("%v %q", err, errw2.String())
	}
}

func TestSaveConfigDoesNotPersistEnvOverrides(t *testing.T) {
	clearConfigEnv(t)
	dir := filepath.Join(t.TempDir(), "state")
	read := func() map[string]any {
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
	// File has an issuer; the environment overrides issuer and sets two more.
	if err := saveConfig(dir, &clientConfig{CAURL: "https://ca.example", Issuer: "https://file.example/r"}); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SSHTRUST_ISSUER", "https://env.example/r")
	t.Setenv("SSHTRUST_CLIENT_ID", "envc")
	t.Setenv("SSHTRUST_HOST_PATTERN", "*.env")
	cfg := readConfig(dir)
	if cfg.Issuer != "https://env.example/r" || cfg.ClientID != "envc" || cfg.HostPattern != "*.env" {
		t.Fatalf("env must win at run time: %+v", cfg)
	}
	cfg.DeviceID, cfg.KeyProtection = "dev-1", "software" // what enroll records
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	m := read()
	if m["issuer"] != "https://file.example/r" || m["device_id"] != "dev-1" || m["ca_url"] != "https://ca.example" {
		t.Fatalf("config.json = %v", m)
	}
	for _, k := range []string{"client_id", "host_pattern"} {
		if _, ok := m[k]; ok {
			t.Errorf("env value of %s persisted: %v", k, m)
		}
	}
	// Values that are in the file stay when no env is set.
	t.Setenv("SSHTRUST_ISSUER", "")
	t.Setenv("SSHTRUST_CLIENT_ID", "")
	t.Setenv("SSHTRUST_HOST_PATTERN", "")
	cfg = readConfig(dir)
	cfg.ClientID = "from-file"
	if err := saveConfig(dir, cfg); err != nil {
		t.Fatal(err)
	}
	if m := read(); m["client_id"] != "from-file" || m["issuer"] != "https://file.example/r" {
		t.Fatalf("config.json = %v", m)
	}
}

// ---- token bound to the issuer (M1) ----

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

// A token from an older version (no recorded issuer) is not sent to an issuer
// the CA published, but is to one the user configured.
func TestLegacyTokenProvenanceFollowsConfig(t *testing.T) {
	issuer, hits := countingServer(t)
	ca, _ := discoCA(t, 200, `{"issuer":"`+issuer.URL+`","client_id":"sshtrust-client"}`)
	a, dir, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	a.login.Store = agent.FileTokenStore{Dir: dir}
	legacy := `{"access_token":"a","token_type":"Bearer","refresh_token":"r","expiry":"2000-01-01T00:00:00Z"}`
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "token.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.token(context.Background()); !errors.Is(err, agent.ErrLoginRequired) || !strings.Contains(err.Error(), "chưa ghi nhận issuer") {
		t.Fatalf("%v", err)
	}
	if hits.Load() != 0 || !a.login.IssuerFromCA || a.login.ClientIDFallback {
		t.Fatalf("hits=%d IssuerFromCA=%v ClientIDFallback=%v", hits.Load(), a.login.IssuerFromCA, a.login.ClientIDFallback)
	}
	// Explicit issuer: provenance flags say "user configured".
	b, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL, Issuer: "https://mine.example/r"})
	if err := b.ensureConfig(context.Background(), false); err != nil || b.login.IssuerFromCA {
		t.Fatalf("%v IssuerFromCA=%v", err, b.login.IssuerFromCA)
	}
}

// ---- known_hosts gets the resolved pattern, not the explicit-only field ----

func TestSSHWritesResolvedHostPatternToKnownHosts(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	// Nothing explicit: the CA's pattern applies.
	e.a.cfg.HostPattern = ""
	e.a.disc, e.a.discDone = &agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: "*.prod.evg.internal,localhost"}, true
	e.a.apply()
	if code := e.exec("ssh", "ubuntu@sshd-1", "--print"); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	b, err := os.ReadFile(filepath.Join(e.a.dir, "known_hosts"))
	if err != nil || !strings.HasPrefix(string(b), "@cert-authority *.prod.evg.internal,localhost ecdsa-sha2-") {
		t.Fatalf("known_hosts = %q %v", b, err)
	}
}
