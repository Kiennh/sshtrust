package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const goodDiscovery = `{"issuer":"https://sso.example/realms/x","client_id":"sshtrust-client","host_pattern":"*.prod.evg.internal,localhost"}`

// discoveryCA serves /v1/client-config with a canned status/body and counts hits.
func discoveryCA(t *testing.T, status int, body string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path != "/v1/client-config" || r.Method != http.MethodGet || r.Header.Get("Authorization") != "" {
			t.Errorf("unexpected request %s %s auth=%q", r.Method, r.URL.Path, r.Header.Get("Authorization"))
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(ts.Close)
	return ts, &hits
}

func TestFetchClientConfigOK(t *testing.T) {
	ts, _ := discoveryCA(t, 200, goodDiscovery)
	d, err := FetchClientConfig(context.Background(), ts.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	if d.Issuer != "https://sso.example/realms/x" || d.ClientID != "sshtrust-client" || d.HostPattern != "*.prod.evg.internal,localhost" {
		t.Fatalf("%+v", d)
	}
}

func TestFetchClientConfigHostPatternAbsent(t *testing.T) {
	ts, _ := discoveryCA(t, 200, `{"issuer":"https://sso.example/r","client_id":"c"}`)
	d, err := FetchClientConfig(context.Background(), ts.URL+"/", nil)
	if err != nil || d.HostPattern != "" {
		t.Fatalf("%+v %v", d, err)
	}
}

func TestFetchClientConfigRefusesPlainHTTP(t *testing.T) {
	for _, u := range []string{"http://ca.example.com", "http://10.0.0.1:8443", "ftp://ca.example.com", "ca.example.com", "https://user:pw@ca.example.com", ""} {
		_, err := FetchClientConfig(context.Background(), u, nil)
		if err == nil {
			t.Errorf("%q must be refused", u)
		}
	}
	for _, u := range []string{"http://localhost:1", "http://127.0.0.1:1", "http://[::1]:1"} {
		// loopback http is allowed: the error must be a connection error, not a refusal.
		_, err := FetchClientConfig(context.Background(), u, nil)
		if err == nil || strings.Contains(err.Error(), "https") {
			t.Errorf("%q: %v", u, err)
		}
	}
}

func TestFetchClientConfigRefusesCrossHostRedirect(t *testing.T) {
	evil, evilHits := discoveryCA(t, 200, `{"issuer":"https://evil.example/r","client_id":"c"}`)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	_, err := FetchClientConfig(context.Background(), redir.URL, nil)
	if err == nil || !strings.Contains(err.Error(), "chuyển hướng") {
		t.Fatalf("err = %v", err)
	}
	if evilHits.Load() != 0 {
		t.Fatal("the redirect target was contacted")
	}
}

func TestFetchClientConfigFollowsSameHostRedirect(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/client-config", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/v2/cc", http.StatusFound)
	})
	mux.HandleFunc("/v2/cc", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(goodDiscovery)) })
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	if _, err := FetchClientConfig(context.Background(), ts.URL, nil); err != nil {
		t.Fatal(err)
	}
}

func TestFetchClientConfigRejectsBadPayload(t *testing.T) {
	cases := map[string]string{
		"issuer rác":          `{"issuer":"not a url","client_id":"c"}`,
		"issuer rỗng":         `{"issuer":"","client_id":"c"}`,
		"issuer scheme lạ":    `{"issuer":"javascript:alert(1)","client_id":"c"}`,
		"issuer có userinfo":  `{"issuer":"https://a:b@sso.example/r","client_id":"c"}`,
		"issuer có fragment":  `{"issuer":"https://sso.example/r#x","client_id":"c"}`,
		"client_id lạ":        `{"issuer":"https://sso.example/r","client_id":"a b;rm"}`,
		"client_id rỗng":      `{"issuer":"https://sso.example/r"}`,
		"client_id quá dài":   `{"issuer":"https://sso.example/r","client_id":"` + strings.Repeat("a", 129) + `"}`,
		"client_id bắt đầu .": `{"issuer":"https://sso.example/r","client_id":".abc"}`,
		"client_id bắt đầu -": `{"issuer":"https://sso.example/r","client_id":"-abc"}`,
		"issuer http từ xa":   `{"issuer":"http://keycloak.corp.example/r","client_id":"c"}`,
		"issuer http IP":      `{"issuer":"http://10.0.0.1:8080/r","client_id":"c"}`,
		"host_pattern CR":     `{"issuer":"https://sso.example/r","client_id":"c","host_pattern":"a\rb"}`,
		"host_pattern NUL":    `{"issuer":"https://sso.example/r","client_id":"c","host_pattern":"a\u0000b"}`,
		"host_pattern khoảng": `{"issuer":"https://sso.example/r","client_id":"c","host_pattern":"*.evg ssh-rsa AAAA"}`,
		"host_pattern xuống":  `{"issuer":"https://sso.example/r","client_id":"c","host_pattern":"a\nb"}`,
		"host_pattern dài":    `{"issuer":"https://sso.example/r","client_id":"c","host_pattern":"` + strings.Repeat("a", 1025) + `"}`,
		"không phải JSON":     `<html>`,
		"quá lớn":             `{"issuer":"https://sso.example/r","client_id":"c","x":"` + strings.Repeat("a", 70<<10) + `"}`,
	}
	for name, body := range cases {
		ts, _ := discoveryCA(t, 200, body)
		if d, err := FetchClientConfig(context.Background(), ts.URL, nil); err == nil {
			t.Errorf("%s: accepted %+v", name, d)
		}
	}
}

func TestFetchClientConfigStatuses(t *testing.T) {
	ts, _ := discoveryCA(t, 404, `{"error":"not found"}`)
	if _, err := FetchClientConfig(context.Background(), ts.URL, nil); !errors.Is(err, ErrDiscoveryUnsupported) {
		t.Fatalf("404: %v", err)
	}
	ts, _ = discoveryCA(t, 500, `boom`)
	if _, err := FetchClientConfig(context.Background(), ts.URL, nil); err == nil || errors.Is(err, ErrDiscoveryUnsupported) {
		t.Fatalf("500: %v", err)
	}
}

func TestDiscovererCache(t *testing.T) {
	dir := t.TempDir()
	ts, hits := discoveryCA(t, 200, goodDiscovery)
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	var warns []string
	d := &Discoverer{Dir: dir, CAURL: ts.URL, Now: func() time.Time { return now }, Warn: func(m string) { warns = append(warns, m) }}
	ctx := context.Background()

	if _, err := d.Get(ctx, false); err != nil || hits.Load() != 1 {
		t.Fatalf("first: %v hits=%d", err, hits.Load())
	}
	if runtime.GOOS != "windows" {
		st, err := os.Stat(filepath.Join(dir, "discovery.json"))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("cache file: %v %v", st, err)
		}
	}
	// Fresh cache: no new request.
	now = now.Add(11 * time.Hour)
	got, err := d.Get(ctx, false)
	if err != nil || hits.Load() != 1 || got.Issuer == "" {
		t.Fatalf("fresh: %v hits=%d", err, hits.Load())
	}
	// force (login) ignores the TTL.
	if _, err := d.Get(ctx, true); err != nil || hits.Load() != 2 {
		t.Fatalf("force: %v hits=%d", err, hits.Load())
	}
	// Expired: asked again.
	now = now.Add(13 * time.Hour)
	if _, err := d.Get(ctx, false); err != nil || hits.Load() != 3 {
		t.Fatalf("expired: %v hits=%d", err, hits.Load())
	}
	// Expired and the CA is down: the stale cache is used with a warning.
	now = now.Add(13 * time.Hour)
	ts.Close()
	got, err = d.Get(ctx, false)
	if err != nil || got.Issuer != "https://sso.example/realms/x" || len(warns) != 1 {
		t.Fatalf("stale: %+v %v warns=%v", got, err, warns)
	}
	// Another ca_url never reuses the cache (and with no CA reachable it fails).
	other := &Discoverer{Dir: dir, CAURL: "http://127.0.0.1:1", Now: d.Now}
	if _, err := other.Get(ctx, false); err == nil {
		t.Fatal("cache of another ca_url was used")
	}
	if other.Cached() != nil {
		t.Fatal("Cached() must be scoped to ca_url")
	}
}

func TestDiscovererNoCacheAndCAError(t *testing.T) {
	ts, _ := discoveryCA(t, 404, "")
	d := &Discoverer{Dir: t.TempDir(), CAURL: ts.URL}
	if _, err := d.Get(context.Background(), false); !errors.Is(err, ErrDiscoveryUnsupported) {
		t.Fatalf("%v", err)
	}
	if _, err := os.Stat(filepath.Join(d.Dir, "discovery.json")); err == nil {
		t.Fatal("failure must not write a cache")
	}
}

func TestDiscovererRefusesInsecureURLEvenWithCache(t *testing.T) {
	dir := t.TempDir()
	// A hand-made cache for a plain-http non-loopback ca_url must not be trusted.
	if err := SaveDiscoveryCache(dir, &DiscoveryCache{CAURL: "http://ca.example.com", FetchedAt: time.Now(),
		ClientDiscovery: ClientDiscovery{Issuer: "https://evil.example/r", ClientID: "c"}}); err != nil {
		t.Fatal(err)
	}
	d := &Discoverer{Dir: dir, CAURL: "http://ca.example.com"}
	if _, err := d.Get(context.Background(), false); err == nil {
		t.Fatal("insecure ca_url accepted")
	}
}

func TestDiscoveryCacheRejectsInvalidFile(t *testing.T) {
	dir := t.TempDir()
	bad := `{"ca_url":"https://ca","fetched_at":"2026-01-01T00:00:00Z","issuer":"zzz","client_id":"c"}`
	if err := os.WriteFile(filepath.Join(dir, "discovery.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDiscoveryCache(dir, "https://ca"); !errors.Is(err, ErrNoCache) {
		t.Fatalf("%v", err)
	}
}

func TestClientIDPatternMatchesCA(t *testing.T) {
	// Same pattern as keycloakadmin.ClientIDPattern.
	ok := []string{"a", "sshtrust-client", "A.b_c-9", "0abc", strings.Repeat("a", 128)}
	bad := []string{"", ".a", "-a", "_a", "a b", "a/b", "a;b", "é", "a\n", strings.Repeat("a", 129)}
	for _, s := range ok {
		if err := ValidateClientID(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := ValidateClientID(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestIssuerTransportRule(t *testing.T) {
	secure := []string{"https://sso.example/realms/x", "http://localhost:8180/realms/x", "http://127.0.0.1:8180/realms/x", "http://[::1]:8180/realms/x"}
	insecure := []string{"http://keycloak:8080/realms/x", "http://sso.example/realms/x", "http://10.0.0.1/r"}
	for _, s := range secure {
		d := ClientDiscovery{Issuer: s, ClientID: "c"}
		if IssuerIsInsecure(s) || d.Validate() != nil {
			t.Errorf("%q must be accepted", s)
		}
	}
	for _, s := range insecure {
		d := ClientDiscovery{Issuer: s, ClientID: "c"}
		// Strict for the CA's answer and the cache ...
		if !IssuerIsInsecure(s) || d.Validate() == nil {
			t.Errorf("%q must be refused from the CA", s)
		}
		// ... but structurally fine as an explicit value (caller only warns).
		if err := ValidateIssuer(s); err != nil {
			t.Errorf("%q explicit: %v", s, err)
		}
	}
	for _, s := range []string{"", "ftp://x", "https://u:p@x", "https://x?a=b", "https://x#f", "https://x/a b", "https://x/\n"} {
		if ValidateIssuer(s) == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestCacheWithInsecureIssuerIsIgnored(t *testing.T) {
	dir := t.TempDir()
	bad := `{"ca_url":"https://ca","fetched_at":"2026-01-01T00:00:00Z","issuer":"http://keycloak:8080/r","client_id":"c"}`
	if err := os.WriteFile(filepath.Join(dir, "discovery.json"), []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDiscoveryCache(dir, "https://ca"); !errors.Is(err, ErrNoCache) {
		t.Fatalf("%v", err)
	}
}

func TestHostPatternValidation(t *testing.T) {
	for _, s := range []string{"*", "*.evg.internal,localhost", "!*.dev.evg.internal,*.evg.internal", "[::1]:2222"} {
		if err := ValidateHostPattern(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for s, want := range map[string]string{
		"a\nb":               "xuống dòng",
		"a\r\nb":             "xuống dòng",
		"a\tb":               "điều khiển",
		"a\x00b":             "điều khiển",
		"*.evg ssh-rsa AAAA": "khoảng trắng",
		"máy":                "ASCII",
		"":                   "độ dài",
	} {
		if err := ValidateHostPattern(s); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v (want %q)", s, err, want)
		}
	}
}

func TestWriteKnownHostsRefusesInjection(t *testing.T) {
	dir := t.TempDir()
	for _, c := range []struct{ pat, ca string }{
		{"*\n@cert-authority * ecdsa-sha2-nistp256 EVIL", "ecdsa-sha2-nistp256 AAAA"},
		{"*", "ecdsa-sha2-nistp256 AAAA\n@cert-authority * ecdsa-sha2-nistp256 EVIL"},
		{"", "ecdsa-sha2-nistp256 AAAA"},
	} {
		if p, err := WriteKnownHosts(dir, c.pat, c.ca); err == nil || p != "" {
			t.Errorf("%q / %q accepted", c.pat, c.ca)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "known_hosts")); err == nil {
		t.Error("known_hosts written for refused input")
	}
	// A trailing newline of the key (authorized_keys form) is normal.
	p, err := WriteKnownHosts(dir, "*", "ecdsa-sha2-nistp256 AAAA\n")
	b, _ := os.ReadFile(p)
	if err != nil || string(b) != "@cert-authority *,[*]:* ecdsa-sha2-nistp256 AAAA\n" {
		t.Fatalf("%q %v", b, err)
	}
}

// ---- stale cache policy (L4) ----

type staleCase struct {
	name       string
	handler    http.HandlerFunc // nil: CA unreachable (connection refused)
	force      bool
	age        time.Duration
	wantCache  bool
	wantInErr  string
	wantInWarn string
}

func TestDiscovererStaleCachePolicy(t *testing.T) {
	status := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(code); _, _ = w.Write([]byte(body)) }
	}
	day := 24 * time.Hour
	cases := []staleCase{
		{name: "mạng lỗi, trong hạn", age: 2 * day, wantCache: true, wantInWarn: "dùng bản đã lưu"},
		{name: "mạng lỗi, quá 7 ngày", age: 8 * day, wantInErr: "quá cũ"},
		{name: "mạng lỗi đúng 7 ngày", age: 7*day - time.Hour, wantCache: true},
		{name: "5xx, trong hạn", handler: status(503, "x"), age: 2 * day, wantCache: true, wantInWarn: "503"},
		{name: "5xx, quá 7 ngày", handler: status(503, "x"), age: 8 * day, wantInErr: "quá cũ"},
		{name: "404 CA cũ không dùng cache", handler: status(404, ""), age: 2 * day, wantInErr: "CA cũ"},
		{name: "403 không dùng cache", handler: status(403, ""), age: 2 * day, wantInErr: "403"},
		{name: "payload bị từ chối", handler: status(200, `{"issuer":"javascript:x","client_id":"c"}`), age: 2 * day, wantInErr: "issuer"},
		{name: "không phải JSON", handler: status(200, `<html>`), age: 2 * day, wantInErr: "JSON"},
		{name: "issuer http bị từ chối", handler: status(200, `{"issuer":"http://keycloak:8080/r","client_id":"c"}`), age: 2 * day, wantInErr: "https"},
		{name: "login: mạng lỗi trong hạn", force: true, age: 2 * day, wantCache: true, wantInWarn: "dùng bản đã lưu"},
		{name: "login: mạng lỗi quá hạn", force: true, age: 8 * day, wantInErr: "quá cũ"},
		{name: "login: 5xx không dùng cache", handler: status(500, ""), force: true, age: 2 * day, wantInErr: "`login`"},
		{name: "login: 404", handler: status(404, ""), force: true, age: 2 * day, wantInErr: "CA cũ"},
		{name: "cache từ tương lai", age: -2 * time.Hour, wantInErr: "quá cũ"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			url := "http://127.0.0.1:1" // refused
			if c.handler != nil {
				ts := httptest.NewServer(c.handler)
				t.Cleanup(ts.Close)
				url = ts.URL
			}
			now := time.Date(2026, 6, 10, 12, 0, 0, 0, time.UTC)
			if err := SaveDiscoveryCache(dir, &DiscoveryCache{CAURL: url, FetchedAt: now.Add(-c.age),
				ClientDiscovery: ClientDiscovery{Issuer: "https://old.example/r", ClientID: "oldc"}}); err != nil {
				t.Fatal(err)
			}
			var warns []string
			d := &Discoverer{Dir: dir, CAURL: url, Now: func() time.Time { return now }, Warn: func(m string) { warns = append(warns, m) }}
			got, err := d.Get(context.Background(), c.force)
			if c.wantCache {
				if err != nil || got.Issuer != "https://old.example/r" || len(warns) != 1 || !strings.Contains(warns[0], c.wantInWarn) {
					t.Fatalf("want stale cache: %+v err=%v warns=%v", got, err, warns)
				}
				return
			}
			if err == nil || got != nil || len(warns) != 0 || !strings.Contains(err.Error(), c.wantInErr) {
				t.Fatalf("want error with %q: got=%+v err=%v warns=%v", c.wantInErr, got, err, warns)
			}
		})
	}
}

func TestDiscovererStaleCacheNotUsedAfterRefusedRedirect(t *testing.T) {
	evil, _ := discoveryCA(t, 200, `{"issuer":"https://evil.example/r","client_id":"c"}`)
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(redir.Close)
	dir := t.TempDir()
	now := time.Now()
	_ = SaveDiscoveryCache(dir, &DiscoveryCache{CAURL: redir.URL, FetchedAt: now.Add(-48 * time.Hour),
		ClientDiscovery: ClientDiscovery{Issuer: "https://old.example/r", ClientID: "c"}})
	d := &Discoverer{Dir: dir, CAURL: redir.URL, Now: func() time.Time { return now }}
	if got, err := d.Get(context.Background(), false); err == nil {
		t.Fatalf("stale cache used after a refused redirect: %+v", got)
	}
}

func TestDiscovererWarnsWhenIssuerChanges(t *testing.T) {
	dir := t.TempDir()
	ts, _ := discoveryCA(t, 200, `{"issuer":"https://new.example/r","client_id":"c"}`)
	now := time.Now()
	_ = SaveDiscoveryCache(dir, &DiscoveryCache{CAURL: ts.URL, FetchedAt: now.Add(-48 * time.Hour),
		ClientDiscovery: ClientDiscovery{Issuer: "https://old.example/r", ClientID: "c"}})
	var warns []string
	d := &Discoverer{Dir: dir, CAURL: ts.URL, Now: func() time.Time { return now }, Warn: func(m string) { warns = append(warns, m) }}
	got, err := d.Get(context.Background(), false)
	if err != nil || got.Issuer != "https://new.example/r" || len(warns) != 1 ||
		!strings.Contains(warns[0], "đổi issuer từ https://old.example/r sang https://new.example/r") {
		t.Fatalf("%+v %v %v", got, err, warns)
	}
	// Same issuer again: silent.
	warns = nil
	if _, err := d.Get(context.Background(), true); err != nil || len(warns) != 0 {
		t.Fatalf("%v %v", err, warns)
	}
}
