package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// hang blocks the handler until the client gives up or the test ends.
func hang(release <-chan struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}
}

func within(t *testing.T, limit time.Duration, what string, f func()) {
	t.Helper()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(limit):
		t.Fatalf("%s did not return within %v: no HTTP timeout", what, limit)
	}
}

// R6-03: a Keycloak (or proxy) that accepts the connection and never answers
// must not hang startup.
func TestNewVerifierDiscoveryTimesOut(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(hang(release))
	t.Cleanup(func() { close(release); srv.Close() })

	var err error
	within(t, 5*time.Second, "newVerifier", func() {
		_, err = newVerifier(context.Background(), srv.URL, "sshtrust-ca", 200*time.Millisecond)
	})
	if err == nil {
		t.Fatal("discovery against a hung server must fail")
	}
}

// The production timeout is the documented 10 s and the client never follows
// redirects.
func TestOIDCClientSettings(t *testing.T) {
	if DiscoveryTimeout != 10*time.Second {
		t.Fatalf("DiscoveryTimeout = %v", DiscoveryTimeout)
	}
	c := oidcClient(DiscoveryTimeout)
	if c.Timeout != DiscoveryTimeout || c.CheckRedirect == nil {
		t.Fatalf("client = %+v", c)
	}
	if err := c.CheckRedirect(nil, nil); err != http.ErrUseLastResponse {
		t.Fatalf("CheckRedirect = %v, want ErrUseLastResponse", err)
	}
}

// Discovery works, then the JWKS endpoint hangs: Verify must fail within the
// timeout instead of hanging (tokens with an unknown kid are refused).
func TestVerifyJWKSFetchTimesOut(t *testing.T) {
	release := make(chan struct{})
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                                srv.URL,
			"jwks_uri":                              srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"authorization_endpoint":                srv.URL + "/auth",
			"token_endpoint":                        srv.URL + "/token",
		})
	})
	mux.HandleFunc("/keys", hang(release))
	srv = httptest.NewServer(mux)
	t.Cleanup(func() { close(release); srv.Close() })

	v, err := newVerifier(context.Background(), srv.URL, "sshtrust-ca", 200*time.Millisecond)
	if err != nil {
		t.Fatalf("newVerifier: %v", err)
	}
	enc := func(m map[string]any) string {
		b, _ := json.Marshal(m)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	tok := enc(map[string]any{"alg": "RS256", "kid": "never-seen"}) + "." +
		enc(map[string]any{"iss": srv.URL, "aud": "sshtrust-ca", "sub": "s", "exp": time.Now().Add(time.Minute).Unix()}) +
		"." + base64.RawURLEncoding.EncodeToString([]byte("sig"))
	within(t, 5*time.Second, "Verify", func() {
		_, err = v.Verify(context.Background(), tok)
	})
	if err == nil {
		t.Fatal("token must be refused when the JWKS cannot be fetched")
	}
}

// Redirects are not followed: the second server is never contacted.
func TestNewVerifierDoesNotFollowRedirect(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }))
	t.Cleanup(other.Close)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	if _, err := newVerifier(context.Background(), srv.URL, "sshtrust-ca", time.Second); err == nil {
		t.Fatal("discovery through a redirect must fail")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect target contacted %d times", n)
	}
}
