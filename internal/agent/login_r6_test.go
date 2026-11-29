package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// R6-02: every Keycloak call has a per-request timeout and refuses redirects,
// the token and device endpoints taken from discovery are checked before anything
// is sent to them, and a hanging Keycloak does not hang the command.

// stubIdP serves a discovery document whose token and device endpoints come from
// endpoints (given the server's base URL). mux holds the handlers of the test.
func stubIdP(t *testing.T, mux *http.ServeMux, endpoints func(base string) (token, device string)) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		tok, dev := endpoints(srv.URL)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                        srv.URL,
			"authorization_endpoint":        srv.URL + "/auth",
			"token_endpoint":                tok,
			"device_authorization_endpoint": dev,
			"jwks_uri":                      srv.URL + "/jwks",
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

// loginWithExpiredToken returns a Login for issuer whose stored token must be
// refreshed on the next Token call (it has a refresh token and no time left).
func loginWithExpiredToken(t *testing.T, issuer string) *Login {
	t.Helper()
	l := &Login{Issuer: issuer, ClientID: "sshtrust-client", Dir: t.TempDir(), Out: func(string, ...any) {}}
	if err := l.Save(&oauth2.Token{AccessToken: "old", RefreshToken: "rt-1", Expiry: time.Now().Add(-time.Hour)}); err != nil {
		t.Fatal(err)
	}
	return l
}

// setKeycloakTimeout shortens the per-request timeout for one test.
func setKeycloakTimeout(t *testing.T, d time.Duration) {
	t.Helper()
	old := keycloakHTTPTimeout
	keycloakHTTPTimeout = d
	t.Cleanup(func() { keycloakHTTPTimeout = old })
}

// A token endpoint that accepts the connection and never answers must fail with
// the timeout, not wait for Ctrl-C.
func TestKeycloakRefreshTimesOutWhenTokenEndpointHangs(t *testing.T) {
	setKeycloakTimeout(t, 300*time.Millisecond)
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	srv := stubIdP(t, mux, func(base string) (string, string) { return base + "/token", base + "/device" })
	t.Cleanup(func() { close(release) }) // runs before srv.Close (LIFO)
	l := loginWithExpiredToken(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	_, err := l.Token(ctx)
	if err == nil {
		t.Fatal("Token() succeeded against a hanging token endpoint")
	}
	if !strings.Contains(err.Error(), "Client.Timeout") {
		t.Fatalf("err = %v, want the per-request timeout", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("Token() took %v with a 300ms timeout", d)
	}
}

// The device authorization request hangs: Device fails with the timeout too.
func TestKeycloakDeviceFlowTimesOutWhenDeviceEndpointHangs(t *testing.T) {
	setKeycloakTimeout(t, 300*time.Millisecond)
	release := make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("/device", func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	})
	srv := stubIdP(t, mux, func(base string) (string, string) { return base + "/token", base + "/device" })
	t.Cleanup(func() { close(release) })
	l := &Login{Issuer: srv.URL, ClientID: "sshtrust-client", Dir: t.TempDir(), Out: func(string, ...any) {}}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := l.Device(ctx); err == nil || !strings.Contains(err.Error(), "Client.Timeout") {
		t.Fatalf("err = %v, want the per-request timeout", err)
	}
	if d := time.Since(start); d > 10*time.Second {
		t.Fatalf("Device() took %v with a 300ms timeout", d)
	}
}

// A 307 from the token endpoint is not followed: the refresh form, which carries
// the refresh token, must not reach the redirect target (R6-02, as R5-04 for
// revocation).
func TestKeycloakTokenRedirectIsNotFollowed(t *testing.T) {
	var targetHits int
	var mu sync.Mutex
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		targetHits++
		mu.Unlock()
	}))
	defer target.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/steal", http.StatusTemporaryRedirect)
	})
	srv := stubIdP(t, mux, func(base string) (string, string) { return base + "/token", base + "/device" })
	l := loginWithExpiredToken(t, srv.URL)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := l.Token(ctx)
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want the 307 answer as a failure", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if targetHits != 0 {
		t.Fatalf("redirect target was contacted %d times: the refresh token was resent", targetHits)
	}
}

// hostRecorder records the host of every request that leaves the client.
type hostRecorder struct {
	mu    sync.Mutex
	hosts []string
}

func (h *hostRecorder) RoundTrip(r *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hosts = append(h.hosts, r.URL.Host)
	h.mu.Unlock()
	return http.DefaultTransport.RoundTrip(r)
}

func (h *hostRecorder) saw(host string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, x := range h.hosts {
		if x == host {
			return true
		}
	}
	return false
}

// A token endpoint on plain http outside loopback is refused before anything is
// sent to it: the refresh token would travel unencrypted.
func TestKeycloakTokenEndpointMustBeHTTPSOrLoopback(t *testing.T) {
	mux := http.NewServeMux()
	srv := stubIdP(t, mux, func(string) (string, string) {
		return "http://idp.example.com/token", "http://idp.example.com/device"
	})
	l := loginWithExpiredToken(t, srv.URL)
	rec := &hostRecorder{}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: rec})

	_, err := l.Token(ctx)
	if err == nil || !strings.Contains(err.Error(), "token_endpoint") {
		t.Fatalf("err = %v, want the token_endpoint refused", err)
	}
	if rec.saw("idp.example.com") {
		t.Fatal("a request went to the refused token endpoint")
	}
}

// The same rule for the device authorization endpoint, checked before the
// request is made.
func TestKeycloakDeviceEndpointMustBeHTTPSOrLoopback(t *testing.T) {
	mux := http.NewServeMux()
	srv := stubIdP(t, mux, func(base string) (string, string) {
		return base + "/token", "http://idp.example.com/device"
	})
	l := &Login{Issuer: srv.URL, ClientID: "sshtrust-client", Dir: t.TempDir(), Out: func(string, ...any) {}}
	rec := &hostRecorder{}
	ctx := context.WithValue(context.Background(), oauth2.HTTPClient, &http.Client{Transport: rec})

	_, err := l.Device(ctx)
	if err == nil || !strings.Contains(err.Error(), "device_authorization_endpoint") {
		t.Fatalf("err = %v, want the device_authorization_endpoint refused", err)
	}
	if rec.saw("idp.example.com") {
		t.Fatal("a request went to the refused device endpoint")
	}
}

// keycloakCtx keeps the transport of a client the caller put in ctx, adds the
// timeout and refuses redirects; the caller's client is not changed.
func TestKeycloakCtxKeepsCallerTransportAndRefusesRedirects(t *testing.T) {
	rec := &hostRecorder{}
	caller := &http.Client{Transport: rec}
	ctx := keycloakCtx(context.WithValue(context.Background(), oauth2.HTTPClient, caller))

	got := ctx.Value(oauth2.HTTPClient).(*http.Client)
	if got.Transport != rec {
		t.Fatal("the caller's transport was lost")
	}
	if got.Timeout != keycloakHTTPTimeout {
		t.Fatalf("Timeout = %v, want %v", got.Timeout, keycloakHTTPTimeout)
	}
	if got.CheckRedirect == nil {
		t.Fatal("redirects are not refused")
	}
	if caller.CheckRedirect != nil || caller.Timeout != 0 {
		t.Fatal("the caller's client was changed")
	}
}
