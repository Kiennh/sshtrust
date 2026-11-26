package agent

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func newLogin(t *testing.T, f *fakeOIDC) (*Login, *strings.Builder) {
	t.Helper()
	out := &strings.Builder{}
	return &Login{
		Issuer: f.URL, ClientID: "sshtrust-client", Dir: t.TempDir(),
		Out: func(format string, a ...any) { out.WriteString(strings.TrimSpace(sprintf(format, a...)) + "\n") },
	}, out
}

func TestLoginBrowserPKCE(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	// Simulated browser: a stray request with a wrong state first (must not
	// abort the login), then the real authorization URL.
	l.OpenURL = func(authURL string) {
		go func() {
			u, _ := url.Parse(authURL)
			redirect, _ := url.Parse(u.Query().Get("redirect_uri"))
			redirect.RawQuery = "state=wrong&code=evil"
			if resp, err := http.Get(redirect.String()); err == nil {
				resp.Body.Close()
				if resp.StatusCode != http.StatusBadRequest {
					t.Errorf("stray callback: got %d, want 400", resp.StatusCode)
				}
			}
			resp, err := http.Get(authURL)
			if err != nil {
				t.Error(err)
				return
			}
			resp.Body.Close()
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tok, err := l.Browser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "access-1" || tok.RefreshToken != "refresh-1" {
		t.Fatalf("unexpected token %+v", tok)
	}
	if err := l.Save(tok); err != nil {
		t.Fatal(err)
	}
	got, err := l.Token(ctx)
	if err != nil || got != "access-1" {
		t.Fatalf("Token() = %q, %v", got, err)
	}
}

func TestLoginBrowserKeycloakError(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.OpenURL = func(authURL string) {
		go func() {
			u, _ := url.Parse(authURL)
			cb, _ := url.Parse(u.Query().Get("redirect_uri"))
			cb.RawQuery = url.Values{"state": {u.Query().Get("state")}, "error": {"access_denied"}}.Encode()
			if resp, err := http.Get(cb.String()); err == nil {
				resp.Body.Close()
			}
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := l.Browser(ctx); err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Fatalf("want access_denied error, got %v", err)
	}
}

// requireOfflineDenied checks that the user sees Keycloak's own error (not the
// bogus invalid_code a retry would produce) plus the Vietnamese hint, and that
// exactly one token request was made (no auth-style retry).
func requireOfflineDenied(t *testing.T, f *fakeOIDC, err error) {
	t.Helper()
	if err == nil {
		t.Fatal("want error")
	}
	msg := err.Error()
	for _, want := range []string{"not_allowed", "Offline tokens not allowed", "offline_access"} {
		if !strings.Contains(msg, want) {
			t.Errorf("error %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "invalid_code") || strings.Contains(msg, "Code not valid") {
		t.Errorf("root cause masked by retry: %q", msg)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := len(f.tokenCalls); n != 1 {
		t.Errorf("token endpoint called %d times, want 1 (no client-auth retry)", n)
	}
}

func TestLoginBrowserOfflineNotAllowed(t *testing.T) {
	f := newFakeOIDC(t)
	f.denyOffline = true
	l, _ := newLogin(t, f)
	l.OpenURL = func(authURL string) {
		go func() {
			if resp, err := http.Get(authURL); err == nil {
				resp.Body.Close()
			}
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := l.Browser(ctx)
	requireOfflineDenied(t, f, err)
	// The wrapped error keeps the structured Keycloak error.
	var re *oauth2.RetrieveError
	if !errors.As(err, &re) || re.ErrorCode != "not_allowed" {
		t.Errorf("want *oauth2.RetrieveError not_allowed, got %T %v", err, err)
	}
}

func TestLoginDeviceOfflineNotAllowed(t *testing.T) {
	f := newFakeOIDC(t)
	f.denyOffline = true
	l, _ := newLogin(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	_, err := l.Device(ctx)
	requireOfflineDenied(t, f, err)
}

func TestLoginBrowserCallbackErrorDescription(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.OpenURL = func(authURL string) {
		go func() {
			u, _ := url.Parse(authURL)
			cb, _ := url.Parse(u.Query().Get("redirect_uri"))
			cb.RawQuery = url.Values{"state": {u.Query().Get("state")}, "error": {"not_allowed"},
				"error_description": {"Offline tokens not allowed for the user or client"}}.Encode()
			if resp, err := http.Get(cb.String()); err == nil {
				resp.Body.Close()
			}
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := l.Browser(ctx)
	if err == nil || !strings.Contains(err.Error(), "Offline tokens not allowed") || !strings.Contains(err.Error(), "offline_access") {
		t.Fatalf("want description + hint, got %v", err)
	}
}

func TestExplainLoginErrorUnrelated(t *testing.T) {
	e := errors.New("keycloak: access_denied")
	if got := explainLoginError(e); got != e {
		t.Fatalf("unrelated error must pass through unchanged, got %v", got)
	}
	if explainLoginError(nil) != nil {
		t.Fatal("nil must stay nil")
	}
}

func TestLoginBrowserCancelled(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.OpenURL = func(string) {}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if _, err := l.Browser(ctx); err == nil {
		t.Fatal("want error when context is cancelled")
	}
}

func TestLoginDevice(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tok, err := l.Device(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if tok.AccessToken != "access-dev" {
		t.Fatalf("unexpected token %+v", tok)
	}
	if !strings.Contains(out.String(), "ABCD-EFGH") {
		t.Fatalf("user code not shown: %q", out.String())
	}
}

func TestTokenRefreshAndPersist(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	ctx := context.Background()

	if _, err := l.Token(ctx); err == nil || !strings.Contains(err.Error(), "sshtrust login") {
		t.Fatalf("not logged in: want hint to log in, got %v", err)
	}

	// Valid access token: no network refresh.
	l.Save(&oauth2.Token{AccessToken: "access-1", RefreshToken: "refresh-1", Expiry: time.Now().Add(time.Hour)})
	if got, err := l.Token(ctx); err != nil || got != "access-1" || f.refreshes != 0 {
		t.Fatalf("fresh token: %q %v refreshes=%d", got, err, f.refreshes)
	}

	// Expired: refreshed and the new token is persisted.
	l.Save(&oauth2.Token{AccessToken: "access-1", RefreshToken: "refresh-1", Expiry: time.Now().Add(-time.Minute)})
	got, err := l.Token(ctx)
	if err != nil || got != "access-refreshed" {
		t.Fatalf("refresh: %q %v", got, err)
	}
	saved, err := l.store().Load()
	if err != nil || saved.AccessToken != "access-refreshed" {
		t.Fatalf("refreshed token not persisted: %+v %v", saved, err)
	}

	// Refresh token revoked server side: actionable error.
	f.mu.Lock()
	f.revoked = true
	f.mu.Unlock()
	l.Save(&oauth2.Token{AccessToken: "x", RefreshToken: "refresh-1", Expiry: time.Now().Add(-time.Minute)})
	if _, err := l.Token(ctx); err == nil || !strings.Contains(err.Error(), "sshtrust login") {
		t.Fatalf("revoked: want re-login hint, got %v", err)
	}
}

func TestLogoutIdempotent(t *testing.T) {
	l := &Login{Dir: t.TempDir()}
	if err := l.Logout(); err != nil {
		t.Fatalf("logout when logged out: %v", err)
	}
	l.Save(&oauth2.Token{AccessToken: "a"})
	if err := l.Logout(); err != nil {
		t.Fatal(err)
	}
	if _, err := l.store().Load(); err != ErrNoToken {
		t.Fatalf("token still present: %v", err)
	}
}
