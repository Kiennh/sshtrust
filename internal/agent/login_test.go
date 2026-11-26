package agent

import (
	"context"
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
