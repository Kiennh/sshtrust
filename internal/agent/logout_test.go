package agent

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

func logoutCtx(t *testing.T) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	t.Cleanup(cancel)
	return ctx
}

func loggedIn(t *testing.T, l *Login, idToken string) {
	t.Helper()
	tok := &oauth2.Token{AccessToken: "access-1", RefreshToken: "refresh-1", Expiry: time.Now().Add(time.Hour)}
	if err := l.Save(withIDToken(tok, idToken)); err != nil {
		t.Fatal(err)
	}
}

func mustGone(t *testing.T, l *Login) {
	t.Helper()
	if _, err := l.store().Load(); err != ErrNoToken {
		t.Fatalf("local token must be gone, got %v", err)
	}
}

func TestLogoutRevokesAndEndsSession(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	var opened []string
	l.OpenURL = func(u string) { opened = append(opened, u) }
	loggedIn(t, l, "id-token-1")

	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	calls := f.revokeCalls
	f.mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("revocation called %d times, want 1", len(calls))
	}
	if g := calls[0]; g.Get("client_id") != "sshtrust-client" || g.Get("token") != "refresh-1" ||
		g.Get("token_type_hint") != "refresh_token" || g.Get("client_secret") != "" {
		t.Errorf("revocation form = %v", g)
	}
	if len(opened) != 1 {
		t.Fatalf("browser opened %d times, want 1", len(opened))
	}
	u, err := url.Parse(opened[0])
	if err != nil || !strings.HasPrefix(opened[0], f.URL+"/logout?") {
		t.Fatalf("end_session URL = %q (%v)", opened[0], err)
	}
	if q := u.Query(); q.Get("client_id") != "sshtrust-client" || q.Get("id_token_hint") != "id-token-1" {
		t.Errorf("end_session query = %v", q)
	}
	if !strings.Contains(out.String(), "Đã đăng xuất cả Keycloak") || strings.Contains(out.String(), "cảnh báo") {
		t.Errorf("output = %q", out)
	}
	if strings.Contains(out.String(), "id-token-1") || strings.Contains(out.String(), "refresh-1") {
		t.Errorf("tokens leaked in output: %q", out)
	}
	mustGone(t, l)
}

func TestLogoutOldTokenWithoutIDToken(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	var opened []string
	l.OpenURL = func(u string) { opened = append(opened, u) }
	// The CA's answer is confirmed as the one the old token came from.
	l.AdoptLegacy = true
	// Token stored by an older version: plain oauth2.Token JSON.
	old := `{"access_token":"a","token_type":"Bearer","refresh_token":"refresh-1","expiry":"2999-01-01T00:00:00Z"}`
	if err := os.WriteFile(filepath.Join(l.Dir, "token.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	if len(opened) != 1 {
		t.Fatalf("browser must still open, opened %d", len(opened))
	}
	u, _ := url.Parse(opened[0])
	if u.Query().Get("client_id") != "sshtrust-client" || u.Query().Has("id_token_hint") {
		t.Errorf("fallback URL = %q", opened[0])
	}
	mustGone(t, l)
}

func TestLogoutServerErrorsOnlyWarn(t *testing.T) {
	f := newFakeOIDC(t)
	f.revokeStatus = 500
	l, out := newLogin(t, f)
	opened := 0
	l.OpenURL = func(string) { opened++ }
	loggedIn(t, l, "id-token-1")
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "không thu hồi được refresh token") || opened != 1 {
		t.Errorf("revoke failure: opened=%d out=%q", opened, out)
	}
	mustGone(t, l)

	// Discovery unreachable: warning in Vietnamese, no browser, token gone.
	f.Close()
	loggedIn(t, l, "id-token-1")
	out.Reset()
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatalf("network failure must not fail logout: %v", err)
	}
	if !strings.Contains(out.String(), "không kết thúc được phiên Keycloak") ||
		!strings.Contains(out.String(), "có thể không hỏi mật khẩu") || opened != 1 {
		t.Errorf("discovery failure: opened=%d out=%q", opened, out)
	}
	mustGone(t, l)
}

func TestLogoutNoEndSessionEndpoint(t *testing.T) {
	f := newFakeOIDC(t)
	f.noLogoutMeta = true
	l, out := newLogin(t, f)
	l.OpenURL = func(string) { t.Error("must not open browser without end_session_endpoint") }
	loggedIn(t, l, "id-token-1")
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "end_session_endpoint") {
		t.Errorf("out = %q", out)
	}
	mustGone(t, l)
}

func TestLogoutLocalOnly(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	l.OpenURL = func(string) { t.Error("--local must not open the browser") }
	loggedIn(t, l, "id-token-1")
	if err := l.Logout(logoutCtx(t), true); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	n := len(f.revokeCalls)
	f.mu.Unlock()
	if n != 0 || out.Len() != 0 {
		t.Errorf("--local contacted Keycloak: revokes=%d out=%q", n, out)
	}
	mustGone(t, l)
}

func TestLogoutIdempotent(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	l.OpenURL = func(string) { t.Error("logout while logged out must not open the browser") }
	for i := 0; i < 2; i++ {
		if err := l.Logout(logoutCtx(t), false); err != nil {
			t.Fatalf("logout when logged out: %v", err)
		}
	}
	f.mu.Lock()
	n := len(f.revokeCalls)
	f.mu.Unlock()
	if n != 0 || out.Len() != 0 {
		t.Errorf("contacted Keycloak while logged out: revokes=%d out=%q", n, out)
	}
}

// The id_token must survive Save/Load (Browser/Device/refresh), otherwise
// logout cannot skip Keycloak's confirmation page.
func TestIDTokenPersistedAndKeptOnRefresh(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	ctx := logoutCtx(t)

	l.OpenURL = func(authURL string) {
		go func() {
			// Follow the authorize redirect to the loopback callback.
			if resp, err := http.Get(authURL); err == nil {
				resp.Body.Close()
			}
		}()
	}
	tok, err := l.Browser(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if idTokenOf(tok) != "id-token-1" {
		t.Fatalf("login token lacks id_token: %v", tok.Extra("id_token"))
	}
	if err := l.Save(tok); err != nil {
		t.Fatal(err)
	}
	if got, _ := l.store().Load(); idTokenOf(got) != "id-token-1" {
		t.Fatalf("id_token lost on reload: %q", idTokenOf(got))
	}

	// Expired access token: refresh response has no id_token; keep the old.
	loggedIn(t, l, "id-token-1")
	stale, _ := l.store().Load()
	stale.Expiry = time.Now().Add(-time.Minute)
	if err := l.Save(stale); err != nil {
		t.Fatal(err)
	}
	if got, err := l.Token(ctx); err != nil || got != "access-refreshed" {
		t.Fatalf("refresh: %q %v", got, err)
	}
	if got, _ := l.store().Load(); idTokenOf(got) != "id-token-1" || got.AccessToken != "access-refreshed" {
		t.Fatalf("after refresh: access=%q id_token=%q", got.AccessToken, idTokenOf(got))
	}
}

func TestFileTokenStoreIDTokenRoundTrip(t *testing.T) {
	s := FileTokenStore{Dir: t.TempDir()}
	if err := s.Save(withIDToken(testToken(), "idt")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if err != nil || got.RefreshToken != "r" || idTokenOf(got) != "idt" {
		t.Fatalf("round trip: %+v %v", got, err)
	}
	if st, _ := os.Stat(s.path()); st.Mode().Perm() != 0o600 {
		t.Errorf("perm = %v", st.Mode().Perm())
	}
}

// Keycloak endpoints from discovery: https, or http on loopback only (the
// refresh token and id_token_hint must not travel unencrypted).
func TestKeycloakEndpointTransport(t *testing.T) {
	for _, ep := range []string{"https://sso.example/realms/x/logout", "http://localhost:8180/logout", "http://127.0.0.1:8180/logout", "http://[::1]:8180/logout"} {
		if _, err := checkKeycloakEndpoint("end_session_endpoint", ep); err != nil {
			t.Errorf("%q must be accepted: %v", ep, err)
		}
	}
	for _, ep := range []string{"http://sso.example/logout", "http://10.0.0.1/revoke", "ftp://sso.example/x", "sso.example/logout", "https:///x", ""} {
		if _, err := checkKeycloakEndpoint("revocation_endpoint", ep); err == nil {
			t.Errorf("%q must be refused", ep)
		}
	}
	if _, err := endSessionURL("http://sso.example/logout", "c", "id"); err == nil {
		t.Error("end_session over plain http to a remote host must be refused")
	}
	if u, err := endSessionURL("https://sso.example/logout", "c", "id"); err != nil || !strings.HasPrefix(u, "https://sso.example/logout?") {
		t.Errorf("https end session: %q %v", u, err)
	}
}

// The refresh token is never sent to a non-loopback http endpoint: revoke
// refuses before making any request (the address is unroutable on purpose).
func TestRevokeRefusesInsecureEndpointWithoutRequest(t *testing.T) {
	l := &Login{Dir: t.TempDir()}
	err := l.revoke(logoutCtx(t), "http://10.255.255.1/revoke", "sshtrust-client", "refresh-1")
	if err == nil || !strings.Contains(err.Error(), "không gửi token") {
		t.Fatalf("revoke over insecure http: %v", err)
	}
}
