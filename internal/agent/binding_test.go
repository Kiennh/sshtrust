package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// Tokens are bound to the issuer and client_id they were obtained from. After
// the effective issuer changes nothing of the old session may reach the new
// issuer: the fake "new issuer" counts EVERY request it gets.

func savedExpired(t *testing.T, l *Login) {
	t.Helper()
	tok := withIDToken(&oauth2.Token{AccessToken: "access-1", RefreshToken: "refresh-1", Expiry: time.Now().Add(-time.Minute)}, "id-token-1")
	if err := l.Save(tok); err != nil {
		t.Fatal(err)
	}
}

func requireUntouched(t *testing.T, who string, f *fakeOIDC) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if n := f.reqs.Load(); n != 0 || len(f.tokenCalls) != 0 || len(f.revokeCalls) != 0 {
		t.Errorf("%s was contacted: %d requests, %d token calls, %d revocations", who, n, len(f.tokenCalls), len(f.revokeCalls))
	}
}

func TestTokenIssuerChangedIsNeverSentToNewIssuer(t *testing.T) {
	for name, expired := range map[string]bool{"hết hạn": true, "còn hạn": false} {
		t.Run(name, func(t *testing.T) {
			a, b := newFakeOIDC(t), newFakeOIDC(t)
			l, _ := newLogin(t, a)
			if expired {
				savedExpired(t, l)
			} else {
				loggedIn(t, l, "id-token-1")
			}
			a.reqs.Store(0)

			l.Issuer = b.URL // the effective issuer changed (new ca_url, CA moved, discovery TTL)
			_, err := l.Token(context.Background())
			if !errors.Is(err, ErrLoginRequired) {
				t.Fatalf("want login required, got %v", err)
			}
			for _, want := range []string{"issuer đổi từ " + a.URL + " sang " + b.URL, "sshtrust login"} {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("message lacks %q: %v", want, err)
				}
			}
			requireUntouched(t, "new issuer", b)
			requireUntouched(t, "old issuer", a)
			mustGone(t, l)
		})
	}
}

func TestTokenClientIDChanged(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	savedExpired(t, l)
	f.reqs.Store(0)
	l.ClientID = "other-client"
	_, err := l.Token(context.Background())
	if !errors.Is(err, ErrLoginRequired) || !strings.Contains(err.Error(), "client_id đổi từ sshtrust-client sang other-client") {
		t.Fatalf("got %v", err)
	}
	requireUntouched(t, "issuer", f)
	mustGone(t, l)
}

func TestTokenBoundToSameIssuerRefreshesAndKeepsBinding(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	savedExpired(t, l)
	got, err := l.Token(context.Background())
	if err != nil || got != "access-refreshed" {
		t.Fatalf("%q %v", got, err)
	}
	saved, _ := l.store().Load()
	if iss, cid := bindingOf(saved); iss != f.URL || cid != "sshtrust-client" || idTokenOf(saved) != "id-token-1" {
		t.Fatalf("binding after refresh: %q %q id=%q", iss, cid, idTokenOf(saved))
	}
}

func writeLegacyToken(t *testing.T, l *Login, expiry string) {
	t.Helper()
	old := `{"access_token":"access-1","token_type":"Bearer","refresh_token":"refresh-1","expiry":"` + expiry + `"}`
	if err := os.WriteFile(filepath.Join(l.Dir, "token.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A token stored before bindings existed, with an issuer the user configured:
// keeps working (no forced re-login) and the issuer is recorded on first use.
func TestLegacyTokenExplicitIssuerIsAdopted(t *testing.T) {
	for name, expiry := range map[string]string{"hết hạn": "2000-01-01T00:00:00Z", "còn hạn": "2999-01-01T00:00:00Z"} {
		t.Run(name, func(t *testing.T) {
			f := newFakeOIDC(t)
			l, _ := newLogin(t, f)
			writeLegacyToken(t, l, expiry)
			if _, err := l.Token(context.Background()); err != nil {
				t.Fatal(err)
			}
			saved, err := l.store().Load()
			if err != nil {
				t.Fatal(err)
			}
			if iss, cid := bindingOf(saved); iss != f.URL || cid != "sshtrust-client" {
				t.Fatalf("binding not recorded: %q %q", iss, cid)
			}
			// Later change of issuer is now detected.
			l.Issuer = newFakeOIDC(t).URL
			if _, err := l.Token(context.Background()); !errors.Is(err, ErrLoginRequired) {
				t.Fatalf("%v", err)
			}
		})
	}
}

// A token without a recorded issuer is not sent to an issuer the CA published:
// nothing confirms the CA's issuer issued it. It is kept (the user may set the
// issuer explicitly) but not used.
func TestLegacyTokenCAIssuerIsRefused(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.IssuerFromCA = true
	writeLegacyToken(t, l, "2000-01-01T00:00:00Z")
	_, err := l.Token(context.Background())
	if !errors.Is(err, ErrLoginRequired) || !strings.Contains(err.Error(), "chưa ghi nhận issuer") || !strings.Contains(err.Error(), "sshtrust login") {
		t.Fatalf("%v", err)
	}
	requireUntouched(t, "issuer", f)
	if _, err := l.store().Load(); err != nil {
		t.Fatalf("unconfirmed token must be kept: %v", err)
	}
	// A new login replaces it and everything works again.
	loggedIn(t, l, "")
	if got, err := l.Token(context.Background()); err != nil || got != "access-1" {
		t.Fatalf("%q %v", got, err)
	}
}

// ClientID is only the built-in default (CA unreachable): the token's own
// client_id is used and kept, not compared with the guess.
func TestClientIDFallbackUsesTokenClient(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.ClientID = "ca-client"
	savedExpired(t, l)
	l.ClientID, l.ClientIDFallback = "sshtrust-client", true
	if _, err := l.Token(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	cid := f.tokenCalls[len(f.tokenCalls)-1].Get("client_id")
	f.mu.Unlock()
	if cid != "ca-client" {
		t.Errorf("refresh used client_id %q", cid)
	}
	saved, _ := l.store().Load()
	if _, c := bindingOf(saved); c != "ca-client" {
		t.Errorf("fallback overwrote the recorded client_id: %q", c)
	}
	// Once the CA confirms another client_id, it is a real change.
	l.ClientID, l.ClientIDFallback = "other", false
	if _, err := l.Token(context.Background()); !errors.Is(err, ErrLoginRequired) {
		t.Fatalf("%v", err)
	}
}

func TestLogoutIssuerChangedSendsNothingToNewIssuer(t *testing.T) {
	a, b := newFakeOIDC(t), newFakeOIDC(t)
	l, out := newLogin(t, a)
	opened := 0
	l.OpenURL = func(string) { opened++ }
	loggedIn(t, l, "id-token-1")

	l.Issuer = b.URL
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	requireUntouched(t, "new issuer", b)
	if opened != 0 {
		t.Errorf("browser opened %d times with the old id_token_hint", opened)
	}
	if !strings.Contains(out.String(), "issuer đổi từ "+a.URL+" sang "+b.URL) || strings.Contains(out.String(), "id-token-1") || strings.Contains(out.String(), "refresh-1") {
		t.Errorf("output = %q", out)
	}
	mustGone(t, l)
}

func TestLogoutLegacyTokenCAIssuerSendsNothing(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	l.IssuerFromCA = true
	opened := 0
	l.OpenURL = func(string) { opened++ }
	writeLegacyToken(t, l, "2999-01-01T00:00:00Z")
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	requireUntouched(t, "issuer", f)
	if opened != 0 || !strings.Contains(out.String(), "chưa ghi nhận issuer") {
		t.Errorf("opened=%d out=%q", opened, out)
	}
	mustGone(t, l)
}

func TestLogoutSameIssuerStillWorksAndUsesBoundClient(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.OpenURL = func(string) {}
	loggedIn(t, l, "id-token-1")
	if err := l.Logout(logoutCtx(t), false); err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.revokeCalls) != 1 || f.revokeCalls[0].Get("client_id") != "sshtrust-client" {
		t.Fatalf("revocations: %v", f.revokeCalls)
	}
}

func TestStoredTokenBindingJSON(t *testing.T) {
	tok := withBinding(withIDToken(&oauth2.Token{AccessToken: "a", RefreshToken: "r"}, "idt"), "https://sso/r", "cid")
	b, err := marshalToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"issuer":"https://sso/r"`, `"client_id":"cid"`, `"id_token":"idt"`} {
		if !strings.Contains(string(b), want) {
			t.Errorf("%s lacks %s", b, want)
		}
	}
	back, err := unmarshalToken(b)
	if err != nil {
		t.Fatal(err)
	}
	if iss, cid := bindingOf(back); iss != "https://sso/r" || cid != "cid" || idTokenOf(back) != "idt" || back.RefreshToken != "r" {
		t.Fatalf("%+v", back)
	}
	// withIDToken keeps the binding; old JSON loads as unbound.
	if iss, _ := bindingOf(withIDToken(back, "other")); iss != "https://sso/r" {
		t.Error("withIDToken dropped the binding")
	}
	old, err := unmarshalToken([]byte(`{"access_token":"a","refresh_token":"r"}`))
	if err != nil {
		t.Fatal(err)
	}
	if iss, cid := bindingOf(old); iss != "" || cid != "" {
		t.Fatalf("legacy token must be unbound: %q %q", iss, cid)
	}
}

// Every store goes through marshalToken/unmarshalToken; the file store is the
// one available on all platforms.
func TestFileTokenStorePersistsBinding(t *testing.T) {
	s := FileTokenStore{Dir: t.TempDir()}
	if err := s.Save(withBinding(&oauth2.Token{AccessToken: "a"}, "https://sso/r", "cid")); err != nil {
		t.Fatal(err)
	}
	got, err := s.Load()
	if iss, cid := bindingOf(got); err != nil || iss != "https://sso/r" || cid != "cid" {
		t.Fatalf("%q %q %v", iss, cid, err)
	}
}
