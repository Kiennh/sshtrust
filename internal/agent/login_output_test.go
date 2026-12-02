package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// M2: the login text is printed verbatim. Translated text carries URLs with %3A
// escapes and Keycloak messages; printed as a format they turn into %!A(MISSING).
// Each printing path of the login gets a URL with %3A, %s, %d and %! in it.

// verbatimOut records what Login.Out printed, as the CLI prints it.
type verbatimOut struct {
	mu sync.Mutex
	b  strings.Builder
}

func (v *verbatimOut) add(text string) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.b.WriteString(text)
}

// printf is the Out of the CLI (cmd/sshtrust newApp): fmt.Fprintf to the output.
// Login always calls it as ("%s\n", text), so text is never a format.
func (v *verbatimOut) printf(format string, a ...any) {
	v.add(fmt.Sprintf(format, a...))
}

func (v *verbatimOut) String() string {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.b.String()
}

// requireVerbatim fails when the output shows the damage a format string does
// to a text: fmt's markers for a missing, extra or bad verb.
func requireVerbatim(t *testing.T, out string) {
	t.Helper()
	for _, bad := range []string{"%!(", "MISSING", "EXTRA", "%!A", "%!F"} {
		if strings.Contains(out, bad) {
			t.Fatalf("output was formatted, found %q in %q", bad, out)
		}
	}
}

func TestLoginBrowserURLIsPrintedVerbatim(t *testing.T) {
	f := newFakeOIDC(t)
	var out verbatimOut
	opened := make(chan string, 1)
	l := &Login{Issuer: f.URL, ClientID: "sshtrust-client", Dir: t.TempDir(), Out: out.printf,
		OpenURL: func(u string) {
			select {
			case opened <- u:
			default:
			}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := l.Browser(ctx)
		done <- err
	}()
	var authURL string
	select {
	case authURL = <-opened:
	case <-time.After(10 * time.Second):
		t.Fatal("browser was not opened")
	}
	cancel()
	<-done

	// The URL the browser gets must be the one printed, byte for byte, and it
	// must really carry the escapes the bug broke.
	if !strings.Contains(authURL, "redirect_uri=http%3A%2F%2F127.0.0.1") {
		t.Fatalf("authorization URL has no escaped loopback redirect: %q", authURL)
	}
	if !strings.Contains(out.String(), authURL) {
		t.Fatalf("printed output does not contain the URL %q:\n%s", authURL, out.String())
	}
	requireVerbatim(t, out.String())
}

func TestDeviceCodeTextIsPrintedVerbatim(t *testing.T) {
	f := newFakeOIDC(t)
	f.verificationURI = f.URL + "/activate?next=%s%d%!&lang=%3A"
	f.verificationURIComplete = f.URL + "/activate?user_code=ABCD-EFGH&next=%s%d%!%3A"
	var out verbatimOut
	seen := make(chan struct{}, 1)
	l := &Login{Issuer: f.URL, ClientID: "sshtrust-client", Dir: t.TempDir(),
		Out: func(format string, a ...any) {
			text := fmt.Sprintf(format, a...)
			out.add(text)
			if strings.Contains(text, "ABCD-EFGH") {
				select {
				case seen <- struct{}{}:
				default:
				}
			}
		}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := l.Device(ctx)
		done <- err
	}()
	select {
	case <-seen:
	case <-time.After(10 * time.Second):
		t.Fatal("device code was not printed")
	}
	cancel()
	<-done

	for _, u := range []string{f.verificationURI, f.verificationURIComplete} {
		if !strings.Contains(out.String(), u) {
			t.Fatalf("printed output does not contain %q:\n%s", u, out.String())
		}
	}
	requireVerbatim(t, out.String())
}

func TestKeycloakErrorTextIsPrintedVerbatim(t *testing.T) {
	// Discovery names another issuer: go-oidc quotes it in the error, and Logout
	// prints that error as the SSO warning.
	const odd = "/other?x=%s%d%!&y=%3A"
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL + odd,
			"authorization_endpoint": srv.URL + "/auth",
			"token_endpoint":         srv.URL + "/token",
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var out verbatimOut
	l := &Login{Issuer: srv.URL, ClientID: "sshtrust-client", Dir: t.TempDir(), Out: out.printf}
	if err := l.Save(&oauth2.Token{AccessToken: "a", RefreshToken: "r", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := l.Logout(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), odd) {
		t.Fatalf("Keycloak text not printed verbatim, want %q in:\n%s", odd, out.String())
	}
	requireVerbatim(t, out.String())
}
