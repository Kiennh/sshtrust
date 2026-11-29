package agent

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// R5-04: the URL the browser opens and the form sent to the revocation endpoint
// are checked first. R5-03: the device verification URL is checked and cleaned
// before it is printed.

// A discovery document may advertise an authorization_endpoint with any scheme.
// The OS would open it (open, xdg-open, FileProtocolHandler), so it is refused
// before the browser is started.
func TestLoginBrowserRefusesAuthorizationEndpointScheme(t *testing.T) {
	for _, ep := range []string{
		"file:///etc/hosts",
		"ms-settings:privacy",
		"http://idp.example.com/auth",
		"javascript:alert(1)",
	} {
		t.Run(ep, func(t *testing.T) {
			f := newFakeOIDC(t)
			f.authEndpoint = ep
			l, _ := newLogin(t, f)
			opened := atomic.Int32{}
			l.OpenURL = func(string) { opened.Add(1) }
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := l.Browser(ctx)
			if err == nil || !strings.Contains(err.Error(), "authorization_endpoint") {
				t.Fatalf("err = %v, want the authorization_endpoint refused", err)
			}
			if n := opened.Load(); n != 0 {
				t.Fatalf("browser opened %d times for %q", n, ep)
			}
		})
	}
}

// The same rule for the device flow: the URL the user is told to open must be
// https (or loopback), and nothing of it reaches the output when refused.
func TestLoginDeviceRefusesVerificationURI(t *testing.T) {
	for _, vu := range []string{
		"ms-settings:privacy",
		"http://idp.example.com/activate",
	} {
		t.Run(vu, func(t *testing.T) {
			f := newFakeOIDC(t)
			f.verificationURI = vu
			l, out := newLogin(t, f)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := l.Device(ctx)
			if err == nil || !strings.Contains(err.Error(), "verification_uri") {
				t.Fatalf("err = %v, want the verification_uri refused", err)
			}
			if strings.Contains(out.String(), vu) {
				t.Fatalf("refused URL was printed: %q", out.String())
			}
		})
	}
}

// The revocation form carries the refresh token. A redirect (307 here) must not
// be followed: the form would be sent again to the target (R5-04).
func TestRevokeDoesNotFollowRedirect(t *testing.T) {
	var hits, formSeen atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Method == http.MethodPost {
			formSeen.Add(1)
		}
	}))
	defer target.Close()
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/revoke", http.StatusTemporaryRedirect)
	}))
	defer src.Close()

	l := &Login{ClientID: "sshtrust-client"}
	err := l.revoke(context.Background(), src.URL+"/revoke", "sshtrust-client", "refresh-secret")
	if err == nil || !strings.Contains(err.Error(), "307") {
		t.Fatalf("err = %v, want the 307 answer as a failure", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect target was contacted %d times", n)
	}
}

// A revocation endpoint that answers 2xx directly still succeeds.
func TestRevokeSucceedsWithoutRedirect(t *testing.T) {
	var form atomic.Value
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		form.Store(r.PostForm.Get("token"))
		w.WriteHeader(http.StatusOK)
	}))
	defer src.Close()
	l := &Login{ClientID: "sshtrust-client"}
	if err := l.revoke(context.Background(), src.URL+"/revoke", "sshtrust-client", "refresh-secret"); err != nil {
		t.Fatal(err)
	}
	if got, _ := form.Load().(string); got != "refresh-secret" {
		t.Fatalf("token sent = %q", got)
	}
}
