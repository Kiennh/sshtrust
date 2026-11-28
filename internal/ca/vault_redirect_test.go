package ca

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// redirectVault answers every request with status and a Location pointing at
// another server, which must never be contacted.
func redirectVault(t *testing.T, status int) (vault *httptest.Server, hits *atomic.Int32, leaked *atomic.Bool) {
	t.Helper()
	hits, leaked = new(atomic.Int32), new(atomic.Bool)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		b, _ := io.ReadAll(r.Body)
		if r.Header.Get("X-Vault-Token") != "" || strings.Contains(string(b), testVaultToken) {
			leaked.Store(true)
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(other.Close)
	vault = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", other.URL+"/steal"+r.URL.Path+"?token="+testVaultToken+"#frag")
		w.WriteHeader(status)
	}))
	t.Cleanup(vault.Close)
	return vault, hits, leaked
}

func TestVaultDoesNotFollowRedirects(t *testing.T) {
	for _, status := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		vs, hits, leaked := redirectVault(t, status)
		calls := map[string]func(v *VaultIssuer) error{
			"sign": func(v *VaultIssuer) error {
				_, err := v.IssueUser(context.Background(), UserCertRequest{PublicKey: newSigner(t).PublicKey(),
					KeyID: "alice@dev1", Principals: []string{"alice"}, TTL: time.Hour})
				return err
			},
			"renew-self":  func(v *VaultIssuer) error { _, err := v.renewSelf(context.Background()); return err },
			"lookup-self": func(v *VaultIssuer) error { _, err := v.lookupSelf(context.Background()); return err },
			"public_key":  func(v *VaultIssuer) error { _, err := v.publicKey(context.Background(), "ssh-user"); return err },
		}
		for name, call := range calls {
			// Both a caller-provided client (tests, custom TLS) and the
			// default one must refuse to follow.
			for _, hc := range []*http.Client{vs.Client(), nil} {
				v := &VaultIssuer{Addr: vs.URL, Token: testVaultToken, UserMount: "ssh-user", UserRole: "sshtrust-user",
					HTTP: hc, Log: slog.New(slog.DiscardHandler)}
				err := call(v)
				if err == nil {
					t.Fatalf("%d %s: want error on redirect", status, name)
				}
				msg := err.Error()
				assertNoToken(t, msg)
				if !strings.Contains(msg, "redirect") || !strings.Contains(msg, "/steal/") ||
					strings.Contains(msg, "token=") || strings.Contains(msg, "frag") || !strings.Contains(msg, "ca.yaml") {
					t.Fatalf("%d %s: error %q", status, name, msg)
				}
			}
		}
		if hits.Load() != 0 || leaked.Load() {
			t.Fatalf("%d: redirect target contacted %d times (token leaked: %v)", status, hits.Load(), leaked.Load())
		}
	}
}

func TestVaultClientKeepsCallerSettings(t *testing.T) {
	hc := &http.Client{Timeout: 3 * time.Second}
	v := &VaultIssuer{HTTP: hc}
	c := v.client()
	if c == hc || c.Timeout != 3*time.Second || c.CheckRedirect == nil {
		t.Fatalf("client() must be a no-redirect copy keeping the timeout: %+v", c)
	}
	if hc.CheckRedirect != nil {
		t.Fatal("caller's client must not be mutated")
	}
	if (&VaultIssuer{}).client().Timeout != 10*time.Second {
		t.Fatal("default client must have a timeout")
	}
}

// Review W2: a 3xx that is no redirect is not described as one, and a long
// Location path is cut.
func TestRedirectErrDescriptions(t *testing.T) {
	long := "/" + strings.Repeat("a", 300)
	cases := []struct {
		name     string
		status   int
		location string
		want     []string
		notWant  []string
	}{
		{"304 without Location", http.StatusNotModified, "", []string{"HTTP 3xx bất thường (304)"}, []string{"redirect (HTTP", "tới"}},
		{"304 with Location", http.StatusNotModified, "https://evil.example/x?token=" + testVaultToken,
			[]string{"HTTP 3xx bất thường (304)"}, []string{"evil.example", "tới", "token="}},
		{"302 without Location", http.StatusFound, "", []string{"HTTP 3xx bất thường (302)"}, []string{"redirect (HTTP", "tới"}},
		{"302 unparsable Location", http.StatusFound, "http://[::1", []string{"HTTP 3xx bất thường (302)"}, []string{"redirect (HTTP", "tới"}},
		{"302 normal", http.StatusFound, "https://vault2.example:8200/v1/x?token=" + testVaultToken + "#f",
			[]string{"redirect (HTTP 302) tới https://vault2.example:8200/v1/x "}, []string{"token=", "#f", "bất thường"}},
		{"302 userinfo", http.StatusFound, "https://user:pass@vault2.example/v1/x",
			[]string{"tới https://vault2.example/v1/x "}, []string{"user", "pass"}},
		{"302 long path", http.StatusFound, "https://vault2.example" + long + "?q=1",
			[]string{"tới https://vault2.example" + long[:maxRedirectPath] + "... "}, []string{long[:maxRedirectPath+1], "q=1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequest(http.MethodGet, "https://vault.example:8200/v1/auth/token/lookup-self", nil)
			if err != nil {
				t.Fatal(err)
			}
			resp := &http.Response{StatusCode: tc.status, Header: http.Header{}}
			if tc.location != "" {
				resp.Header.Set("Location", tc.location)
			}
			got := redirectErr(req, resp)
			if got == nil {
				t.Fatal("want error")
			}
			msg := got.Error()
			assertNoToken(t, msg)
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Fatalf("error %q lacks %q", msg, w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(msg, w) {
					t.Fatalf("error %q must not contain %q", msg, w)
				}
			}
			if !strings.Contains(msg, "/v1/auth/token/lookup-self") || !strings.Contains(msg, "ca.yaml") {
				t.Fatalf("error %q lacks request path or hint", msg)
			}
		})
	}
	if redirectErr(nil, &http.Response{StatusCode: 200}) != nil || redirectErr(nil, &http.Response{StatusCode: 400}) != nil {
		t.Fatal("non-3xx must not be an error")
	}
}
