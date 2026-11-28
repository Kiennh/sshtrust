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
