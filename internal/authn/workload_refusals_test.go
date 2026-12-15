package authn_test

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
)

// Refusals of workload tokens beyond workload_test.go: algorithm confusion,
// missing exp, the sub and require_claims limits, the iat window and an
// issuer whose discovery document names another issuer.

// TestWorkloadVerifyRefusesAlgorithmConfusion: a token re-signed with HS256
// keyed by the public key (the classic RS256 -> HS256 downgrade), with alg
// spelled as none in other cases, or with a signature algorithm outside
// RS256/ES256, is refused even though its header names a trusted kid.
func TestWorkloadVerifyRefusesAlgorithmConfusion(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, ghIssuer(p))
	key := mustKey(t, trustedKeyOnce)
	claims := wlClaims(p.srv.URL)
	c, _ := json.Marshal(claims)

	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: mustPKIX(t, &key.PublicKey)})
	hsWith := func(secret []byte) string {
		h, _ := json.Marshal(map[string]any{"alg": "HS256", "typ": "JWT", "kid": "k1"})
		in := b64(h) + "." + b64(c)
		m := hmac.New(sha256.New, secret)
		m.Write([]byte(in))
		return in + "." + b64(m.Sum(nil))
	}
	cases := map[string]string{
		"HS256 keyed by the PEM public key": hsWith(pubPEM),
		"HS256 keyed by the modulus":        hsWith(key.N.Bytes()),
		"alg None":                          rawToken(t, map[string]any{"alg": "None", "typ": "JWT", "kid": "k1"}, claims, nil),
		"alg NONE":                          rawToken(t, map[string]any{"alg": "NONE", "typ": "JWT", "kid": "k1"}, claims, nil),
		"alg none with a signature": rawToken(t, map[string]any{"alg": "none", "typ": "JWT", "kid": "k1"}, claims,
			[]byte("not-empty")),
		"PS256 by the trusted key": func() string {
			h, _ := json.Marshal(map[string]any{"alg": "PS256", "typ": "JWT", "kid": "k1"})
			in := b64(h) + "." + b64(c)
			d := sha256.Sum256([]byte(in))
			sig, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, d[:], nil)
			if err != nil {
				t.Fatal(err)
			}
			return in + "." + b64(sig)
		}(),
		"ES256 header over an RSA signature": func() string {
			h, _ := json.Marshal(map[string]any{"alg": "ES384", "typ": "JWT", "kid": "k1"})
			in := b64(h) + "." + b64(c)
			d := sha256.Sum256([]byte(in))
			sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, d[:])
			if err != nil {
				t.Fatal(err)
			}
			return in + "." + b64(sig)
		}(),
	}
	for name, tok := range cases {
		t.Run(name, func(t *testing.T) {
			if id, err := v.Verify(context.Background(), tok); err == nil {
				t.Fatalf("accepted: %+v", id)
			}
		})
	}
}

func mustPKIX(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	b, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Table of claim edits that a verified signature must still not rescue.
func TestWorkloadVerifyClaimLimits(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, ghIssuer(p))
	key := mustKey(t, trustedKeyOnce)
	base := wlClaims(p.srv.URL)
	now := time.Now()
	cases := map[string]struct {
		claims map[string]any
		want   error // nil = any refusal
		accept bool
	}{
		"exp missing":                {claims: without(base, "exp")},
		"sub 513 bytes":              {claims: with(base, map[string]any{"sub": "repo:evgcorp/" + strings.Repeat("a", 500)})},
		"sub 512 bytes":              {claims: with(base, map[string]any{"sub": "repo:evgcorp/" + strings.Repeat("a", 499)}), accept: true},
		"owner case differs":         {claims: with(base, map[string]any{"repository_owner": "EvgCorp"}), want: authn.ErrClaimRequired},
		"owner with trailing space":  {claims: with(base, map[string]any{"repository_owner": "evgcorp "}), want: authn.ErrClaimRequired},
		"iat 9 min old (window 10)":  {claims: with(base, map[string]any{"iat": now.Add(-9 * time.Minute).Unix()}), accept: true},
		"iat 11 min old (window 10)": {claims: with(base, map[string]any{"iat": now.Add(-11 * time.Minute).Unix()}), want: authn.ErrTokenTooOld},
		"iat 30 s ahead (skew)":      {claims: with(base, map[string]any{"iat": now.Add(30 * time.Second).Unix()}), accept: true},
		"iat 2 min ahead":            {claims: with(base, map[string]any{"iat": now.Add(2 * time.Minute).Unix()}), want: authn.ErrTokenTooOld},
		"iat zero":                   {claims: with(base, map[string]any{"iat": 0}), want: authn.ErrTokenTooOld},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			id, err := v.Verify(context.Background(), signRS256(t, key, "k1", tc.claims))
			if tc.accept {
				if err != nil || id == nil {
					t.Fatalf("refused: %v", err)
				}
				return
			}
			if err == nil || id != nil {
				t.Fatalf("accepted: %+v", id)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
		})
	}
}

// An issuer whose discovery document names another issuer is unavailable,
// never trusted: the token is refused and nothing is recorded.
func TestWorkloadIssuerDiscoveryMismatchFailsClosed(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"issuer": "https://other.example", "jwks_uri": srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"keys": []any{jwk(&mustKey(t, trustedKeyOnce).PublicKey, "k1")}})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	v := newWLVerifier(t, authn.WorkloadIssuer{Name: "k8s", Kind: authn.IssuerKubernetes, Issuer: srv.URL, Audience: wlAudience})
	claims := with(wlClaims(srv.URL), map[string]any{"sub": "system:serviceaccount:ci:deploy"})
	tok := signRS256(t, mustKey(t, trustedKeyOnce), "k1", claims)
	if id, err := v.Verify(context.Background(), tok); !errors.Is(err, authn.ErrIssuerUnavailable) || id != nil {
		t.Fatalf("mismatched discovery: %+v %v", id, err)
	}
}
