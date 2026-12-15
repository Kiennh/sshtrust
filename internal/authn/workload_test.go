package authn_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
)

const wlAudience = "sshtrust-ca"

var wlECKeyOnce = sync.OnceValue(func() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
})

// wlIDP is a fake OIDC provider whose JWKS can change while the test runs.
type wlIDP struct {
	srv  *httptest.Server
	mu   sync.Mutex
	keys []map[string]any
}

func ecJWK(pub *ecdsa.PublicKey, kid string) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
		"x": b64(pub.X.FillBytes(make([]byte, 32))), "y": b64(pub.Y.FillBytes(make([]byte, 32)))}
}

func newWLIDP(t *testing.T) *wlIDP {
	t.Helper()
	p := &wlIDP{}
	p.keys = []map[string]any{jwk(&mustKey(t, trustedKeyOnce).PublicKey, "k1"), ecJWK(&wlECKeyOnce().PublicKey, "e1")}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"issuer": p.srv.URL, "jwks_uri": p.srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256", "ES256"}})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		writeJSON(w, map[string]any{"keys": p.keys})
	})
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

func (p *wlIDP) publish(k map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.keys = append(p.keys, k)
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	h, _ := json.Marshal(map[string]any{"alg": "ES256", "typ": "JWT", "kid": kid})
	c, _ := json.Marshal(claims)
	in := b64(h) + "." + b64(c)
	d := sha256.Sum256([]byte(in))
	r, s, err := ecdsa.Sign(rand.Reader, key, d[:])
	if err != nil {
		t.Fatal(err)
	}
	sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return in + "." + b64(sig)
}

func wlClaims(iss string) map[string]any {
	now := time.Now()
	return map[string]any{"iss": iss, "aud": wlAudience,
		"sub": "repo:evgcorp/app:ref:refs/heads/main", "repository_owner": "evgcorp", "repository": "evgcorp/app",
		"job_workflow_ref": "evgcorp/app/.github/workflows/deploy.yml@refs/heads/main",
		"iat":              now.Unix(), "nbf": now.Unix(), "exp": now.Add(5 * time.Minute).Unix()}
}

func newWLVerifier(t *testing.T, issuers ...authn.WorkloadIssuer) *authn.WorkloadVerifier {
	t.Helper()
	v, err := authn.NewWorkloadVerifier(issuers, 10*time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func ghIssuer(p *wlIDP) authn.WorkloadIssuer {
	return authn.WorkloadIssuer{Name: "github", Kind: authn.IssuerGitHub, Issuer: p.srv.URL, Audience: wlAudience,
		RequireClaims: map[string]string{"repository_owner": "evgcorp"}}
}

func TestWorkloadVerifyAcceptsRS256AndES256(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, ghIssuer(p))
	for name, tok := range map[string]string{
		"RS256": signRS256(t, mustKey(t, trustedKeyOnce), "k1", wlClaims(p.srv.URL)),
		"ES256": signES256(t, wlECKeyOnce(), "e1", wlClaims(p.srv.URL)),
	} {
		t.Run(name, func(t *testing.T) {
			id, err := v.Verify(context.Background(), tok)
			if err != nil {
				t.Fatal(err)
			}
			repo, _ := id.StringClaim("repository")
			if id.Issuer != "github" || id.Kind != authn.IssuerGitHub || id.Subject != "repo:evgcorp/app:ref:refs/heads/main" ||
				repo != "evgcorp/app" || id.IssuedAt.IsZero() {
				t.Fatalf("identity %+v", id)
			}
			if _, ok := id.StringClaim("iat"); ok {
				t.Fatal("a numeric claim read as a string")
			}
		})
	}
}

func TestWorkloadVerifyRefusals(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, ghIssuer(p))
	rsaKey := mustKey(t, trustedKeyOnce)
	base := wlClaims(p.srv.URL)
	cases := map[string]struct {
		claims map[string]any
		want   error // nil = any error
	}{
		"iss unknown":            {with(base, map[string]any{"iss": "https://evil.example"}), authn.ErrUnknownIssuer},
		"iss missing":            {without(base, "iss"), authn.ErrUnknownIssuer},
		"iss trailing slash":     {with(base, map[string]any{"iss": p.srv.URL + "/"}), authn.ErrUnknownIssuer},
		"aud wrong":              {with(base, map[string]any{"aud": "other"}), nil},
		"aud missing":            {without(base, "aud"), nil},
		"expired":                {with(base, map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}), nil},
		"nbf in the future":      {with(base, map[string]any{"nbf": time.Now().Add(time.Hour).Unix()}), nil},
		"iat too old":            {with(base, map[string]any{"iat": time.Now().Add(-time.Hour).Unix()}), authn.ErrTokenTooOld},
		"iat missing":            {without(base, "iat"), authn.ErrTokenTooOld},
		"iat in the future":      {with(base, map[string]any{"iat": time.Now().Add(time.Hour).Unix()}), authn.ErrTokenTooOld},
		"iat not a number":       {with(base, map[string]any{"iat": "now"}), nil},
		"sub missing":            {without(base, "sub"), nil},
		"sub empty":              {with(base, map[string]any{"sub": ""}), nil},
		"sub not a string":       {with(base, map[string]any{"sub": 42}), nil},
		"foreign repository":     {with(base, map[string]any{"repository_owner": "attacker"}), authn.ErrClaimRequired},
		"require_claims missing": {without(base, "repository_owner"), authn.ErrClaimRequired},
		"require_claims array":   {with(base, map[string]any{"repository_owner": []string{"evgcorp"}}), authn.ErrClaimRequired},
		"pull_request subject":   {with(base, map[string]any{"sub": "repo:evgcorp/app:pull_request"}), authn.ErrSubjectForbidden},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			id, err := v.Verify(context.Background(), signRS256(t, rsaKey, "k1", tc.claims))
			if err == nil || id != nil {
				t.Fatalf("accepted: %+v", id)
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Fatalf("error %v, want %v", err, tc.want)
			}
		})
	}
}

func TestWorkloadVerifyRefusesBadSignaturesAndAlgorithms(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, ghIssuer(p))
	claims := wlClaims(p.srv.URL)
	good := signRS256(t, mustKey(t, trustedKeyOnce), "k1", claims)
	parts := strings.Split(good, ".")
	hs := func(alg string, h func() []byte) string {
		hdr, _ := json.Marshal(map[string]any{"alg": alg, "typ": "JWT", "kid": "k1"})
		c, _ := json.Marshal(claims)
		in := b64(hdr) + "." + b64(c)
		return in + "." + b64(h())
	}
	rs384 := func() string {
		hdr, _ := json.Marshal(map[string]any{"alg": "RS384", "typ": "JWT", "kid": "k1"})
		c, _ := json.Marshal(claims)
		in := b64(hdr) + "." + b64(c)
		d := sha512.Sum384([]byte(in))
		sig, err := rsa.SignPKCS1v15(rand.Reader, mustKey(t, trustedKeyOnce), crypto.SHA384, d[:])
		if err != nil {
			t.Fatal(err)
		}
		return in + "." + b64(sig)
	}
	cases := map[string]string{
		"alg none":               rawToken(t, map[string]any{"alg": "none", "typ": "JWT"}, claims, nil),
		"HS256":                  hs("HS256", func() []byte { m := hmac.New(sha256.New, []byte("secret")); m.Write([]byte("x")); return m.Sum(nil) }),
		"RS384 (not allowed)":    rs384(),
		"rogue key, trusted kid": signRS256(t, mustKey(t, rogueKeyOnce), "k1", claims),
		"unknown kid":            signRS256(t, mustKey(t, trustedKeyOnce), "k-unknown", claims),
		"tampered payload": func() string {
			evil, _ := json.Marshal(with(claims, map[string]any{"sub": "repo:evgcorp/app:environment:production"}))
			return parts[0] + "." + b64(evil) + "." + parts[2]
		}(),
		"truncated": good[:len(good)-10],
		"two parts": parts[0] + "." + parts[1],
		"empty":     "",
		"not a JWT": "hello",
		"oversize":  strings.Repeat("a", authn.MaxWorkloadTokenSize+1),
		"ES256 by a rogue EC key": func() string {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			return signES256(t, k, "e1", claims)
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

func TestWorkloadVerifyJWKSRotation(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, ghIssuer(p))
	ctx := context.Background()
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tok := signES256(t, k2, "e2", wlClaims(p.srv.URL))
	if _, err := v.Verify(ctx, tok); err == nil {
		t.Fatal("token with a key the issuer has not published was accepted")
	}
	p.publish(ecJWK(&k2.PublicKey, "e2")) // the issuer rotates its keys
	if _, err := v.Verify(ctx, tok); err != nil {
		t.Fatalf("token with the rotated key: %v", err)
	}
}

// Each issuer is isolated: a token is only accepted by the issuer named in its
// own iss, with that issuer's audience and signing keys.
func TestWorkloadIssuersAreIsolated(t *testing.T) {
	a, b := newWLIDP(t), newWLIDP(t)
	ia := authn.WorkloadIssuer{Name: "a", Kind: authn.IssuerKubernetes, Issuer: a.srv.URL, Audience: "aud-a"}
	ib := authn.WorkloadIssuer{Name: "b", Kind: authn.IssuerKubernetes, Issuer: b.srv.URL, Audience: "aud-b"}
	v := newWLVerifier(t, ia, ib)
	key := mustKey(t, trustedKeyOnce) // both fake issuers publish this key
	ctx := context.Background()
	c := func(iss, aud string) map[string]any { return with(wlClaims(iss), map[string]any{"aud": aud}) }

	if id, err := v.Verify(ctx, signRS256(t, key, "k1", c(a.srv.URL, "aud-a"))); err != nil || id.Issuer != "a" {
		t.Fatalf("a: %+v %v", id, err)
	}
	if id, err := v.Verify(ctx, signRS256(t, key, "k1", c(b.srv.URL, "aud-b"))); err != nil || id.Issuer != "b" {
		t.Fatalf("b: %+v %v", id, err)
	}
	// The audience of one issuer does not work on the other.
	if _, err := v.Verify(ctx, signRS256(t, key, "k1", c(a.srv.URL, "aud-b"))); err == nil {
		t.Fatal("issuer a accepted the audience of issuer b")
	}
	if _, err := v.Verify(ctx, signRS256(t, key, "k1", c(b.srv.URL, "aud-a"))); err == nil {
		t.Fatal("issuer b accepted the audience of issuer a")
	}
	// A key only issuer b publishes cannot sign for issuer a.
	kb, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	b.publish(ecJWK(&kb.PublicKey, "eb"))
	if _, err := v.Verify(ctx, signES256(t, kb, "eb", c(a.srv.URL, "aud-a"))); err == nil {
		t.Fatal("issuer a accepted a token signed with a key of issuer b")
	}
	if _, err := v.Verify(ctx, signES256(t, kb, "eb", c(b.srv.URL, "aud-b"))); err != nil {
		t.Fatalf("issuer b with its own key: %v", err)
	}
}

func TestWorkloadKeycloakKindNeedsServiceAccount(t *testing.T) {
	p := newWLIDP(t)
	v := newWLVerifier(t, authn.WorkloadIssuer{Name: "agents", Kind: authn.IssuerKeycloak, Issuer: p.srv.URL, Audience: wlAudience})
	key := mustKey(t, trustedKeyOnce)
	sa := with(wlClaims(p.srv.URL), map[string]any{"sub": "sa-uuid", "typ": "Bearer", "azp": "agent-1",
		"preferred_username": "service-account-agent-1", "client_id": "agent-1"})
	if id, err := v.Verify(context.Background(), signRS256(t, key, "k1", sa)); err != nil || id.Subject != "sa-uuid" {
		t.Fatalf("service account: %+v %v", id, err)
	}
	for name, c := range map[string]map[string]any{
		"human token":         with(sa, map[string]any{"preferred_username": "alice"}),
		"id token":            with(sa, map[string]any{"typ": "ID"}),
		"typ missing":         without(sa, "typ"),
		"azp missing":         without(sa, "azp"),
		"username/azp differ": with(sa, map[string]any{"azp": "agent-2"}),
		"client_id differs":   with(sa, map[string]any{"client_id": "node-db1"}),
		"clientId differs":    with(sa, map[string]any{"clientId": "node-db1"}),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), signRS256(t, key, "k1", c)); !errors.Is(err, authn.ErrNotServiceAccount) {
				t.Fatalf("error %v", err)
			}
		})
	}
}

func TestWorkloadIssuerUnavailableFailsClosed(t *testing.T) {
	p := newWLIDP(t)
	cfg := ghIssuer(p)
	p.srv.Close() // issuer down at the first token
	v := newWLVerifier(t, cfg)
	tok := signRS256(t, mustKey(t, trustedKeyOnce), "k1", wlClaims(cfg.Issuer))
	if _, err := v.Verify(context.Background(), tok); !errors.Is(err, authn.ErrIssuerUnavailable) {
		t.Fatalf("down issuer: %v", err)
	}
	// Retried only after the back-off: a second immediate call does not hit the network again.
	if _, err := v.Verify(context.Background(), tok); !errors.Is(err, authn.ErrIssuerUnavailable) {
		t.Fatalf("down issuer (second call): %v", err)
	}
}

func TestNewWorkloadVerifierRejectsBadConfig(t *testing.T) {
	ok := authn.WorkloadIssuer{Name: "k8s", Kind: authn.IssuerKubernetes, Issuer: "https://k8s.example", Audience: "x"}
	for name, issuers := range map[string][]authn.WorkloadIssuer{
		"duplicate name":                {ok, {Name: "k8s", Kind: authn.IssuerKubernetes, Issuer: "https://other.example", Audience: "x"}},
		"duplicate url":                 {ok, {Name: "k8s2", Kind: authn.IssuerKubernetes, Issuer: "https://k8s.example", Audience: "x"}},
		"github without require_claims": {{Name: "gh", Kind: authn.IssuerGitHub, Issuer: "https://token.actions.githubusercontent.com", Audience: "x"}},
		"gitlab without require_claims": {{Name: "gl", Kind: authn.IssuerGitLab, Issuer: "https://gitlab.example", Audience: "x"}},
		"oidc without require_claims":   {{Name: "o", Kind: authn.IssuerOIDC, Issuer: "https://o.example", Audience: "x"}},
		"unknown kind":                  {{Name: "z", Kind: "saml", Issuer: "https://z.example", Audience: "x"}},
		"no audience":                   {{Name: "z", Kind: authn.IssuerKubernetes, Issuer: "https://z.example"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := authn.NewWorkloadVerifier(issuers, time.Minute); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	if _, err := authn.NewWorkloadVerifier([]authn.WorkloadIssuer{ok}, 0); err == nil {
		t.Fatal("max_token_age 0 accepted")
	}
	if _, err := authn.NewWorkloadVerifier([]authn.WorkloadIssuer{ok}, time.Minute); err != nil {
		t.Fatal(err)
	}
}

func TestCheckWorkloadSubject(t *testing.T) {
	for sub, bad := range map[string]bool{
		"repo:evgcorp/app:pull_request":                  true,
		"repo:evgcorp/app:pull_request:extra":            true,
		"repo:evgcorp/app:ref:refs/heads/pull_request_x": false, // ":pull_request" needs the colon prefix
		"repo:evgcorp/app:ref:refs/heads/main":           false,
		"repo:evgcorp/app:environment:production":        false,
	} {
		err := authn.CheckWorkloadSubject(authn.IssuerGitHub, sub)
		if (err != nil) != bad {
			t.Errorf("github %q: err=%v want refusal=%v", sub, err, bad)
		}
		if err := authn.CheckWorkloadSubject(authn.IssuerKubernetes, sub); err != nil {
			t.Errorf("only github refuses pull_request subjects, kubernetes %q: %v", sub, err)
		}
	}
}

func TestWorkloadContextRoundTrip(t *testing.T) {
	id := &authn.WorkloadIdentity{Issuer: "github", Subject: "s"}
	got, ok := authn.WorkloadFromContext(authn.WithWorkload(context.Background(), id))
	if !ok || got != id {
		t.Fatal("round trip")
	}
	if _, ok := authn.WorkloadFromContext(context.Background()); ok {
		t.Fatal("empty context has a workload")
	}
	// A human identity never satisfies the workload accessor and vice versa.
	if _, ok := authn.FromContext(authn.WithWorkload(context.Background(), id)); ok {
		t.Fatal("a workload token became a human identity")
	}
	if _, ok := authn.WorkloadFromContext(authn.WithIdentity(context.Background(), &authn.Identity{Subject: "u"})); ok {
		t.Fatal("a human identity became a workload")
	}
}
