package authn_test

import (
	"context"
	"crypto"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
)

const testAudience = "sshtrust-ca"

// Hai cặp RSA: trusted (được publish qua JWKS) và rogue (không tin cậy).
var (
	trustedKeyOnce = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
	rogueKeyOnce   = sync.OnceValues(func() (*rsa.PrivateKey, error) { return rsa.GenerateKey(rand.Reader, 2048) })
)

func mustKey(t *testing.T, once func() (*rsa.PrivateKey, error)) *rsa.PrivateKey {
	t.Helper()
	k, err := once()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// idpServer giả lập Keycloak: discovery + JWKS chỉ publish trustedKey (kid "k1").
// issuerOverride nếu khác rỗng sẽ thay issuer trong discovery doc.
func idpServer(t *testing.T, issuerOverride string) *httptest.Server {
	t.Helper()
	trusted := mustKey(t, trustedKeyOnce)
	var srv *httptest.Server
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		iss := srv.URL
		if issuerOverride != "" {
			iss = issuerOverride
		}
		writeJSON(w, map[string]any{
			"issuer":                                iss,
			"jwks_uri":                              srv.URL + "/keys",
			"id_token_signing_alg_values_supported": []string{"RS256"},
			"authorization_endpoint":                srv.URL + "/auth",
			"token_endpoint":                        srv.URL + "/token",
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, map[string]any{"keys": []any{jwk(&trusted.PublicKey, "k1")}})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func jwk(pub *rsa.PublicKey, kid string) map[string]any {
	return map[string]any{
		"kty": "RSA",
		"kid": kid,
		"use": "sig",
		"alg": "RS256",
		"n":   base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e":   base64.RawURLEncoding.EncodeToString([]byte{byte(pub.E >> 16), byte(pub.E >> 8), byte(pub.E)}),
	}
}

func newVerifier(t *testing.T, srv *httptest.Server) *authn.Verifier {
	t.Helper()
	v, err := authn.NewVerifier(context.Background(), srv.URL, testAudience)
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	return v
}

// b64 tiện ích: JWT dùng base64url không padding.
func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// rawToken ghép header.payload.sig không kiểm tra gì — dùng cho các ca hỏng có chủ đích.
func rawToken(t *testing.T, header, claims map[string]any, sig []byte) string {
	t.Helper()
	h, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	c, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	return b64(h) + "." + b64(c) + "." + b64(sig)
}

// signRS256 ký JWT bằng key với alg/kid tùy chọn.
func signRS256(t *testing.T, key *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := map[string]any{"alg": "RS256", "typ": "JWT"}
	if kid != "" {
		header["kid"] = kid
	}
	h, _ := json.Marshal(header)
	c, _ := json.Marshal(claims)
	input := b64(h) + "." + b64(c)
	digest := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64(sig)
}

// validClaims: token hợp lệ cho realm test; exp/iat tương đối với now thật.
func validClaims(iss string) map[string]any {
	now := time.Now()
	return map[string]any{
		"iss":                iss,
		"aud":                testAudience,
		"sub":                "8f0c1a52-1111-4a2b-9c3d-000000000001",
		"preferred_username": "alice",
		"email":              "alice@example.com",
		"groups":             []string{"/ssh/prod-admin", "/ssh/dev"},
		"ssh_principals":     []string{"alice", "deploy"},
		"acr":                "2",
		"azp":                "sshtrust-cli",
		"typ":                "Bearer",
		"iat":                now.Unix(),
		"exp":                now.Add(5 * time.Minute).Unix(),
	}
}

func without(c map[string]any, keys ...string) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	for _, k := range keys {
		delete(out, k)
	}
	return out
}

func with(c map[string]any, kv map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range c {
		out[k] = v
	}
	for k, v := range kv {
		out[k] = v
	}
	return out
}

// --- Chấp nhận ---

func TestVerifyAcceptsValidToken(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	tok := signRS256(t, key, "k1", validClaims(srv.URL))

	id, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	if id.Subject != "8f0c1a52-1111-4a2b-9c3d-000000000001" || id.PreferredUsername != "alice" {
		t.Errorf("sub/preferred_username wrong: %+v", id)
	}
	if id.Email != "alice@example.com" || id.ACR != "2" || id.AuthorizedParty != "sshtrust-cli" {
		t.Errorf("email/acr/azp wrong: %+v", id)
	}
	if strings.Join(id.Groups, ",") != "/ssh/prod-admin,/ssh/dev" {
		t.Errorf("groups wrong: %v", id.Groups)
	}
	if strings.Join(id.SSHPrincipals, ",") != "alice,deploy" {
		t.Errorf("ssh_principals wrong: %v", id.SSHPrincipals)
	}
}

func TestVerifyParsesClientIDClaims(t *testing.T) {
	// Token client-credentials của Keycloak: client_id (≥ 20) hoặc clientId (cũ).
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	tok := signRS256(t, key, "k1", with(validClaims(srv.URL), map[string]any{
		"preferred_username": "service-account-sshtrust-node-db1",
		"azp":                "sshtrust-node-db1",
		"client_id":          "sshtrust-node-db1",
		"clientId":           "sshtrust-node-db1",
	}))
	id, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if id.ClientID != "sshtrust-node-db1" || id.LegacyClientID != "sshtrust-node-db1" {
		t.Fatalf("client_id/clientId not parsed: %+v", id)
	}
}

func TestVerifyParsesRealmRoles(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	tok := signRS256(t, key, "k1", with(validClaims(srv.URL), map[string]any{
		"realm_access":    map[string]any{"roles": []string{"ssh-ops", "offline_access"}},
		"resource_access": map[string]any{"sshtrust-cli": map[string]any{"roles": []string{"x"}}},
	}))
	id, err := v.Verify(context.Background(), tok)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if strings.Join(id.RealmRoles(), ",") != "ssh-ops,offline_access" {
		t.Fatalf("realm_access.roles not parsed: %+v", id.RealmAccess)
	}
	// Client roles never show up as realm roles.
	if strings.Contains(strings.Join(id.RealmRoles(), ","), "x") {
		t.Fatal("client role leaked into realm roles")
	}

	// Token without realm_access: no roles.
	id, err = v.Verify(context.Background(), signRS256(t, key, "k1", validClaims(srv.URL)))
	if err != nil || len(id.RealmRoles()) != 0 {
		t.Fatalf("got %v %v", id, err)
	}
	var nilID *authn.Identity
	if nilID.RealmRoles() != nil {
		t.Fatal("nil identity has roles")
	}
}

func TestVerifyAcceptsAudienceArrayContainingClient(t *testing.T) {
	// Keycloak thường trả aud là mảng (vd. ["account", "sshtrust-ca"]).
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	c := with(validClaims(srv.URL), map[string]any{"aud": []string{"account", testAudience}})
	if _, err := v.Verify(context.Background(), signRS256(t, key, "k1", c)); err != nil {
		t.Fatalf("aud array containing audience rejected: %v", err)
	}
}

func TestVerifyAcceptsTokenWithoutKid(t *testing.T) {
	// Hành vi hiện tại của go-oidc: thiếu kid thì thử mọi khóa trong JWKS tin cậy.
	// Chỉ ghi nhận hành vi; không phải lỗi vì khóa vẫn đến từ JWKS đáng tin.
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	if _, err := v.Verify(context.Background(), signRS256(t, key, "", validClaims(srv.URL))); err != nil {
		t.Fatalf("token without kid rejected: %v", err)
	}
}

// --- Từ chối: claim sai ---

func TestVerifyRejectsBadClaims(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	base := validClaims(srv.URL)

	cases := map[string]map[string]any{
		"aud wrong string":           with(base, map[string]any{"aud": "other-client"}),
		"aud array without client":   with(base, map[string]any{"aud": []string{"account", "other"}}),
		"aud missing":                without(base, "aud"),
		"iss wrong":                  with(base, map[string]any{"iss": "https://evil.example/realms/x"}),
		"iss missing":                without(base, "iss"),
		"iss trailing slash":         with(base, map[string]any{"iss": srv.URL + "/"}),
		"exp in past":                with(base, map[string]any{"exp": time.Now().Add(-time.Hour).Unix()}),
		"exp missing":                without(base, "exp"),
		"sub missing":                without(base, "sub"),
		"sub empty":                  with(base, map[string]any{"sub": ""}),
		"preferred_username missing": without(base, "preferred_username"),
		"preferred_username empty":   with(base, map[string]any{"preferred_username": ""}),
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := v.Verify(context.Background(), signRS256(t, key, "k1", c)); err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

// --- Từ chối: chữ ký / khóa / kid ---

func TestVerifyRejectsBadSignature(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	trusted := mustKey(t, trustedKeyOnce)
	rogue := mustKey(t, rogueKeyOnce)
	claims := validClaims(srv.URL)

	t.Run("signed by untrusted key with trusted kid", func(t *testing.T) {
		if _, err := v.Verify(context.Background(), signRS256(t, rogue, "k1", claims)); err == nil {
			t.Fatal("token signed by rogue key accepted")
		}
	})
	t.Run("unknown kid", func(t *testing.T) {
		if _, err := v.Verify(context.Background(), signRS256(t, trusted, "k-unknown", claims)); err == nil {
			t.Fatal("unknown kid accepted")
		}
	})
	t.Run("payload tampered after signing", func(t *testing.T) {
		good := signRS256(t, trusted, "k1", claims)
		parts := strings.Split(good, ".")
		evil, _ := json.Marshal(with(claims, map[string]any{"preferred_username": "root"}))
		tampered := parts[0] + "." + b64(evil) + "." + parts[2]
		if _, err := v.Verify(context.Background(), tampered); err == nil {
			t.Fatal("tampered payload accepted")
		}
	})
	t.Run("signature truncated", func(t *testing.T) {
		good := signRS256(t, trusted, "k1", claims)
		parts := strings.Split(good, ".")
		sig, _ := base64.RawURLEncoding.DecodeString(parts[2])
		short := parts[0] + "." + parts[1] + "." + b64(sig[:len(sig)-4])
		if _, err := v.Verify(context.Background(), short); err == nil {
			t.Fatal("truncated signature accepted")
		}
	})
}

// --- Từ chối: alg lạ / alg confusion ---

func TestVerifyRejectsUnexpectedAlgorithms(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	trusted := mustKey(t, trustedKeyOnce)
	claims := validClaims(srv.URL)

	t.Run("alg none, no signature", func(t *testing.T) {
		tok := rawToken(t, map[string]any{"alg": "none", "kid": "k1"}, claims, nil)
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Fatal("alg=none accepted")
		}
	})
	t.Run("alg none with trailing dot", func(t *testing.T) {
		h, _ := json.Marshal(map[string]any{"alg": "None", "kid": "k1"})
		c, _ := json.Marshal(claims)
		if _, err := v.Verify(context.Background(), b64(h)+"."+b64(c)+"."); err == nil {
			t.Fatal("alg=None accepted")
		}
	})
	t.Run("HS256 keyed with RSA public key PEM (alg confusion)", func(t *testing.T) {
		pubDER := marshalPKIX(t, &trusted.PublicKey)
		h, _ := json.Marshal(map[string]any{"alg": "HS256", "kid": "k1"})
		c, _ := json.Marshal(claims)
		input := b64(h) + "." + b64(c)
		mac := hmacSHA256([]byte(pubDER), []byte(input))
		if _, err := v.Verify(context.Background(), input+"."+b64(mac)); err == nil {
			t.Fatal("HS256 with public key as secret accepted")
		}
	})
	t.Run("RS384 valid signature but only RS256 allowed", func(t *testing.T) {
		h, _ := json.Marshal(map[string]any{"alg": "RS384", "kid": "k1"})
		c, _ := json.Marshal(claims)
		input := b64(h) + "." + b64(c)
		digest := sha512.Sum384([]byte(input))
		sig, err := rsa.SignPKCS1v15(rand.Reader, trusted, crypto.SHA384, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		if _, err := v.Verify(context.Background(), input+"."+b64(sig)); err == nil {
			t.Fatal("RS384 accepted though discovery advertises only RS256")
		}
	})
}

// --- Từ chối: đầu vào hỏng ---

func TestVerifyRejectsMalformedTokens(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	for _, tok := range []string{"", "abc", "a.b", "a.b.c", "....", "%%%.%%%.%%%"} {
		if _, err := v.Verify(context.Background(), tok); err == nil {
			t.Errorf("malformed token %q accepted", tok)
		}
	}
}

// --- NewVerifier ---

func TestNewVerifierRejectsIssuerMismatch(t *testing.T) {
	srv := idpServer(t, "https://sso.other.example/realms/x")
	if _, err := authn.NewVerifier(context.Background(), srv.URL, testAudience); err == nil {
		t.Fatal("discovery issuer differing from configured issuer accepted")
	}
}

func TestNewVerifierRejectsUnreachableIssuer(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	if _, err := authn.NewVerifier(context.Background(), url, testAudience); err == nil {
		t.Fatal("unreachable issuer accepted")
	}
}

// --- BearerToken ---

func TestBearerToken(t *testing.T) {
	cases := []struct {
		name   string
		header string
		token  string
		ok     bool
	}{
		{"valid", "Bearer abc.def.ghi", "abc.def.ghi", true},
		{"missing", "", "", false},
		{"basic scheme", "Basic dXNlcjpwYXNz", "", false},
		{"lowercase scheme", "bearer abc", "", false},
		{"no space", "Bearerabc", "", false},
		{"empty token", "Bearer ", "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			if c.header != "" {
				r.Header.Set("Authorization", c.header)
			}
			tok, ok := authn.BearerToken(r)
			if tok != c.token || ok != c.ok {
				t.Fatalf("got (%q, %v), want (%q, %v)", tok, ok, c.token, c.ok)
			}
		})
	}
}

func marshalPKIX(t *testing.T, pub *rsa.PublicKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

func hmacSHA256(key, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}

// --- Context ---

func TestIdentityContextRoundTrip(t *testing.T) {
	if _, ok := authn.FromContext(context.Background()); ok {
		t.Fatal("empty context reported an identity")
	}
	want := &authn.Identity{Subject: "s", PreferredUsername: "alice"}
	ctx := authn.WithIdentity(context.Background(), want)
	got, ok := authn.FromContext(ctx)
	if !ok || got != want {
		t.Fatalf("FromContext = (%v, %v), want (%v, true)", got, ok, want)
	}
}

func TestVerifyParsesAuthTime(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	at := time.Now().Add(-2 * time.Minute).Unix()
	id, err := v.Verify(context.Background(), signRS256(t, key, "k1", with(validClaims(srv.URL), map[string]any{"auth_time": at})))
	if err != nil || id.AuthTime != at {
		t.Fatalf("auth_time: %+v %v", id, err)
	}
	// Absent claim: 0 (the CA then refuses dangerous admin operations).
	id, err = v.Verify(context.Background(), signRS256(t, key, "k1", without(validClaims(srv.URL), "auth_time")))
	if err != nil || id.AuthTime != 0 {
		t.Fatalf("no auth_time: %+v %v", id, err)
	}
}

func TestRawTokenContext(t *testing.T) {
	ctx := authn.WithRawToken(context.Background(), "secret.jwt.value")
	if raw, ok := authn.RawTokenFromContext(ctx); !ok || raw != "secret.jwt.value" {
		t.Fatalf("raw = %q %v", raw, ok)
	}
	if _, ok := authn.RawTokenFromContext(context.Background()); ok {
		t.Fatal("token from empty context")
	}
	if s := fmt.Sprintf("%v %+v %#v", ctx, ctx, ctx); strings.Contains(s, "secret.jwt.value") {
		t.Fatalf("printing the context leaks the token: %s", s)
	}
}

func TestVerifyParsesResourceAccess(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	id, err := v.Verify(context.Background(), signRS256(t, key, "k1", with(validClaims(srv.URL), map[string]any{
		"resource_access": map[string]any{
			"realm-management": map[string]any{"roles": []string{"view-users", "manage-clients"}},
			"account":          map[string]any{"roles": []string{"view-profile"}},
		},
	})))
	if err != nil {
		t.Fatal(err)
	}
	if !id.HasClientRole("realm-management", "manage-clients") || !id.HasClientRole("realm-management", "view-users") ||
		id.HasClientRole("account", "manage-clients") || id.HasClientRole("realm-management", "manage-users") {
		t.Fatalf("resource_access = %+v", id.ResourceAccess)
	}
	id, err = v.Verify(context.Background(), signRS256(t, key, "k1", validClaims(srv.URL)))
	if err != nil || id.HasClientRole("realm-management", "manage-clients") {
		t.Fatalf("no resource_access: %+v %v", id, err)
	}
	var nilID *authn.Identity
	if nilID.HasClientRole("realm-management", "manage-clients") {
		t.Fatal("nil identity has a role")
	}
}

// Security review L2: only Keycloak access tokens (typ Bearer) are accepted.
// An ID token (typ ID) whose aud was widened to the CA audience, a refresh or
// offline token, and a token without typ are refused.
func TestVerifyRequiresBearerTokenType(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	for _, typ := range []string{"ID", "Refresh", "Offline", "Logout", "JWT", "", "bearer-x", "Bearer "} {
		c := with(validClaims(srv.URL), map[string]any{"typ": typ})
		if id, err := v.Verify(context.Background(), signRS256(t, key, "k1", c)); err == nil {
			t.Errorf("typ %q accepted: %+v", typ, id)
		}
	}
	if id, err := v.Verify(context.Background(), signRS256(t, key, "k1", without(validClaims(srv.URL), "typ"))); err == nil {
		t.Errorf("missing typ accepted: %+v", id)
	}
	// Non-string typ.
	if _, err := v.Verify(context.Background(), signRS256(t, key, "k1", with(validClaims(srv.URL), map[string]any{"typ": 1}))); err == nil {
		t.Error("numeric typ accepted")
	}
	// Access tokens: human and service-account (client credentials) alike.
	for _, claims := range []map[string]any{
		validClaims(srv.URL),
		with(validClaims(srv.URL), map[string]any{"preferred_username": "service-account-node1", "azp": "node1", "client_id": "node1"}),
	} {
		if _, err := v.Verify(context.Background(), signRS256(t, key, "k1", claims)); err != nil {
			t.Errorf("access token rejected: %v", err)
		}
	}
}

// R2-01: Verify exposes iat (unix seconds); an absent iat is 0, and a
// fractional iat does not reject the token.
func TestVerifyParsesIssuedAt(t *testing.T) {
	srv := idpServer(t, "")
	v := newVerifier(t, srv)
	key := mustKey(t, trustedKeyOnce)
	base := validClaims(srv.URL)

	iat := time.Now().Add(-90 * time.Second).Unix()
	id, err := v.Verify(context.Background(), signRS256(t, key, "k1", with(base, map[string]any{"iat": iat})))
	if err != nil || id.IssuedAt != iat {
		t.Fatalf("iat = %d (%v), want %d", id.IssuedAt, err, iat)
	}
	// Fractional iat (allowed by RFC 7519 NumericDate): truncated, not rejected.
	id, err = v.Verify(context.Background(), signRS256(t, key, "k1", with(base, map[string]any{"iat": float64(iat) + 0.5})))
	if err != nil || id.IssuedAt != iat {
		t.Fatalf("fractional iat = %d (%v), want %d", id.IssuedAt, err, iat)
	}
	// Absent iat: token still valid, IssuedAt 0 (policy treats it as stale for rotated nodes).
	id, err = v.Verify(context.Background(), signRS256(t, key, "k1", without(base, "iat")))
	if err != nil || id.IssuedAt != 0 {
		t.Fatalf("absent iat = %d (%v), want 0", id.IssuedAt, err)
	}
}
