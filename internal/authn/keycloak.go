// Package authn verifies Keycloak (OIDC) access tokens.
package authn

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Identity is the subset of Keycloak claims SSHTrust relies on.
type Identity struct {
	Subject           string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	Email             string   `json:"email"`
	Groups            []string `json:"groups"`         // "Group Membership" mapper, full path
	SSHPrincipals     []string `json:"ssh_principals"` // optional custom mapper
	ACR               string   `json:"acr"`            // step-up level ("1" = password, "2" = MFA)
	AuthorizedParty   string   `json:"azp"`
	// TokenType: Keycloak's typ claim. Only "Bearer" (an access token, also
	// of a service account) is accepted; ID ("ID"), refresh ("Refresh") and
	// offline ("Offline") tokens are refused even when their aud matches.
	TokenType string `json:"typ"`
	// ClientID / LegacyClientID: Keycloak's "Client ID" mapper on
	// service-account tokens (`client_id` since Keycloak 20, `clientId`
	// before). Absent on human tokens; when present must equal azp.
	ClientID       string `json:"client_id,omitempty"`
	LegacyClientID string `json:"clientId,omitempty"`
	// AuthTime: when the user last actively authenticated (unix seconds;
	// OIDC auth_time, Keycloak "basic" client scope). Refreshed tokens keep
	// the original value, so it measures the login, not the token. 0 =
	// claim absent.
	AuthTime int64 `json:"auth_time"`
	// IssuedAt: the token's iat (unix seconds), set by Verify from the
	// verified token (not decoded here, so a fractional iat never rejects the
	// token). 0 = claim absent. Node endpoints use it to refuse tokens issued
	// before a node client secret rotation (policy.NodeTokenPredatesRotation).
	IssuedAt int64 `json:"-"`
	// ResourceAccess: Keycloak client roles in the token
	// (resource_access.<client>.roles), e.g. realm-management/manage-clients.
	ResourceAccess map[string]ClientRoles `json:"resource_access,omitempty"`
	// RealmAccess: Keycloak realm roles in the token (realm_access.roles;
	// "User Realm Role" mapper). Effective roles, composites expanded. Used
	// for role grants (policy.Config.GrantRoles filters them). Not decoded
	// with the other claims: Verify parses it separately (parseRealmRoles)
	// so a malformed realm_access never rejects the whole token.
	RealmAccess ClientRoles `json:"-"`
}

// RealmRoles returns the realm roles of the token (realm_access.roles), as
// sent by Keycloak, unfiltered.
func (id *Identity) RealmRoles() []string {
	if id == nil {
		return nil
	}
	return id.RealmAccess.Roles
}

// ClientRoles is one entry of resource_access.
type ClientRoles struct {
	Roles []string `json:"roles"`
}

// HasClientRole reports whether the token carries role of client in
// resource_access.
func (id *Identity) HasClientRole(client, role string) bool {
	if id == nil {
		return false
	}
	return slices.Contains(id.ResourceAccess[client].Roles, role)
}

// TokenTypeBearer is the typ claim of a Keycloak access token.
const TokenTypeBearer = "Bearer"

// Verifier validates bearer tokens issued by the company Keycloak realm.
type Verifier struct {
	v   *oidc.IDTokenVerifier
	log *slog.Logger
}

// SetLogger sets the logger for token warnings (default slog.Default()).
func (v *Verifier) SetLogger(l *slog.Logger) { v.log = l }

func (v *Verifier) logger() *slog.Logger {
	if v.log != nil {
		return v.log
	}
	return slog.Default()
}

// DiscoveryTimeout bounds every HTTP request of the verifier to Keycloak
// (discovery and JWKS fetch). go-oidc otherwise uses http.DefaultClient, which
// has no timeout: a hung Keycloak or proxy would hang the CA at startup (a
// restart policy does not restart a container that is merely "unhealthy") or
// hang the JWKS refresh forever, so tokens with a new kid would stay refused
// until a restart (R6-03).
const DiscoveryTimeout = 10 * time.Second

// oidcClient is the HTTP client of discovery and JWKS requests: a timeout,
// and redirects are never followed (Keycloak answers these endpoints
// directly; a redirect is a misconfigured proxy or an attack and the 3xx then
// fails go-oidc's status check).
func oidcClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout:       timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

// NewVerifier discovers the realm (issuer = https://sso.evg.../realms/<realm>)
// and checks that tokens carry `aud: <audience>` (sshtrust-ca).
func NewVerifier(ctx context.Context, issuer, audience string) (*Verifier, error) {
	return newVerifier(ctx, issuer, audience, DiscoveryTimeout)
}

// newVerifier is NewVerifier with an injectable timeout (tests). The client
// rides in the context given to NewProvider; go-oidc keeps it for the JWKS
// fetches of the verifier it builds.
func newVerifier(ctx context.Context, issuer, audience string, timeout time.Duration) (*Verifier, error) {
	ctx = oidc.ClientContext(ctx, oidcClient(timeout))
	p, err := oidc.NewProvider(ctx, issuer)
	if err != nil {
		return nil, err
	}
	return &Verifier{v: p.Verifier(&oidc.Config{ClientID: audience})}, nil
}

// Verify parses and validates a raw JWT access token.
func (v *Verifier) Verify(ctx context.Context, raw string) (*Identity, error) {
	tok, err := v.v.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	var id Identity
	if err := tok.Claims(&id); err != nil {
		return nil, err
	}
	if !tok.IssuedAt.IsZero() {
		id.IssuedAt = tok.IssuedAt.Unix()
	}
	// Fail closed: a missing or different typ is not an access token. An ID
	// token with an audience mapper to sshtrust-ca would otherwise pass.
	if !strings.EqualFold(id.TokenType, TokenTypeBearer) {
		return nil, errors.New("token is not an access token (claim typ must be Bearer)")
	}
	if id.Subject == "" || id.PreferredUsername == "" {
		return nil, errors.New("token missing sub or preferred_username")
	}
	var ra struct {
		RealmAccess json.RawMessage `json:"realm_access"`
	}
	// Cannot fail on a payload the decode above accepted; on error ra stays
	// empty = no realm roles.
	_ = tok.Claims(&ra)
	roles, problem := parseRealmRoles(ra.RealmAccess)
	if problem != "" {
		v.logger().Warn("token realm_access malformed; treating as no realm roles",
			"sub", id.Subject, "azp", id.AuthorizedParty, "problem", problem)
	}
	id.RealmAccess.Roles = roles
	return &id, nil
}

// parseRealmRoles decodes the realm_access claim. Absent or null
// realm_access, or absent/null roles = no roles, no problem. Anything else
// that is not {"roles": [<string>...]} returns no roles and a short problem
// description (for the log; never token content). Fail closed: one
// non-string element drops the whole list, since a token that malformed
// gives no basis to trust any part of it.
func parseRealmRoles(raw json.RawMessage) ([]string, string) {
	if len(raw) == 0 || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		return nil, ""
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil {
		return nil, "realm_access is not an object"
	}
	rr, ok := obj["roles"]
	if !ok || bytes.Equal(bytes.TrimSpace(rr), []byte("null")) {
		return nil, ""
	}
	var elems []json.RawMessage
	if err := json.Unmarshal(rr, &elems); err != nil {
		return nil, "realm_access.roles is not an array"
	}
	roles := make([]string, 0, len(elems))
	for _, e := range elems {
		var r string
		// null unmarshals into a string without error: reject it explicitly.
		if bytes.Equal(bytes.TrimSpace(e), []byte("null")) || json.Unmarshal(e, &r) != nil {
			return nil, "realm_access.roles has a non-string element"
		}
		roles = append(roles, r)
	}
	return roles, ""
}

// BearerToken extracts the token from an Authorization header.
func BearerToken(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	if !strings.HasPrefix(h, "Bearer ") {
		return "", false
	}
	return strings.TrimPrefix(h, "Bearer "), true
}

type ctxKey struct{}

type rawKey struct{}

// rawToken holds the verified bearer token. Pointer value with redacting
// String/GoString: printing a context (any verb) never shows the token.
type rawToken struct{ v string }

func (*rawToken) String() string   { return "[redacted-token]" }
func (*rawToken) GoString() string { return "[redacted-token]" }

// WithRawToken / RawTokenFromContext carry the raw bearer token of the
// current request after it was verified, so admin handlers can call the
// Keycloak Admin API as that admin. Never log it, never store it beyond the
// request.
func WithRawToken(ctx context.Context, raw string) context.Context {
	return context.WithValue(ctx, rawKey{}, &rawToken{v: raw})
}

func RawTokenFromContext(ctx context.Context) (string, bool) {
	t, ok := ctx.Value(rawKey{}).(*rawToken)
	if !ok || t == nil || t.v == "" {
		return "", false
	}
	return t.v, true
}

// WithIdentity / FromContext carry the verified identity through handlers.
func WithIdentity(ctx context.Context, id *Identity) context.Context {
	return context.WithValue(ctx, ctxKey{}, id)
}

func FromContext(ctx context.Context) (*Identity, bool) {
	id, ok := ctx.Value(ctxKey{}).(*Identity)
	return id, ok
}
