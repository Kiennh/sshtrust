// Package authn verifies Keycloak (OIDC) access tokens.
package authn

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strings"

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
	// ResourceAccess: Keycloak client roles in the token
	// (resource_access.<client>.roles), e.g. realm-management/manage-clients.
	ResourceAccess map[string]ClientRoles `json:"resource_access,omitempty"`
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

// Verifier validates bearer tokens issued by the company Keycloak realm.
type Verifier struct {
	v *oidc.IDTokenVerifier
}

// NewVerifier discovers the realm (issuer = https://sso.evg.../realms/<realm>)
// and checks that tokens carry `aud: <audience>` (sshtrust-ca).
func NewVerifier(ctx context.Context, issuer, audience string) (*Verifier, error) {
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
	if id.Subject == "" || id.PreferredUsername == "" {
		return nil, errors.New("token missing sub or preferred_username")
	}
	return &id, nil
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
