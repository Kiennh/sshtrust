package authn

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Workload tokens (docs/vi/dev/plans/agent-clients.md, sections 4.1, 5.1):
// OIDC tokens of CI platforms (GitHub, GitLab, Kubernetes, any OIDC issuer) or
// service-account tokens of the company Keycloak. Several issuers are
// trusted at once; each has its own verifier, audience and required claims,
// and a token is only ever checked against the issuer named by its own `iss`.
//
// Differences from the human Verifier on purpose: only RS256 and ES256, the
// token must carry a recent `iat` (max_token_age), and `sub` is the identity
// (no preferred_username). A workload token is valid ONLY on the workload
// endpoints: it never becomes an Identity and never reaches s.auth / s.human.

// Issuer kinds (workload.issuers[].kind).
const (
	IssuerGitHub     = "github"
	IssuerGitLab     = "gitlab"
	IssuerKubernetes = "kubernetes"
	IssuerOIDC       = "oidc"
	IssuerKeycloak   = "keycloak"
)

// MultiTenantIssuer reports whether tokens of kind may come from tenants other
// than ours, so the issuer must pin the tenant with require_claims.
func MultiTenantIssuer(kind string) bool {
	switch kind {
	case IssuerGitHub, IssuerGitLab, IssuerOIDC:
		return true
	}
	return false
}

// ValidIssuerKind reports whether kind is a known workload issuer kind.
func ValidIssuerKind(kind string) bool {
	switch kind {
	case IssuerGitHub, IssuerGitLab, IssuerKubernetes, IssuerOIDC, IssuerKeycloak:
		return true
	}
	return false
}

// WorkloadIssuer configures one trusted token issuer.
type WorkloadIssuer struct {
	Name     string // referenced by workloads.issuer
	Kind     string
	Issuer   string // exact `iss`; discovery at <Issuer>/.well-known/openid-configuration
	Audience string
	// RequireClaims: claim -> exact string value every token must carry
	// (e.g. repository_owner: evgcorp). A missing, non-string or different
	// value refuses the token before anything is recorded.
	RequireClaims map[string]string
}

// Errors of WorkloadVerifier.Verify (all wrap-able; callers map them to
// 401/403/503 without showing token content).
var (
	ErrUnknownIssuer     = errors.New("authn: token issuer is not trusted for workloads")
	ErrIssuerUnavailable = errors.New("authn: workload issuer discovery failed")
	ErrTokenTooOld       = errors.New("authn: workload token iat is too old or in the future")
	ErrClaimRequired     = errors.New("authn: workload token lacks a required claim")
	ErrSubjectForbidden  = errors.New("authn: workload subject is not allowed for this issuer kind")
	ErrNotServiceAccount = errors.New("authn: keycloak workload token is not a service account token")
)

// WorkloadIdentity is what a verified workload token proves.
type WorkloadIdentity struct {
	Issuer   string // WorkloadIssuer.Name
	Kind     string
	Subject  string
	IssuedAt time.Time
	// Claims: every top-level claim of the token, decoded. Values are
	// untrusted in form (any JSON type); use StringClaim.
	Claims map[string]any
}

// StringClaim returns claim name when it is a JSON string.
func (id *WorkloadIdentity) StringClaim(name string) (string, bool) {
	if id == nil {
		return "", false
	}
	s, ok := id.Claims[name].(string)
	return s, ok
}

// MaxWorkloadTokenSize bounds the raw token the verifier will look at.
const MaxWorkloadTokenSize = 16 << 10

// workloadSkew is the clock difference tolerated for iat in the future.
const workloadSkew = time.Minute

type workloadIssuer struct {
	cfg WorkloadIssuer

	mu       sync.Mutex
	v        *oidc.IDTokenVerifier
	failedAt time.Time // last discovery failure
}

// retryAfterFailure limits discovery attempts of an unreachable issuer.
const retryAfterFailure = 30 * time.Second

// WorkloadVerifier verifies workload tokens of every configured issuer.
type WorkloadVerifier struct {
	byIss  map[string]*workloadIssuer
	maxAge time.Duration
	now    func() time.Time
	// timeout bounds discovery and JWKS requests.
	timeout time.Duration
}

// NewWorkloadVerifier builds a verifier for issuers. It does no network I/O:
// discovery of an issuer happens at its first token (so a GitHub outage can
// never keep the CA from starting) and is retried at most every 30 seconds
// while the issuer is unreachable (fail closed in the meantime).
// maxTokenAge (> 0) is the maximum age of a token's iat.
func NewWorkloadVerifier(issuers []WorkloadIssuer, maxTokenAge time.Duration) (*WorkloadVerifier, error) {
	if maxTokenAge <= 0 {
		return nil, errors.New("authn: max_token_age must be positive")
	}
	v := &WorkloadVerifier{byIss: map[string]*workloadIssuer{}, maxAge: maxTokenAge, now: time.Now, timeout: DiscoveryTimeout}
	names := map[string]bool{}
	for _, c := range issuers {
		if c.Name == "" || c.Issuer == "" || c.Audience == "" || !ValidIssuerKind(c.Kind) {
			return nil, fmt.Errorf("authn: workload issuer %q is incomplete", c.Name)
		}
		if names[c.Name] {
			return nil, fmt.Errorf("authn: workload issuer name %q is used twice", c.Name)
		}
		names[c.Name] = true
		if _, dup := v.byIss[c.Issuer]; dup {
			return nil, fmt.Errorf("authn: workload issuer URL %q is used twice", c.Issuer)
		}
		if MultiTenantIssuer(c.Kind) && len(c.RequireClaims) == 0 {
			return nil, fmt.Errorf("authn: workload issuer %q (%s) is multi-tenant and needs require_claims", c.Name, c.Kind)
		}
		v.byIss[c.Issuer] = &workloadIssuer{cfg: c}
	}
	return v, nil
}

// Issuers returns the configured issuer names.
func (v *WorkloadVerifier) Issuers() []string {
	out := make([]string, 0, len(v.byIss))
	for _, i := range v.byIss {
		out = append(out, i.cfg.Name)
	}
	return out
}

// workloadAlgs: only these signature algorithms are accepted.
var workloadAlgs = []string{"RS256", "ES256"}

func (i *workloadIssuer) verifier(ctx context.Context, v *WorkloadVerifier) (*oidc.IDTokenVerifier, error) {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.v != nil {
		return i.v, nil
	}
	if !i.failedAt.IsZero() && v.now().Sub(i.failedAt) < retryAfterFailure {
		return nil, ErrIssuerUnavailable
	}
	c := &http.Client{Timeout: v.timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	p, err := oidc.NewProvider(oidc.ClientContext(ctx, c), i.cfg.Issuer)
	if err != nil {
		i.failedAt = v.now()
		return nil, fmt.Errorf("%w: %s", ErrIssuerUnavailable, i.cfg.Name)
	}
	i.v = p.Verifier(&oidc.Config{ClientID: i.cfg.Audience, SupportedSigningAlgs: workloadAlgs, Now: v.now})
	return i.v, nil
}

// unverifiedIssuer reads `iss` from the payload of raw WITHOUT trusting it: it
// only selects which issuer's verifier then checks the whole token.
func unverifiedIssuer(raw string) (string, bool) {
	if raw == "" || len(raw) > MaxWorkloadTokenSize {
		return "", false
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", false
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", false
	}
	var p struct {
		Iss string `json:"iss"`
	}
	if json.Unmarshal(b, &p) != nil || p.Iss == "" {
		return "", false
	}
	return p.Iss, true
}

// Verify checks a workload token: issuer, signature (RS256/ES256 only), aud,
// exp, nbf, a recent iat, a string sub, the issuer's require_claims and the
// rules of its kind.
func (v *WorkloadVerifier) Verify(ctx context.Context, raw string) (*WorkloadIdentity, error) {
	iss, ok := unverifiedIssuer(raw)
	if !ok {
		return nil, ErrUnknownIssuer
	}
	wi, ok := v.byIss[iss]
	if !ok {
		return nil, ErrUnknownIssuer
	}
	ver, err := wi.verifier(ctx, v)
	if err != nil {
		return nil, err
	}
	tok, err := ver.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	// go-oidc compares iss and aud, checks exp and nbf and the signature.
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil, err
	}
	sub, _ := claims["sub"].(string)
	if sub == "" || len(sub) > 512 {
		return nil, errors.New("authn: workload token has no usable sub")
	}
	if err := v.checkIAT(claims); err != nil {
		return nil, err
	}
	for name, want := range wi.cfg.RequireClaims {
		got, ok := claims[name].(string)
		if !ok || got != want {
			return nil, fmt.Errorf("%w: %s", ErrClaimRequired, name)
		}
	}
	if err := CheckWorkloadSubject(wi.cfg.Kind, sub); err != nil {
		return nil, err
	}
	if wi.cfg.Kind == IssuerKeycloak {
		if err := checkKeycloakServiceAccount(claims); err != nil {
			return nil, err
		}
	}
	return &WorkloadIdentity{Issuer: wi.cfg.Name, Kind: wi.cfg.Kind, Subject: sub, IssuedAt: tok.IssuedAt, Claims: claims}, nil
}

// checkIAT requires a numeric iat no older than max_token_age and not in the
// future beyond a small skew.
func (v *WorkloadVerifier) checkIAT(claims map[string]any) error {
	f, ok := claims["iat"].(float64)
	if !ok || f <= 0 {
		return fmt.Errorf("%w: missing iat", ErrTokenTooOld)
	}
	iat := time.Unix(int64(f), 0)
	now := v.now()
	if now.Sub(iat) > v.maxAge || iat.Sub(now) > workloadSkew {
		return ErrTokenTooOld
	}
	return nil
}

// CheckWorkloadSubject refuses subjects an issuer kind must never map to a
// workload: GitHub `:pull_request` subjects (any pull request, including
// from forks, can mint them). Called when verifying a token and, by policy,
// when a subject is registered, approved and used for signing.
func CheckWorkloadSubject(kind, sub string) error {
	if kind == IssuerGitHub && strings.Contains(sub, ":pull_request") {
		return fmt.Errorf("%w: github pull_request", ErrSubjectForbidden)
	}
	return nil
}

// checkKeycloakServiceAccount requires an access token of a service account:
// typ Bearer, azp set, preferred_username = service-account-<azp>, and
// client_id / clientId (when present) equal to azp.
func checkKeycloakServiceAccount(claims map[string]any) error {
	str := func(k string) string { s, _ := claims[k].(string); return s }
	azp := str("azp")
	if !strings.EqualFold(str("typ"), TokenTypeBearer) || azp == "" ||
		str("preferred_username") != "service-account-"+strings.ToLower(azp) {
		return ErrNotServiceAccount
	}
	for _, k := range []string{"client_id", "clientId"} {
		if c, present := claims[k]; present && c != azp {
			return ErrNotServiceAccount
		}
	}
	return nil
}

type workloadCtxKey struct{}

// WithWorkload / WorkloadFromContext carry the verified workload identity
// through the workload handlers (never an Identity: see the package notes).
func WithWorkload(ctx context.Context, id *WorkloadIdentity) context.Context {
	return context.WithValue(ctx, workloadCtxKey{}, id)
}

func WorkloadFromContext(ctx context.Context) (*WorkloadIdentity, bool) {
	id, ok := ctx.Value(workloadCtxKey{}).(*WorkloadIdentity)
	return id, ok && id != nil
}
