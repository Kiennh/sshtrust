package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Workload access policy (docs/vi/dev/plans/agent-clients.md section 5).
//
// Everything here is deterministic and decided by rules: there is no path
// that approves anything by itself, and nothing reads text a workload wrote
// to make a decision. Administrators decide (internal/server, admin
// endpoints); this file only says what a decision means and what may be
// issued afterwards.

// ---- configuration (YAML `workload:`) ----

// Safety ceilings of workload access. Not editable from the portal: the list
// of trusted issuers in particular can only change by editing the CA file.
type WorkloadConfig struct {
	Enabled bool `yaml:"enabled"`
	// MaxTTL caps the certificate lifetime of every workload (default 15m, at
	// most 15m: WorkloadTTLMaxSeconds).
	MaxTTL time.Duration `yaml:"max_ttl"`
	// MaxTokenAge: a token's iat may be at most this old (default 10m).
	MaxTokenAge time.Duration `yaml:"max_token_age"`
	// MaxServers: servers in one sign request (default 20).
	MaxServers int `yaml:"max_servers"`
	// SensitiveApprovals: distinct administrators that must approve a
	// sensitive entry (default 1). 1 is a deliberate choice: the approving
	// administrator is recorded and must write a note; 2 or more also ignores
	// self approvals (docs section 4.2).
	SensitiveApprovals int `yaml:"sensitive_approvals"`
	// ReviewDays: a workload returns to pending after this many days without a
	// new approval (default 90).
	ReviewDays int `yaml:"review_days"`
	// MaxPending: pending workloads allowed at once (default 50).
	MaxPending int `yaml:"max_pending"`
	// PendingTTL: a workload left pending this long is deleted (default 168h).
	PendingTTL time.Duration `yaml:"pending_ttl"`
	// RequestsPerMinute: per workload, per replica (default 30).
	RequestsPerMinute int                    `yaml:"requests_per_minute"`
	Issuers           []WorkloadIssuerConfig `yaml:"issuers"`
}

// WorkloadIssuerConfig is one trusted token issuer.
type WorkloadIssuerConfig struct {
	Name     string `yaml:"name"`
	Kind     string `yaml:"kind"` // github | gitlab | kubernetes | oidc | keycloak
	Issuer   string `yaml:"issuer"`
	Audience string `yaml:"audience"`
	// RequireClaims: claim -> exact value. Mandatory for the multi-tenant
	// kinds (github, gitlab, oidc), so a token minted for a repository of
	// another organisation never creates even a pending record.
	RequireClaims map[string]string `yaml:"require_claims"`
}

// Workload defaults and bounds.
const (
	DefaultWorkloadMaxTTL      = 15 * time.Minute
	DefaultWorkloadTokenAge    = 10 * time.Minute
	DefaultWorkloadMaxServers  = 20
	DefaultWorkloadReviewDays  = 90
	DefaultWorkloadMaxPending  = 50
	DefaultWorkloadPendingTTL  = 7 * 24 * time.Hour
	DefaultWorkloadRequestsMin = 30
	MaxWorkloadServersCeiling  = 100
	MaxWorkloadSensitiveVotes  = 10
)

// Defaults fills zero values. Call before Validate (config.Load does).
func (c *WorkloadConfig) Defaults() {
	if c.MaxTTL == 0 {
		c.MaxTTL = DefaultWorkloadMaxTTL
	}
	if c.MaxTokenAge == 0 {
		c.MaxTokenAge = DefaultWorkloadTokenAge
	}
	if c.MaxServers == 0 {
		c.MaxServers = DefaultWorkloadMaxServers
	}
	if c.SensitiveApprovals == 0 {
		c.SensitiveApprovals = 1
	}
	if c.ReviewDays == 0 {
		c.ReviewDays = DefaultWorkloadReviewDays
	}
	if c.MaxPending == 0 {
		c.MaxPending = DefaultWorkloadMaxPending
	}
	if c.PendingTTL == 0 {
		c.PendingTTL = DefaultWorkloadPendingTTL
	}
	if c.RequestsPerMinute == 0 {
		c.RequestsPerMinute = DefaultWorkloadRequestsMin
	}
}

var workloadIssuerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// reservedClaimNames cannot be require_claims: the verifier checks them itself.
var reservedClaimNames = []string{"iss", "aud", "sub", "exp", "nbf", "iat", "jti"}

// Validate checks the block; a failure keeps the CA from starting. keycloakIssuer
// is keycloak.issuer, which issuers of kind keycloak use (an empty issuer
// there is filled in by FillKeycloak). A disabled block with no issuers is
// not checked further.
func (c *WorkloadConfig) Validate(keycloakIssuer string) error {
	if !c.Enabled && len(c.Issuers) == 0 {
		return nil
	}
	if c.MaxTTL < time.Duration(api.WorkloadTTLMinSeconds)*time.Second || c.MaxTTL > time.Duration(api.WorkloadTTLMaxSeconds)*time.Second {
		return fmt.Errorf("workload.max_ttl phải trong khoảng %ds..%ds, nhận %s", api.WorkloadTTLMinSeconds, api.WorkloadTTLMaxSeconds, c.MaxTTL)
	}
	if c.MaxTokenAge < time.Minute || c.MaxTokenAge > time.Hour {
		return fmt.Errorf("workload.max_token_age phải trong khoảng 1m..1h, nhận %s", c.MaxTokenAge)
	}
	if c.MaxServers < 1 || c.MaxServers > MaxWorkloadServersCeiling {
		return fmt.Errorf("workload.max_servers phải trong khoảng 1..%d, nhận %d", MaxWorkloadServersCeiling, c.MaxServers)
	}
	if c.SensitiveApprovals < 1 || c.SensitiveApprovals > MaxWorkloadSensitiveVotes {
		return fmt.Errorf("workload.sensitive_approvals phải trong khoảng 1..%d (số admin cần duyệt mục nhạy cảm), nhận %d",
			MaxWorkloadSensitiveVotes, c.SensitiveApprovals)
	}
	if c.ReviewDays < 1 || c.ReviewDays > 365 {
		return fmt.Errorf("workload.review_days phải trong khoảng 1..365, nhận %d", c.ReviewDays)
	}
	if c.MaxPending < 1 || c.MaxPending > 10000 {
		return fmt.Errorf("workload.max_pending phải trong khoảng 1..10000, nhận %d", c.MaxPending)
	}
	if c.PendingTTL < time.Hour || c.PendingTTL > 30*24*time.Hour {
		return fmt.Errorf("workload.pending_ttl phải trong khoảng 1h..720h, nhận %s", c.PendingTTL)
	}
	if c.RequestsPerMinute < 1 || c.RequestsPerMinute > 1000 {
		return fmt.Errorf("workload.requests_per_minute phải trong khoảng 1..1000, nhận %d", c.RequestsPerMinute)
	}
	if c.Enabled && len(c.Issuers) == 0 {
		return errors.New("workload.enabled: true nhưng workload.issuers rỗng: không có nguồn token nào được tin cậy")
	}
	names, urls := map[string]bool{}, map[string]bool{}
	for i, is := range c.Issuers {
		where := fmt.Sprintf("workload.issuers[%d] (%q)", i, is.Name)
		if !workloadIssuerNameRe.MatchString(is.Name) {
			return fmt.Errorf("%s: name phải khớp %s", where, workloadIssuerNameRe)
		}
		if names[is.Name] {
			return fmt.Errorf("%s: name trùng", where)
		}
		names[is.Name] = true
		if !authn.ValidIssuerKind(is.Kind) {
			return fmt.Errorf("%s: kind phải là github | gitlab | kubernetes | oidc | keycloak, nhận %q", where, is.Kind)
		}
		iss := is.Issuer
		if is.Kind == authn.IssuerKeycloak {
			if iss == "" {
				iss = keycloakIssuer
			} else if iss != keycloakIssuer {
				return fmt.Errorf("%s: kind keycloak dùng keycloak.issuer; để trống issuer hoặc đặt đúng %q", where, keycloakIssuer)
			}
		}
		if err := checkHTTPSIssuer(iss); err != nil {
			return fmt.Errorf("%s: issuer %w", where, err)
		}
		if urls[iss] {
			return fmt.Errorf("%s: issuer %q trùng với issuer khác (mỗi token chỉ thuộc một issuer)", where, iss)
		}
		urls[iss] = true
		if is.Audience == "" || strings.TrimSpace(is.Audience) != is.Audience || strings.ContainsAny(is.Audience, " \t\r\n") {
			return fmt.Errorf("%s: audience bắt buộc, không có khoảng trắng", where)
		}
		if authn.MultiTenantIssuer(is.Kind) && len(is.RequireClaims) == 0 {
			return fmt.Errorf("%s: kind %s dùng chung cho nhiều tổ chức nên bắt buộc require_claims không rỗng "+
				"(vd repository_owner: <tổ chức>); thiếu thì token của repo bên ngoài cũng tạo được hồ sơ chờ duyệt", where, is.Kind)
		}
		for k, v := range is.RequireClaims {
			if k == "" || v == "" || slices.Contains(reservedClaimNames, k) {
				return fmt.Errorf("%s: require_claims %q=%q không hợp lệ (khóa và giá trị không rỗng; %s do CA tự kiểm)",
					where, k, v, strings.Join(reservedClaimNames, ", "))
			}
		}
	}
	return nil
}

// checkHTTPSIssuer: an https URL with a host, no userinfo, query or fragment.
func checkHTTPSIssuer(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%q phải là URL https có host, không có userinfo, query hay fragment", raw)
	}
	return nil
}

// FillKeycloak sets the issuer of kind-keycloak entries to keycloak.issuer
// when left empty. config.Load calls it before Validate.
func (c *WorkloadConfig) FillKeycloak(keycloakIssuer string) {
	for i := range c.Issuers {
		if c.Issuers[i].Kind == authn.IssuerKeycloak && c.Issuers[i].Issuer == "" {
			c.Issuers[i].Issuer = keycloakIssuer
		}
	}
}

// AuthnIssuers converts the issuers for authn.NewWorkloadVerifier.
func (c *WorkloadConfig) AuthnIssuers() []authn.WorkloadIssuer {
	out := make([]authn.WorkloadIssuer, 0, len(c.Issuers))
	for _, is := range c.Issuers {
		out = append(out, authn.WorkloadIssuer{Name: is.Name, Kind: is.Kind, Issuer: is.Issuer, Audience: is.Audience,
			RequireClaims: is.RequireClaims})
	}
	return out
}

// IssuerConfig returns the issuer named name.
func (c *WorkloadConfig) IssuerConfig(name string) (WorkloadIssuerConfig, bool) {
	for _, is := range c.Issuers {
		if is.Name == name {
			return is, true
		}
	}
	return WorkloadIssuerConfig{}, false
}

// ---- refusals ----

var (
	// ErrWorkloadNotActive: the workload is not active, or its review is overdue.
	ErrWorkloadNotActive = errors.New("policy: workload chưa được duyệt, đang bị tạm ngưng/từ chối, hoặc đã quá hạn xem lại")
	// ErrWorkloadIdentity: the token's issuer, sub or a pinned claim differs
	// from the registered identity.
	ErrWorkloadIdentity = errors.New("policy: token không khớp danh tính workload đã đăng ký (issuer, sub hoặc claim ghim)")
	// ErrWorkloadClaim: a require_claims claim of the issuer is missing or different.
	ErrWorkloadClaim = errors.New("policy: token thiếu hoặc sai claim bắt buộc của issuer (require_claims)")
	// ErrWorkloadSubject: the sub is forbidden for the issuer kind or malformed.
	ErrWorkloadSubject = errors.New("policy: sub không được phép cho loại issuer này (GitHub :pull_request, ký tự đại diện, ký tự điều khiển)")
	// ErrWorkloadClientReserved: a keycloak workload points at a node, host,
	// admin or user client, or the client cannot be determined.
	ErrWorkloadClientReserved = errors.New("policy: client Keycloak của workload đang dùng cho node, host, admin hoặc người dùng, hoặc không xác định được client")
	// ErrAccessNotApproved: the entry is not approved, expired, changed
	// after approval (digest) or its profile is gone.
	ErrAccessNotApproved = errors.New("policy: mục quyền chưa được duyệt, đã hết hạn, đã bị đổi sau khi duyệt, hoặc profile không còn")
	// ErrAccessTooWeak: a sensitive entry lacks what the policy demands.
	ErrAccessTooWeak = errors.New("policy: mục quyền nhạy cảm thiếu điều kiện bắt buộc (server tường minh, profile cố định không terminal, ghim workflow, TTL ngắn)")
	// ErrServerNotCovered: a requested server is outside the entry or no
	// principal can be given for it.
	ErrServerNotCovered = errors.New("policy: server yêu cầu không thuộc mục quyền, không có account này, hoặc là principal nhạy cảm của mục không nhạy cảm")
	// ErrWorkloadTooManyServers: more servers than workload.max_servers.
	ErrWorkloadTooManyServers = errors.New("policy: yêu cầu quá nhiều server")
	// ErrNarrowWidens: an approval tried to widen an entry.
	ErrNarrowWidens = errors.New("policy: khi duyệt chỉ được thu hẹp mục quyền, không được mở rộng")
	// ErrApprovalNote: the approval note is missing, too short or has
	// control/invisible characters.
	ErrApprovalNote = errors.New("policy: ghi chú duyệt thiếu, quá ngắn hoặc chứa ký tự điều khiển/ẩn")
)

// ---- identity of a workload ----

// ValidWorkloadSubject checks a subject an administrator or the CA is about to
// register: non-empty, bounded, no wildcard (matching is exact), no control, format
// (bidi, zero-width) or invalid UTF-8 characters (L-b), and not forbidden for the issuer kind (GitHub pull_request).
func ValidWorkloadSubject(kind, sub string) error {
	if sub == "" || len(sub) > 512 || !utf8.ValidString(sub) || strings.ContainsAny(sub, "*?[") ||
		strings.IndexFunc(sub, func(r rune) bool {
			return unicode.IsControl(r) || unicode.IsSpace(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r)
		}) >= 0 {
		return ErrWorkloadSubject
	}
	if err := authn.CheckWorkloadSubject(kind, sub); err != nil {
		return ErrWorkloadSubject
	}
	return nil
}

// CheckWorkloadBinding checks an identity about to be registered, approved or
// used: a known issuer, an allowed subject, well-formed pinned claims and,
// for kind keycloak, a client that is not reserved. azp is the Keycloak
// client of the token (or the pinned azp claim); reserved maps client IDs
// that are nodes, hosts, admin or user clients to what they are.
func (c *WorkloadConfig) CheckWorkloadBinding(issuer, subject string, claims map[string]string, azp string, reserved map[string]string) error {
	is, ok := c.IssuerConfig(issuer)
	if !ok {
		return ErrWorkloadIdentity
	}
	if err := ValidWorkloadSubject(is.Kind, subject); err != nil {
		return err
	}
	for k, v := range claims {
		if k == "" || len(k) > 100 || len(v) > 1000 || slices.Contains(reservedClaimNames, k) {
			return ErrWorkloadIdentity
		}
		// Refused, never cleaned: a cleaned value would no longer equal the
		// token's claim (L2).
		if hasInvisible(k) || hasInvisible(v) {
			return ErrWorkloadIdentity
		}
	}
	if is.Kind == authn.IssuerKeycloak {
		if azp == "" {
			return ErrWorkloadClientReserved
		}
		if _, bad := reserved[azp]; bad {
			return ErrWorkloadClientReserved
		}
	}
	return nil
}

// hasInvisible reports a control or format (Cf: bidi overrides, zero-width)
// character, or invalid UTF-8: such a value looks like another one on the
// approval screen.
func hasInvisible(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return true
		}
	}
	return false
}

// MatchPinnedClaims is the exact comparison of the claims pinned on the
// workload against a verified token (only a string equals a string). The
// same rule gates enroll, me and signing (M3).
func MatchPinnedClaims(w *registry.Workload, tok *authn.WorkloadIdentity) error {
	for k, want := range w.Claims {
		if got, ok := tok.StringClaim(k); !ok || got != want {
			return ErrWorkloadIdentity
		}
	}
	return nil
}

// ---- classification ----

// ClassifyWorkloadAccess computes Sensitive for an entry from the servers its
// target covers (that have the account): root anywhere, prod servers and
// policy.sensitive patterns. The caller never supplies it. reasons are
// short, stable keys ("root", "prod:<server>", "pattern:<principal>") for
// the approval screen.
func (c *Config) ClassifyWorkloadAccess(account string, servers []*registry.Server) (sensitive bool, reasons []string) {
	if account == RootAccount {
		reasons = append(reasons, "root")
	}
	for _, s := range servers {
		if !s.HasAccount(account) {
			continue
		}
		switch {
		case s.Env == registry.EnvProd:
			reasons = append(reasons, "prod:"+s.Name)
		case matches(api.ServerPrincipal(s.Name, account), c.Sensitive):
			reasons = append(reasons, "pattern:"+api.ServerPrincipal(s.Name, account))
		}
	}
	sort.Strings(reasons)
	return len(reasons) > 0, reasons
}

// workflowPinClaim names the claim that must be pinned on the workload of a
// sensitive entry for issuer kind: the workflow file (GitHub, GitLab). Other
// kinds identify the workload by an exact sub (a service account), which is
// already pinned.
func workflowPinClaim(kind string) string {
	switch kind {
	case authn.IssuerGitHub:
		return "job_workflow_ref"
	case authn.IssuerGitLab:
		return "ci_config_ref_uri"
	}
	return ""
}

// CheckWorkloadAccessShape applies the rules a sensitive entry must meet to
// be approved and to sign (docs section 5.2): one explicit server, a fixed
// profile (no shell), a pinned workflow, a TTL within policy.sensitive_ttl.
// Non-sensitive entries have no shape requirement here. An entry failing it
// can neither be approved nor sign, even if it reached the database.
func (c *Config) CheckWorkloadAccessShape(wc *WorkloadConfig, w *registry.Workload, a *registry.WorkloadAccess) error {
	if !a.Sensitive {
		return nil
	}
	if a.Target() != registry.TargetServer || a.ServerID == "" || a.Profile == "" || a.ProfileVersion < 1 {
		return ErrAccessTooWeak
	}
	if time.Duration(a.TTLSecs)*time.Second > c.SensitiveTTL {
		return ErrAccessTooWeak
	}
	is, ok := wc.IssuerConfig(w.Issuer)
	if !ok {
		return ErrWorkloadIdentity
	}
	if pin := workflowPinClaim(is.Kind); pin != "" && w.Claims[pin] == "" {
		return ErrAccessTooWeak
	}
	return nil
}

// CheckSensitiveProfile applies the profile rules of a sensitive entry: a
// fixed argv (an empty argv is a shell) and no terminal (W5-M3: a command with
// a pty can be interactive, so permit-pty is never granted to a sensitive
// entry). Non-sensitive entries have no rule here.
func CheckSensitiveProfile(a *registry.WorkloadAccess, prof *registry.ExecProfile) error {
	if !a.Sensitive {
		return nil
	}
	if prof == nil || len(prof.Argv) == 0 || prof.PTY {
		return ErrAccessTooWeak
	}
	return nil
}

// ---- approved digest ----

const digestVersion = "sshtrust-workload-approval-v1"

type digestTarget struct {
	Type string `json:"type"`
	ID   string `json:"id"`
}

type digestProfile struct {
	Name       string                        `json:"name"`
	Version    int                           `json:"version"`
	Argv       []string                      `json:"argv"`
	Params     map[string]registry.ExecParam `json:"params"`
	PTY        bool                          `json:"pty"`
	MaxRuntime int                           `json:"max_runtime"`
}

type digestDoc struct {
	V             string            `json:"v"`
	WorkloadID    string            `json:"workload_id"`
	Issuer        string            `json:"issuer"`
	Subject       string            `json:"subject"`
	Claims        map[string]string `json:"claims"`
	WorkloadCIDRs []string          `json:"workload_source_cidrs"`
	AccessID      string            `json:"access_id"`
	AccessName    string            `json:"access_name"`
	Target        digestTarget      `json:"target"`
	Account       string            `json:"account"`
	Profile       *digestProfile    `json:"profile"`
	TTLSecs       int               `json:"ttl_secs"`
	CIDRs         []string          `json:"source_cidrs"`
	Sensitive     bool              `json:"sensitive"`
	ExpiresAt     *string           `json:"expires_at"`
}

// normCIDRs returns the masked, sorted, de-duplicated spelling of cidrs; an
// entry that does not parse is kept as is (it can never match anything).
func normCIDRs(cidrs []string) []string {
	out := make([]string, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			c = p.Masked().String()
		}
		out = append(out, c)
	}
	sort.Strings(out)
	return slices.Compact(out)
}

// CanonicalApproval returns the canonical JSON (fixed field order, sorted map
// keys, normalised CIDRs, UTC times) of everything an approval covers: the
// workload identity (id, issuer, sub, pinned claims, its source CIDRs), the
// entry (target type and id, account, TTL, CIDRs, sensitive, expiry) and the
// exact content of the profile it pins (argv, params, pty, max runtime).
// p is nil when the entry has no profile.
func CanonicalApproval(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) []byte {
	d := digestDoc{
		V: digestVersion, WorkloadID: w.ID, Issuer: w.Issuer, Subject: w.Subject,
		Claims: map[string]string{}, WorkloadCIDRs: normCIDRs(w.SourceCIDRs),
		AccessID: a.ID, AccessName: a.Name, Account: a.Account, TTLSecs: a.TTLSecs,
		CIDRs: normCIDRs(a.SourceCIDRs), Sensitive: a.Sensitive,
	}
	for k, v := range w.Claims {
		d.Claims[k] = v
	}
	switch a.Target() {
	case registry.TargetServer:
		d.Target = digestTarget{"server", a.ServerID}
	case registry.TargetServerGroup:
		d.Target = digestTarget{"server_group", a.GroupID}
	case registry.TargetTag:
		d.Target = digestTarget{"tag", a.Tag}
	}
	if a.ExpiresAt != nil {
		s := a.ExpiresAt.UTC().Format(time.RFC3339Nano)
		d.ExpiresAt = &s
	}
	if a.Profile != "" {
		dp := &digestProfile{Name: a.Profile, Version: a.ProfileVersion, Argv: []string{}, Params: map[string]registry.ExecParam{}}
		if p != nil {
			dp.Name, dp.Version = p.Name, p.Version
			if p.Argv != nil {
				dp.Argv = p.Argv
			}
			for k, v := range p.Params {
				dp.Params[k] = v
			}
			dp.PTY, dp.MaxRuntime = p.PTY, p.MaxRuntime
		}
		d.Profile = dp
	}
	b, err := json.Marshal(d)
	if err != nil { // only strings, ints, bools and maps of them
		panic(err)
	}
	return b
}

// ApprovedDigest is hex(SHA-256(CanonicalApproval)): what an administrator's
// vote carries and what the CA recomputes at signing. It implements
// registry.DigestFunc. When the entry names a profile but p is nil or another
// version, the digest is computed over the named profile with no content, so
// it matches nothing that was ever approved.
func ApprovedDigest(w *registry.Workload, a *registry.WorkloadAccess, p *registry.ExecProfile) string {
	if a.Profile != "" && (p == nil || p.Name != a.Profile || p.Version != a.ProfileVersion) {
		p = nil
	}
	sum := sha256.Sum256(CanonicalApproval(w, a, p))
	return hex.EncodeToString(sum[:])
}

// ---- narrowing at approval ----

// NarrowOnly refuses an approval that widens an entry. Allowed, each only
// narrower: a lower TTL, an earlier (or newly set) expires_at, CIDRs inside
// the old ones (any when there were none), a group/tag entry narrowed to one
// server it covers (serverCoveredByOld), a free shell narrowed to a profile.
// The account never changes; a profile is never swapped for another or
// another version (create a new entry instead).
func NarrowOnly(old, narrowed *registry.WorkloadAccess, serverCoveredByOld bool) error {
	if narrowed == nil || narrowed.Account != old.Account {
		return ErrNarrowWidens
	}
	switch {
	case narrowed.Target() == old.Target() && narrowed.ServerID == old.ServerID && narrowed.GroupID == old.GroupID && narrowed.Tag == old.Tag:
	case old.Target() != registry.TargetServer && narrowed.Target() == registry.TargetServer && narrowed.ServerID != "" && serverCoveredByOld:
	default:
		return ErrNarrowWidens
	}
	switch {
	case narrowed.Profile == old.Profile && narrowed.ProfileVersion == old.ProfileVersion:
	case old.Profile == "" && narrowed.Profile != "" && narrowed.ProfileVersion >= 1:
	default:
		return ErrNarrowWidens
	}
	if narrowed.TTLSecs > old.TTLSecs || narrowed.TTLSecs < api.WorkloadTTLMinSeconds {
		return ErrNarrowWidens
	}
	if old.ExpiresAt != nil && (narrowed.ExpiresAt == nil || narrowed.ExpiresAt.After(*old.ExpiresAt)) {
		return ErrNarrowWidens
	}
	if len(old.SourceCIDRs) > 0 {
		if len(narrowed.SourceCIDRs) == 0 {
			return ErrNarrowWidens
		}
		for _, n := range narrowed.SourceCIDRs {
			np, err := netip.ParsePrefix(n)
			if err != nil || !withinAny(np, old.SourceCIDRs) {
				return ErrNarrowWidens
			}
		}
	}
	return nil
}

// withinAny reports whether p lies inside one of cidrs.
func withinAny(p netip.Prefix, cidrs []string) bool {
	for _, c := range cidrs {
		q, err := netip.ParsePrefix(c)
		if err == nil && q.Bits() <= p.Bits() && q.Contains(p.Addr()) {
			return true
		}
	}
	return false
}

// ValidApprovalNote checks the note of an approval. Sensitive entries need at
// least api.WorkloadApprovalNoteMin meaningful characters. No control or
// invisible formatting characters (the note is shown to other administrators).
func ValidApprovalNote(note string, sensitive bool) error {
	if !utf8.ValidString(note) || utf8.RuneCountInString(note) > 500 ||
		strings.IndexFunc(note, func(r rune) bool { return unicode.IsControl(r) && r != '\n' || unicode.Is(unicode.Cf, r) }) >= 0 {
		return ErrApprovalNote
	}
	if sensitive && registry.NoteMeaningfulRunes(strings.TrimSpace(note)) < api.WorkloadApprovalNoteMin {
		return ErrApprovalNote
	}
	return nil
}

// ---- claims shown to administrators ----

// seenClaimNames: the only claims copied from a verified token into
// workloads.seen_claims and audit. Several values (a branch name) are chosen
// by people outside the organisation.
var seenClaimNames = []string{"repository", "run_id", "job_workflow_ref", "ref", "sha", "actor", "pipeline_id",
	"azp", "client_id", "namespace_path", "project_path", "ci_config_ref_uri"}

// MaxSeenClaimLen bounds one stored claim value.
const MaxSeenClaimLen = 200

// SanitizeClaimValue makes an untrusted value safe to store and display:
// invalid UTF-8, control, invisible formatting (bidi) characters and
// newlines are dropped, then it is cut at MaxSeenClaimLen characters.
func SanitizeClaimValue(s string) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "") {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			continue
		}
		if n++; n > MaxSeenClaimLen {
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}

// SanitizeSeenClaims copies the whitelisted claims of a verified token as
// sanitized strings (numbers such as run_id are formatted, other types dropped).
func SanitizeSeenClaims(claims map[string]any) map[string]string {
	out := map[string]string{}
	for _, name := range seenClaimNames {
		switch v := claims[name].(type) {
		case string:
			if s := SanitizeClaimValue(v); s != "" {
				out[name] = s
			}
		case float64:
			out[name] = strconv.FormatFloat(v, 'f', -1, 64)
		}
	}
	return out
}

// ---- the decision ----

// WorkloadInput is everything DecideWorkload reads. The caller loads each
// from the store right before calling and rechecks after recording the
// certificate (see docs section 5.2 step 6).
type WorkloadInput struct {
	// Token: the verified token of this request.
	Token    *authn.WorkloadIdentity
	Workload *registry.Workload
	Access   *registry.WorkloadAccess
	// Servers: the servers the request asks for, loaded from the registry.
	Servers []*registry.Server
	// Profile: the exec profile the entry pins; nil for a shell entry.
	Profile *registry.ExecProfile
	// Reserved: Keycloak client IDs that are nodes, hosts, admin or user
	// clients (kind keycloak workloads must not use them).
	Reserved map[string]string
	Now      time.Time
}

// WorkloadDecision is what to put in the certificate.
type WorkloadDecision struct {
	Principals []string // "<server>:<account>", sorted
	Servers    []string // server names signed, sorted
	// Dropped: requested servers whose principal was left out because it is
	// sensitive and the entry is not (audit it; never silent).
	Dropped      []string
	TTL          time.Duration
	SourceAddr   string // comma-separated CIDRs; "" = none
	ForceCommand string // "" = shell entry
	// Extensions is never nil: an empty map means "no extensions", it must
	// not fall back to the signer's defaults (which allow agent forwarding).
	Extensions map[string]string
	Sensitive  bool
	Digest     string
}

// DecideWorkload decides whether the token holder may get a certificate for the
// requested servers and with what content (docs section 5.2):
//  1. the workload is active, within its review, and the token matches its
//     identity exactly (issuer, sub, pinned claims, issuer require_claims);
//  2. the entry is approved, not expired, its content still hashes to the
//     digest that was approved, and its profile still exists;
//  3. every requested server is in the entry's target and has the account;
//     a non-sensitive entry never yields a sensitive principal (computed now:
//     a server that turned prod drops out);
//  4. a sensitive entry has the required shape;
//  5. TTL = min(entry, workload.max_ttl, entry expiry, review due,
//     sensitive_ttl for a sensitive entry); source-address is the
//     intersection of the CIDRs; force-command and extensions follow the profile.
func DecideWorkload(wc *WorkloadConfig, pol *Config, in WorkloadInput) (*WorkloadDecision, error) {
	w, a, tok, now := in.Workload, in.Access, in.Token, in.Now
	if w == nil || a == nil || tok == nil || wc == nil || pol == nil {
		return nil, ErrWorkloadNotActive
	}
	// 1. the workload and the token.
	if w.Status != registry.WorkloadActive || w.ReviewDue == nil || !w.ReviewDue.After(now) {
		return nil, ErrWorkloadNotActive
	}
	is, ok := wc.IssuerConfig(w.Issuer)
	if !ok || tok.Issuer != w.Issuer || tok.Subject != w.Subject {
		return nil, ErrWorkloadIdentity
	}
	for k, want := range is.RequireClaims {
		if got, ok := tok.StringClaim(k); !ok || got != want {
			return nil, ErrWorkloadClaim
		}
	}
	if err := MatchPinnedClaims(w, tok); err != nil {
		return nil, err
	}
	azp, _ := tok.StringClaim("azp")
	if err := wc.CheckWorkloadBinding(w.Issuer, w.Subject, w.Claims, azp, in.Reserved); err != nil {
		return nil, err
	}
	// 2. the entry.
	if a.WorkloadID != w.ID || a.Status != registry.AccessApproved || !a.ActiveAt(now) || a.ApprovedDigest == "" {
		return nil, ErrAccessNotApproved
	}
	if a.Profile != "" && (in.Profile == nil || in.Profile.Name != a.Profile || in.Profile.Version != a.ProfileVersion) {
		return nil, ErrAccessNotApproved
	}
	digest := ApprovedDigest(w, a, in.Profile)
	if digest != a.ApprovedDigest {
		return nil, ErrAccessNotApproved
	}
	// 4. the shape of a sensitive entry (also guards a database row written by hand).
	if err := pol.CheckWorkloadAccessShape(wc, w, a); err != nil {
		return nil, err
	}
	// A profile with no argv is an interactive shell: on a sensitive entry that
	// would be the free shell the shape rule forbids, under another name.
	// A pty profile is refused too (W5-M3): permit-pty never reaches a sensitive entry.
	if err := CheckSensitiveProfile(a, in.Profile); err != nil {
		return nil, err
	}
	// 3. servers and principals.
	if len(in.Servers) == 0 {
		return nil, ErrServerNotCovered
	}
	if len(in.Servers) > wc.MaxServers {
		return nil, ErrWorkloadTooManyServers
	}
	seen := map[string]bool{}
	d := &WorkloadDecision{Digest: digest, Sensitive: a.Sensitive}
	for _, s := range in.Servers {
		if s == nil || seen[s.ID] || !a.Covers(s) || !s.HasAccount(a.Account) {
			return nil, ErrServerNotCovered
		}
		seen[s.ID] = true
		if !a.Sensitive && pol.ServerSensitive(s, a.Account) {
			d.Dropped = append(d.Dropped, s.Name)
			continue
		}
		d.Servers = append(d.Servers, s.Name)
		d.Principals = append(d.Principals, api.ServerPrincipal(s.Name, a.Account))
	}
	if len(d.Principals) == 0 {
		return nil, ErrServerNotCovered
	}
	sort.Strings(d.Servers)
	sort.Strings(d.Principals)
	sort.Strings(d.Dropped)
	// 5. lifetime, source addresses, command, extensions.
	ttl := minDur(time.Duration(a.TTLSecs)*time.Second, wc.MaxTTL)
	if a.ExpiresAt != nil {
		ttl = minDur(ttl, a.ExpiresAt.Sub(now))
	}
	ttl = minDur(ttl, w.ReviewDue.Sub(now))
	if a.Sensitive {
		ttl = minDur(ttl, pol.SensitiveTTL)
	}
	if ttl <= 0 {
		return nil, ErrAccessNotApproved
	}
	d.TTL = ttl
	cidrs, ok := IntersectCIDRs(w.SourceCIDRs, a.SourceCIDRs)
	if !ok {
		return nil, ErrAccessNotApproved
	}
	d.SourceAddr = strings.Join(cidrs, ",")
	d.Extensions = map[string]string{}
	if a.Profile == "" {
		d.Extensions["permit-pty"] = "" // a free shell needs a terminal
	} else {
		d.ForceCommand = api.WorkloadForceCommand(in.Profile.Name, in.Profile.Version)
		if in.Profile.PTY && !a.Sensitive {
			d.Extensions["permit-pty"] = ""
		}
	}
	return d, nil
}

// IntersectCIDRs returns the source-address list for two CIDR sets, each
// possibly empty (= unrestricted): both empty gives none; one empty gives the
// other; otherwise the pairwise intersection (the narrower of two overlapping
// prefixes). ok is false when both are set and do not overlap: nothing may be
// issued then, since an empty list would mean "anywhere".
func IntersectCIDRs(a, b []string) (cidrs []string, ok bool) {
	pa, pb := parsePrefixes(a), parsePrefixes(b)
	if len(pa) != len(a) || len(pb) != len(b) {
		return nil, false // an unparsable CIDR is never silently dropped
	}
	switch {
	case len(pa) == 0 && len(pb) == 0:
		return nil, true
	case len(pa) == 0:
		return prefixStrings(pb), true
	case len(pb) == 0:
		return prefixStrings(pa), true
	}
	var out []netip.Prefix
	for _, p := range pa {
		for _, q := range pb {
			switch {
			case p.Bits() <= q.Bits() && p.Contains(q.Addr()):
				out = append(out, q)
			case q.Bits() < p.Bits() && q.Contains(p.Addr()):
				out = append(out, p)
			}
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return prefixStrings(out), true
}

func parsePrefixes(in []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range in {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
		}
	}
	return out
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	sort.Strings(out)
	return slices.Compact(out)
}
