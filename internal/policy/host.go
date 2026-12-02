package policy

import (
	"errors"
	"fmt"
	"net"
	"path"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// HostRule authorises one sshtrust-node identity to obtain host certificates.
//
// Nodes authenticate with a Keycloak confidential client using the OAuth
// client-credentials grant; Client is that client's ID (the token's `azp`).
// Hostnames are glob patterns evaluated label by label: `*` never crosses a
// dot, so "*.prod.evg.internal" matches "db1.prod.evg.internal" but not
// "a.db1.prod.evg.internal".
//
// Recommended production model: one Keycloak client per node, and each rule
// lists only that node's exact hostnames. Proof of possession only proves the
// node holds the key being certified, not that it owns the hostname, so a
// wildcard shared by many nodes means one compromised node (root can read the
// client secret) can obtain certificates for every host in the zone and MITM
// them. Wildcards stay allowed (dev needs them) but HostWarnings reports them.
//
// Subject, when set, pins the rule to the `sub` of the client's
// service-account user in Keycloak, so a token for any other subject — e.g. a
// human whose username happens to be "service-account-<client>" — is refused.
// The node client should also have Standard Flow and Direct Access Grants
// disabled so that only client-credentials tokens can carry its azp.
type HostRule struct {
	Client    string   `yaml:"client"`
	Subject   string   `yaml:"subject,omitempty"`
	Hostnames []string `yaml:"hostnames"`
}

// HostDecision is the host certificate the CA will sign.
type HostDecision struct {
	Hostnames []string
	TTL       time.Duration
	// Source is the authorisation that allowed it: SourceServerRegistry or
	// SourcePolicyHosts.
	Source string
	// Server is the registry server whose hostname was certified
	// (SourceServerRegistry only).
	Server string
	// SubjectPinned: the node's service-account sub was checked against a
	// pinned value (server registry node_client_sub, or HostRule.Subject).
	SubjectPinned bool
}

// Decision sources of host certificates (audit detail "source").
const (
	// SourceServerRegistry: the node's server in the registry (node_client =
	// azp) and policy.host_allow.
	SourceServerRegistry = "server_registry"
	// SourcePolicyHosts: a static policy.hosts rule.
	SourcePolicyHosts = "policy_hosts"
)

// HostError is a host certificate refusal attributed to one source; it
// unwraps to the underlying Err* value.
type HostError struct {
	Source        string
	Server        string // SourceServerRegistry only
	SubjectPinned bool
	// ServerOwned: the token's identity was verified against Server (same
	// client and, when pinned, the same sub) before this refusal. Only then
	// may the wire response name the server (L7); Server alone is for audit.
	ServerOwned bool
	Err         error
}

func (e *HostError) Error() string { return e.Err.Error() }
func (e *HostError) Unwrap() error { return e.Err }

const (
	// DefaultHostTTL: host certs live 30 days and are renewed by sshtrust-node.
	DefaultHostTTL = 30 * 24 * time.Hour
	// MaxHostTTL bounds misconfiguration; host certs are not on the KRL yet.
	MaxHostTTL = 90 * 24 * time.Hour
	// MaxHostnames bounds the principals of a single host certificate.
	MaxHostnames = 16
	// serviceAccountPrefix is how Keycloak names the user behind a client's
	// service account ("service-account-<client-id>", lowercased).
	serviceAccountPrefix = "service-account-"
)

var (
	ErrNotNodeIdentity  = errors.New("policy: token không phải service account của sshtrust-node")
	ErrNodeSubject      = errors.New("policy: sub của token không khớp service account đã cấu hình cho node")
	ErrUnknownNode      = errors.New("policy: node chưa được cấp quyền xin host certificate")
	ErrNoHostnames      = errors.New("policy: thiếu hostnames")
	ErrTooManyHostnames = fmt.Errorf("policy: tối đa %d hostnames", MaxHostnames)
	ErrBadHostname      = errors.New("policy: hostname không hợp lệ")
	ErrHostNotAllowed   = errors.New("policy: hostname nằm ngoài phạm vi được phép của node")
	// ErrNodeTokenRotated: the token was issued before (or in the same second
	// as) the last rotation of the node client's secret, or carries no iat.
	ErrNodeTokenRotated = errors.New("policy: token cấp trước khi xoay secret của client node; hãy xin token mới bằng secret mới")

	// ErrHostAllowOff: the node is bound to a registry server but
	// policy.host_allow is empty, so that path is disabled (fail closed).
	ErrHostAllowOff = errors.New("policy: CA chưa cấu hình policy.host_allow nên node gắn với server trong registry chưa xin được host certificate")
	// ErrServerHostname: the registry server's hostname is empty or invalid.
	ErrServerHostname = errors.New("policy: hostname của server trong registry không hợp lệ")
	// ErrServerHostNotAllowed: the registry server's hostname is outside
	// policy.host_allow.
	ErrServerHostNotAllowed = errors.New("policy: hostname của server nằm ngoài policy.host_allow của CA")
	// ErrServerHostShared: another server with a different node has the same
	// hostname, so which node owns it is ambiguous.
	ErrServerHostShared = errors.New("policy: hostname của server trùng với server khác có node riêng hoặc nằm trong policy.hosts của node khác; CA không cấp host certificate khi không rõ node nào sở hữu hostname")
)

// IsServiceAccount reports whether id looks like a client-credentials token:
// Keycloak sets azp to the client and names the service-account user after it
// ("service-account-<client>"). When the token carries Keycloak's client ID
// claim (`client_id` since Keycloak 20, `clientId` before) it must equal azp.
//
// This is a heuristic on its own: a human whose username is literally
// "service-account-<client>" and who can obtain a token through the node
// client would pass. Defence in depth: pin the service account's sub
// (HostRule.Subject, or the server's node_client_sub recorded when the CA
// provisioned the client), and disable Standard Flow / Direct Access Grants on
// node clients in Keycloak.
func IsServiceAccount(id *authn.Identity) bool {
	if id == nil || id.AuthorizedParty == "" ||
		id.PreferredUsername != serviceAccountPrefix+strings.ToLower(id.AuthorizedParty) {
		return false
	}
	if id.ClientID != "" && id.ClientID != id.AuthorizedParty {
		return false
	}
	if id.LegacyClientID != "" && id.LegacyClientID != id.AuthorizedParty {
		return false
	}
	return true
}

// NodeOwnsServer reports whether the node identity id serves sv: sv's
// node_client is the token's azp and, when the CA pinned the client's
// service-account sub (sv.NodeClientSub), the token's sub is that one. It does
// not check IsServiceAccount.
func NodeOwnsServer(id *authn.Identity, sv *registry.Server) bool {
	return id != nil && sv != nil && sv.NodeClient != "" && sv.NodeClient == id.AuthorizedParty &&
		(sv.NodeClientSub == "" || sv.NodeClientSub == id.Subject)
}

// NodeTokenRotationSkew is the safety margin of NodeTokenPredatesRotation
// (R3-01). iat comes from Keycloak's clock, the rotation mark from the CA's.
// When Keycloak runs ahead of the CA by d, a token made with the old secret
// just before the rotation has iat up to mark+d, so comparing with the mark
// alone would let it through (and certs requested with it after the
// revocation sweep never reach the KRL). The margin errs on the strict side:
// tokens issued up to this long after the mark are refused too, which only
// costs a fresh token a short wait (the node asks again). 60s: far above the
// millisecond skew of NTP-synchronised hosts, and short enough that the
// price (a refused new token for about a minute after a rotation, which the
// admin spends handing the new secret to the node anyway) stays small.
const NodeTokenRotationSkew = 60 * time.Second

// NodeTokenPredatesRotation reports whether id, a token of the node client of
// sv, must be treated as issued before the secret of that client was last
// rotated (sv.NodeClientRotatedAt, R2-01): an access token stays valid
// offline until exp, so whoever held the old secret could otherwise keep
// using a token obtained with it. False when sv was never rotated. Once it
// was, a token without iat counts as stale (fail closed), and so does
// iat <= floor(mark) + NodeTokenRotationSkew in whole seconds: the mark is
// rounded down (a token issued in the second of the rotation never slips
// through) and the skew covers a Keycloak clock ahead of the CA's (R3-01).
// Callers check NodeOwnsServer first.
func NodeTokenPredatesRotation(id *authn.Identity, sv *registry.Server) bool {
	if id == nil || sv == nil || sv.NodeClientRotatedAt.IsZero() {
		return false
	}
	return id.IssuedAt <= 0 || id.IssuedAt <= sv.NodeClientRotatedAt.Unix()+int64(NodeTokenRotationSkew/time.Second)
}

// DecideHost is DecideHostWith without registry servers (policy.hosts only).
func (c *Config) DecideHost(id *authn.Identity, requested []string) (*HostDecision, error) {
	return c.DecideHostWith(id, requested, nil)
}

// DecideHostWith checks that the node identity may obtain a host certificate
// for every requested hostname. All hostnames must be allowed; nothing is
// dropped silently, so a misconfigured node fails loudly.
//
// Two independent sources, each checked in full on its own (the request must
// satisfy one of them entirely; names are never combined across sources):
//
//   - policy.hosts (SourcePolicyHosts): static rules for the token's client,
//     as before;
//   - the server registry (SourceServerRegistry): the one server in servers
//     whose node_client is the token's azp. The node may obtain a certificate
//     for exactly that server's hostname, which must match policy.host_allow,
//     must not be shared with a server served by another node, and — when the
//     CA pinned the client's service-account sub — the token's sub must match.
//     Disabled (ErrHostAllowOff) while host_allow is empty.
//
// servers is read on every request, so adding a server, changing its
// hostname or node_client, or deleting it takes effect immediately.
//
// DecideHostWith uses only the static policy.host_allow (c.HostAllow); the CA
// calls DecideHostIn with the effective list (EffectiveHostAllow: static ∪
// patterns added through the admin API).
func (c *Config) DecideHostWith(id *authn.Identity, requested []string, servers []*registry.Server) (*HostDecision, error) {
	return c.DecideHostIn(id, requested, servers, c.HostAllow)
}

// DecideHostIn is DecideHostWith with allow as the effective host_allow list
// (read by the caller on every request; never stored in c, which is shared
// between goroutines). Empty allow = the registry path is off (fail closed).
func (c *Config) DecideHostIn(id *authn.Identity, requested []string, servers []*registry.Server, allow []string) (*HostDecision, error) {
	if !IsServiceAccount(id) {
		return nil, ErrNotNodeIdentity
	}
	var sv *registry.Server
	for _, s := range servers {
		if s.NodeClient != "" && s.NodeClient == id.AuthorizedParty {
			if sv != nil { // node_client is unique in the store; never guess
				return nil, &HostError{Source: SourceServerRegistry, Err: ErrServerHostShared}
			}
			sv = s
		}
	}
	// A token of this client issued before the secret was rotated is refused
	// whichever source would have allowed it: same client, same secret.
	if sv != nil && NodeOwnsServer(id, sv) && NodeTokenPredatesRotation(id, sv) {
		return nil, &HostError{Source: SourceServerRegistry, Server: sv.Name,
			SubjectPinned: sv.NodeClientSub != "" || c.staticSubject(id.AuthorizedParty) != "", Err: ErrNodeTokenRotated}
	}
	static := false
	for _, r := range c.Hosts {
		if r.Client == id.AuthorizedParty {
			static = true
			break
		}
	}
	if !static && sv == nil {
		return nil, ErrUnknownNode
	}
	var staticErr error
	if static {
		d, err := c.decideStatic(id, requested)
		if err == nil {
			return d, nil
		}
		staticErr = err
		if sv == nil {
			return nil, err
		}
	}
	d, err := c.decideServer(id, requested, sv, servers, allow)
	if err == nil {
		return d, nil
	}
	// The registry path being switched off says nothing about this node;
	// the static rule's reason is the useful one then.
	if staticErr != nil && errors.Is(err, ErrHostAllowOff) {
		return nil, staticErr
	}
	return nil, err
}

// decideStatic applies the policy.hosts rules of id's client (at least one).
func (c *Config) decideStatic(id *authn.Identity, requested []string) (*HostDecision, error) {
	var patterns []string
	pinned := false
	for _, r := range c.Hosts {
		if r.Client != id.AuthorizedParty {
			continue
		}
		pinned = pinned || r.Subject != ""
		if r.Subject != "" && r.Subject != id.Subject {
			continue
		}
		patterns = append(patterns, r.Hostnames...)
	}
	fail := func(err error) error { return &HostError{Source: SourcePolicyHosts, SubjectPinned: pinned, Err: err} }
	if len(patterns) == 0 {
		return nil, fail(ErrNodeSubject)
	}
	names, err := normalizeRequested(requested)
	if err != nil {
		return nil, fail(err)
	}
	for _, n := range names {
		if !matchHost(n, patterns) {
			return nil, fail(fmt.Errorf("%w: %s", ErrHostNotAllowed, n))
		}
	}
	return &HostDecision{Hostnames: names, TTL: c.hostTTL(), Source: SourcePolicyHosts, SubjectPinned: pinned}, nil
}

// decideServer applies the registry path for sv, the server of id's client.
func (c *Config) decideServer(id *authn.Identity, requested []string, sv *registry.Server, servers []*registry.Server, allow []string) (*HostDecision, error) {
	// A subject pinned by policy.hosts for this client binds the registry
	// path too (validateHosts makes all rules of a client agree on it): the
	// static pin must not be bypassable through an unpinned server row.
	staticSub := c.staticSubject(id.AuthorizedParty)
	pinned := sv.NodeClientSub != "" || staticSub != ""
	// Evaluated before any refusal so each one records whether the caller
	// proved its right to this server; host_allow_off comes first but says
	// nothing about the server to a token that does not own it.
	owned := NodeOwnsServer(id, sv) && (staticSub == "" || staticSub == id.Subject)
	fail := func(err error) error {
		return &HostError{Source: SourceServerRegistry, Server: sv.Name, SubjectPinned: pinned, ServerOwned: owned, Err: err}
	}
	if len(allow) == 0 {
		return nil, fail(ErrHostAllowOff)
	}
	if !NodeOwnsServer(id, sv) || (staticSub != "" && staticSub != id.Subject) {
		return nil, fail(ErrNodeSubject)
	}
	host, err := NormalizeHostname(sv.Hostname)
	if err != nil {
		return nil, fail(ErrServerHostname)
	}
	if !matchHost(host, allow) {
		return nil, fail(fmt.Errorf("%w: %s", ErrServerHostNotAllowed, host))
	}
	for _, o := range servers {
		if o.ID == sv.ID || o.NodeClient == "" || o.NodeClient == sv.NodeClient {
			continue
		}
		if oh, err := NormalizeHostname(o.Hostname); err == nil && oh == host {
			// Other server's name stays out of the node-facing message.
			return nil, fail(fmt.Errorf("%w: %s", ErrServerHostShared, host))
		}
	}
	// Nor may it fall inside what a static rule grants another client: that
	// node would then share the hostname (same ambiguity as above).
	for _, r := range c.Hosts {
		if r.Client != id.AuthorizedParty && matchHost(host, r.Hostnames) {
			return nil, fail(fmt.Errorf("%w: %s", ErrServerHostShared, host))
		}
	}
	names, err := normalizeRequested(requested)
	if err != nil {
		return nil, fail(err)
	}
	for _, n := range names {
		if n != host {
			return nil, fail(fmt.Errorf("%w: %s (node của server %s chỉ được xin đúng hostname %s)", ErrHostNotAllowed, n, sv.Name, host))
		}
	}
	return &HostDecision{Hostnames: []string{host}, TTL: c.hostTTL(), Source: SourceServerRegistry,
		Server: sv.Name, SubjectPinned: pinned}, nil
}

// HostnameConflict returns a server of servers (other than sv, by ID) with
// the same normalised hostname as sv when either of the two has a
// node_client, nil otherwise. A node certifies its server's hostname, so a
// hostname shared with another server must never leave it ambiguous which
// node owns it (servers without a node may share, e.g. several ports of one
// machine). The admin API refuses such servers; DecideHostWith re-checks.
func HostnameConflict(sv *registry.Server, servers []*registry.Server) *registry.Server {
	host := normalizedOrRaw(sv.Hostname)
	for _, o := range servers {
		if o.ID == sv.ID || (sv.NodeClient == "" && o.NodeClient == "") {
			continue
		}
		if normalizedOrRaw(o.Hostname) == host {
			return o
		}
	}
	return nil
}

// normalizedOrRaw is NormalizeHostname, or the lowercased input when invalid
// (legacy rows), so comparisons never fail open on odd values.
func normalizedOrRaw(h string) string {
	if n, err := NormalizeHostname(h); err == nil {
		return n
	}
	return strings.ToLower(strings.TrimSpace(h))
}

// staticSubject is the subject policy.hosts pins for client ("" = none).
func (c *Config) staticSubject(client string) string {
	for _, r := range c.Hosts {
		if r.Client == client && r.Subject != "" {
			return r.Subject
		}
	}
	return ""
}

// normalizeRequested bounds, normalises and de-duplicates the requested
// hostnames (order kept).
func normalizeRequested(requested []string) ([]string, error) {
	if len(requested) == 0 {
		return nil, ErrNoHostnames
	}
	if len(requested) > MaxHostnames {
		return nil, ErrTooManyHostnames
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range requested {
		n, err := NormalizeHostname(h)
		if err != nil {
			return nil, err
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out, nil
}

func (c *Config) hostTTL() time.Duration {
	if c.HostTTL <= 0 {
		return DefaultHostTTL
	}
	return c.HostTTL
}

// HostAllowEnabled reports whether the static policy.host_allow is
// non-empty. The CA decides on the effective list instead (len(allow) > 0).
func (c *Config) HostAllowEnabled() bool { return len(c.HostAllow) > 0 }

// CheckServerHostname is CheckServerHostnameIn on the static policy.host_allow
// (config validation, tests).
func (c *Config) CheckServerHostname(hostname string) error {
	return CheckServerHostnameIn(hostname, c.HostAllow)
}

// CheckServerHostnameIn tells the admin API whether a server's (normalised)
// hostname is within the effective host_allow list allow. nil when allow is
// empty (the registry path is off: nothing to check).
func CheckServerHostnameIn(hostname string, allow []string) error {
	if len(allow) == 0 {
		return nil
	}
	n, err := NormalizeHostname(hostname)
	if err != nil {
		return ErrServerHostname
	}
	if !matchHost(n, allow) {
		return fmt.Errorf("%w: %s", ErrServerHostNotAllowed, n)
	}
	return nil
}

// NormalizeHostname lowercases a DNS name or IP literal and rejects anything
// else — in particular wildcard characters, which OpenSSH would interpret as
// patterns inside host certificate principals.
func NormalizeHostname(h string) (string, error) {
	n := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	if n == "" || len(n) > 253 {
		return "", fmt.Errorf("%w: %q", ErrBadHostname, h)
	}
	if ip := net.ParseIP(n); ip != nil {
		return ip.String(), nil
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("%w: %q", ErrBadHostname, h)
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("%w: %q", ErrBadHostname, h)
			}
		}
	}
	return n, nil
}

// matchHost matches label by label: '.' is mapped to '/' so path.Match's '*'
// and '?' cannot span labels. Patterns with a character class or an escape
// ('[', ']', '\') never match (fail closed): validateHostPattern refuses
// them, because a class such as "[.0]" would become "[/0]" and match a label
// boundary, defeating the literal-label rule (security review M1).
func matchHost(host string, patterns []string) bool {
	h := strings.ReplaceAll(host, ".", "/")
	for _, p := range patterns {
		if strings.ContainsAny(p, hostForbiddenGlob) {
			continue
		}
		if ok, _ := path.Match(strings.ReplaceAll(strings.ToLower(p), ".", "/"), h); ok {
			return true
		}
	}
	return false
}

// validateHosts checks the hosts: section at startup.
func (c *Config) validateHosts() error {
	if c.HostTTL < 0 || c.HostTTL > MaxHostTTL {
		return fmt.Errorf("policy.host_ttl phải trong khoảng (0, %s]", MaxHostTTL)
	}
	subjects := map[string]string{} // client -> subject of its first rule
	for i, r := range c.Hosts {
		if r.Client == "" {
			return fmt.Errorf("policy.hosts[%d].client không được rỗng", i)
		}
		// All rules of one client must agree on the pinned subject; otherwise
		// an unpinned rule would silently re-open what a pinned one closes.
		if prev, ok := subjects[r.Client]; ok && prev != r.Subject {
			return fmt.Errorf("policy.hosts[%d]: các mục cùng client %q phải có cùng subject", i, r.Client)
		}
		subjects[r.Client] = r.Subject
		if len(r.Hostnames) == 0 {
			return fmt.Errorf("policy.hosts[%d].hostnames không được rỗng", i)
		}
		for _, p := range r.Hostnames {
			if err := validateHostPattern(p); err != nil {
				return fmt.Errorf("policy.hosts[%d].hostnames %q: %w", i, p, err)
			}
		}
	}
	for i, p := range c.HostAllow {
		if err := validateHostAllowPattern(p); err != nil {
			return fmt.Errorf("policy.host_allow[%d] %q: %w", i, p, err)
		}
	}
	return nil
}

// validateHostAllowPattern: an exact name (one label such as "ads3" is fine:
// it certifies exactly that name) or IP literal, written in normalised form;
// or a glob obeying validateHostPattern (at least two literal labels).
func validateHostAllowPattern(p string) error {
	if !strings.ContainsAny(p, `*?[]\`) {
		n, err := NormalizeHostname(p)
		if err != nil || n != strings.ToLower(p) {
			return errors.New("không phải tên DNS/IP hợp lệ ở dạng chuẩn (không khoảng trắng, không dấu chấm cuối)")
		}
		return nil
	}
	return validateHostPattern(p)
}

// hostForbiddenGlob: glob syntax refused in host patterns (character
// classes and escapes); only '*' and '?' are allowed, and neither crosses a
// '.' in matchHost.
const hostForbiddenGlob = `[]\`

// literalLabels counts the labels of pattern p without glob characters.
// Consistent with matchHost because patterns contain no character class or
// escape: a label without '*'/'?' matches exactly itself.
func literalLabels(p string) int {
	n := 0
	for _, label := range strings.Split(p, ".") {
		if label != "" && !strings.ContainsAny(label, `*?[]\`) {
			n++
		}
	}
	return n
}

// validateHostPattern rejects malformed globs and patterns so broad that they
// would let one node impersonate arbitrary servers ("*", "*.*", "*.internal"):
// at least two labels must be literal.
//
// Only '*' and '?' are glob characters: character classes and escapes
// ('[', ']', '\') are refused (security review M1: "[.0]" spans labels in
// matchHost). Every label must be non-empty and made of letters, digits, '-',
// '*' and '?'.
func validateHostPattern(p string) error {
	if p == "" || strings.Contains(p, "/") {
		return errors.New("pattern không hợp lệ")
	}
	if strings.ContainsAny(p, hostForbiddenGlob) {
		return errors.New("pattern không được chứa '[', ']' hay '\\': chỉ dùng glob '*' và '?' (không vượt dấu '.')")
	}
	for _, label := range strings.Split(p, ".") {
		if label == "" {
			return errors.New("pattern không hợp lệ: có nhãn rỗng (hai dấu '.' liền nhau hoặc '.' ở đầu/cuối)")
		}
		for _, r := range label {
			if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '*' || r == '?') {
				return fmt.Errorf("pattern chứa ký tự không hợp lệ %q: chỉ dùng chữ, số, '-', '.', '*' và '?'", r)
			}
		}
	}
	if _, err := path.Match(strings.ReplaceAll(p, ".", "/"), ""); err != nil {
		return errors.New("pattern không hợp lệ")
	}
	if literalLabels(p) < 2 {
		return errors.New("pattern quá rộng: cần ít nhất 2 nhãn cố định, ví dụ *.prod.evg.internal")
	}
	return nil
}

// HostWarnings lists risky but permitted host rules, for the CA to log at
// startup. Call after Validate.
func (c *Config) HostWarnings() []string {
	var out []string
	for i, r := range c.Hosts {
		for _, p := range r.Hostnames {
			if strings.ContainsAny(p, `*?[]\`) {
				out = append(out, fmt.Sprintf(
					"policy.hosts[%d] (client %q): hostname %q có wildcard — mọi node dùng chung client này đều xin được host certificate cho cả vùng; một node bị chiếm thì cả vùng bị chiếm. Production nên dùng mỗi node một client với hostname chính xác",
					i, r.Client, p))
			}
		}
		if r.Subject == "" {
			out = append(out, fmt.Sprintf(
				"policy.hosts[%d] (client %q): chưa đặt subject — nhận diện service account chỉ dựa vào preferred_username; nên ghim sub của service account trong Keycloak",
				i, r.Client))
		}
	}
	for i, p := range c.HostAllow {
		if w := HostAllowPatternWarning(p); w != "" {
			out = append(out, fmt.Sprintf("policy.host_allow[%d] %q %s", i, p, w))
		}
	}
	return out
}

var (
	// ErrServiceAccountToken: user and admin endpoints refuse service-account
	// (client-credentials) tokens; those belong to sshtrust-node only.
	ErrServiceAccountToken = errors.New("policy: token service account (sshtrust-node) không được dùng endpoint của người dùng/admin")
	// ErrNodeClientHostRule: provisioning a client whose ID an unpinned
	// policy.hosts rule trusts would hand the admin a host-cert credential.
	ErrNodeClientHostRule = errors.New("policy: node_client trùng client của một mục policy.hosts không ghim subject")
)

// CheckHumanIdentity refuses service-account tokens on user/admin endpoints:
// a node credential (readable by root on every node) must never act as a
// user or admin.
func CheckHumanIdentity(id *authn.Identity) error {
	if id == nil || IsServiceAccount(id) {
		return ErrServiceAccountToken
	}
	return nil
}

// CheckProvisionableNodeClient decides whether the CA may create Keycloak
// client clientID and hand its secret to an admin. Refused when any
// policy.hosts rule names that client (case-insensitively, as Keycloak
// service-account usernames are lowercased) without pinning a Subject:
// DecideHost would then trust the new client's tokens for that rule's
// hostnames. A rule pinned to a subject is safe: the new client's service
// account gets a fresh, different sub.
func (c *Config) CheckProvisionableNodeClient(clientID string) error {
	for _, r := range c.Hosts {
		if strings.EqualFold(r.Client, clientID) && r.Subject == "" {
			return ErrNodeClientHostRule
		}
	}
	return nil
}
