package policy

import (
	"errors"
	"fmt"
	"net"
	"path"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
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
}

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
)

// IsServiceAccount reports whether id looks like a client-credentials token:
// Keycloak sets azp to the client and names the service-account user after it
// ("service-account-<client>"). When the token carries Keycloak's client ID
// claim (`client_id` since Keycloak 20, `clientId` before) it must equal azp.
//
// This is a heuristic on its own: a human whose username is literally
// "service-account-<client>" and who can obtain a token through the node
// client would pass. Defence in depth: pin HostRule.Subject to the service
// account's sub, and disable Standard Flow / Direct Access Grants on node
// clients in Keycloak.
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

// DecideHost checks that the node identity may obtain a host certificate for
// every requested hostname. All hostnames must be allowed; nothing is dropped
// silently, so a misconfigured node fails loudly.
func (c *Config) DecideHost(id *authn.Identity, requested []string) (*HostDecision, error) {
	if !IsServiceAccount(id) {
		return nil, ErrNotNodeIdentity
	}
	var patterns []string
	known := false
	for _, r := range c.Hosts {
		if r.Client != id.AuthorizedParty {
			continue
		}
		known = true
		if r.Subject != "" && r.Subject != id.Subject {
			continue
		}
		patterns = append(patterns, r.Hostnames...)
	}
	if !known {
		return nil, ErrUnknownNode
	}
	if len(patterns) == 0 {
		return nil, ErrNodeSubject
	}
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
		if !matchHost(n, patterns) {
			return nil, fmt.Errorf("%w: %s", ErrHostNotAllowed, n)
		}
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	ttl := c.HostTTL
	if ttl <= 0 {
		ttl = DefaultHostTTL
	}
	return &HostDecision{Hostnames: out, TTL: ttl}, nil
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
// cannot span labels.
func matchHost(host string, patterns []string) bool {
	h := strings.ReplaceAll(host, ".", "/")
	for _, p := range patterns {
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
	return nil
}

// validateHostPattern rejects malformed globs and patterns so broad that they
// would let one node impersonate arbitrary servers ("*", "*.*", "*.internal"):
// at least two labels must be literal.
func validateHostPattern(p string) error {
	if p == "" || strings.Contains(p, "/") {
		return errors.New("pattern không hợp lệ")
	}
	if _, err := path.Match(strings.ReplaceAll(p, ".", "/"), ""); err != nil {
		return errors.New("pattern không hợp lệ")
	}
	literal := 0
	for _, label := range strings.Split(p, ".") {
		if label != "" && !strings.ContainsAny(label, `*?[]\`) {
			literal++
		}
	}
	if literal < 2 {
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
