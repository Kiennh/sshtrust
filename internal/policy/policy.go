// Package policy maps a verified identity + device to certificate parameters.
package policy

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Config is loaded from the CA config file (policy: section).
type Config struct {
	// GroupPrefix: Keycloak groups under this path become principals,
	// e.g. "/ssh/prod-admin" -> "prod-admin".
	GroupPrefix string        `yaml:"group_prefix"`
	DefaultTTL  time.Duration `yaml:"default_ttl"`
	// Sensitive principals (glob patterns) get SensitiveTTL and require step-up MFA.
	Sensitive    []string      `yaml:"sensitive"`
	SensitiveTTL time.Duration `yaml:"sensitive_ttl"`
	// RequiredACR: ACR value meaning "MFA done". Required (see
	// ValidateRequiredACR): empty never disables step-up; only the explicit
	// value ACRNone does (dev).
	RequiredACR string `yaml:"required_acr"`
	// SoftwareKeyTTL caps certs for devices without hardware-backed keys
	// (MVP clients, Termius-compat mode, machines without TPM). A device
	// counts as hardware-backed only if its attestation was verified; see
	// HardwareBacked.
	SoftwareKeyTTL time.Duration `yaml:"software_key_ttl"`
	// SoftwareKeyDenied: principals never granted to software-key devices.
	SoftwareKeyDenied []string `yaml:"software_key_denied"`
	// RequireAttestation: "off" | "record" | "enforce".
	RequireAttestation string `yaml:"require_attestation"`

	// HostTTL is the lifetime of host certificates (default 30 days).
	HostTTL time.Duration `yaml:"host_ttl"`
	// Hosts lists which sshtrust-node identities may obtain host certificates
	// for which hostnames. Empty = no node can obtain host certificates.
	Hosts []HostRule `yaml:"hosts"`
}

func (c *Config) Defaults() {
	if c.GroupPrefix == "" {
		c.GroupPrefix = "/ssh/"
	}
	if c.DefaultTTL == 0 {
		c.DefaultTTL = 8 * time.Hour
	}
	if c.SensitiveTTL == 0 {
		c.SensitiveTTL = time.Hour
	}
	if c.SoftwareKeyTTL == 0 {
		c.SoftwareKeyTTL = time.Hour
	}
	if c.RequireAttestation == "" {
		c.RequireAttestation = "record"
	}
	if c.HostTTL == 0 {
		c.HostTTL = DefaultHostTTL
	}
}

// ACRNone as policy.required_acr explicitly disables step-up MFA for
// sensitive principals (dev only; Warnings reports it).
const ACRNone = "none"

// ValidateRequiredACR fails closed (security review M2): a missing
// required_acr must not silently turn step-up MFA off; only the explicit
// ACRNone does. config.CA.Validate calls it for every CA config.
func (c *Config) ValidateRequiredACR() error {
	if strings.TrimSpace(c.RequiredACR) == "" {
		return fmt.Errorf("policy.required_acr bắt buộc: giá trị acr Keycloak gắn cho phiên đã qua MFA (vd \"2\"); "+
			"principal nhạy cảm (prod, root, policy.sensitive) chỉ được cấp khi token có acr này. "+
			"Chỉ ở dev mới được tắt step-up MFA, bằng cách ghi tường minh required_acr: %q", ACRNone)
	}
	if c.RequiredACR != strings.TrimSpace(c.RequiredACR) {
		return fmt.Errorf("policy.required_acr %q không được có khoảng trắng đầu/cuối", c.RequiredACR)
	}
	return nil
}

// Warnings lists risky but permitted policy settings (logged at startup).
func (c *Config) Warnings() []string {
	var w []string
	if c.RequiredACR == ACRNone {
		w = append(w, "policy.required_acr: \"none\" — ĐÃ TẮT step-up MFA: principal nhạy cảm (prod, root, policy.sensitive) "+
			"được cấp mà không cần MFA; chỉ dùng ở dev, production phải đặt acr của MFA (vd \"2\")")
	}
	return append(w, c.HostWarnings()...)
}

// Validate checks values that Defaults cannot fix. Call after Defaults.
// required_acr is checked separately (ValidateRequiredACR).
func (c *Config) Validate() error {
	switch c.RequireAttestation {
	case "off", "record", "enforce":
	default:
		return fmt.Errorf("policy.require_attestation phải là off | record | enforce, nhận %q", c.RequireAttestation)
	}
	return c.validateHosts()
}

// Decision is what the CA will sign.
type Decision struct {
	Principals []string
	TTL        time.Duration
}

var (
	ErrNoPrincipals   = errors.New("policy: user has no SSH principals")
	ErrDeviceInactive = errors.New("policy: device is not active")
	ErrDeviceOwner    = errors.New("policy: device belongs to another user")
	ErrNotAttested    = errors.New("policy: device attestation required")
	ErrStepUp         = errors.New("policy: step-up MFA required for requested principals")
)

// Decide applies the policy using Keycloak group principals only (no grants).
// requested may be empty (= all allowed principals).
func (c *Config) Decide(id *authn.Identity, d *registry.Device, requested []string) (*Decision, error) {
	return c.DecideAccess(id, d, requested, nil, time.Now())
}

// candidate is one principal that may go into the certificate.
type candidate struct {
	principal string
	sensitive bool
	hwOnly    bool       // refused to software-key devices
	expiresAt *time.Time // grant expiry; nil = none
}

// DecideAccess applies the policy. Allowed principals are the legacy
// principals from Keycloak groups / the ssh_principals claim, plus
// "<server>:<account>" for every grant in grants that is valid for id on d at
// now (see ServerAccessOn: device grants count only for d itself). requested may be empty (= all allowed principals);
// otherwise it is intersected with the allowed set.
//
// Sensitive principals (legacy Sensitive patterns, prod servers, root
// accounts) require step-up MFA and cap the TTL at SensitiveTTL; principals
// refused to software keys (SoftwareKeyDenied, prod servers) are dropped for
// software-key devices. The TTL never outlives the grant expiry of any
// granted server principal.
func (c *Config) DecideAccess(id *authn.Identity, d *registry.Device, requested []string, grants []registry.Access, now time.Time) (*Decision, error) {
	if d.OwnerSub != id.Subject {
		return nil, ErrDeviceOwner
	}
	if d.Status != registry.StatusActive {
		return nil, ErrDeviceInactive
	}
	if c.RequireAttestation == "enforce" && !d.Attested {
		return nil, ErrNotAttested
	}

	var cands []candidate
	for _, p := range c.principalsFor(id) {
		cands = append(cands, candidate{principal: p, sensitive: matches(p, c.Sensitive), hwOnly: matches(p, c.SoftwareKeyDenied)})
	}
	// d is id's active device here (checked above).
	for _, a := range c.ServerAccessOn(id, d, grants, now) {
		cands = append(cands, candidate{principal: a.Principal, sensitive: a.Sensitive, hwOnly: a.HardwareKeyRequired, expiresAt: a.ExpiresAt})
	}

	software := !HardwareBacked(d)
	want := map[string]bool{}
	for _, p := range requested {
		want[p] = true
	}
	var granted []candidate
	for _, cd := range cands {
		if software && cd.hwOnly {
			continue
		}
		if len(requested) > 0 && !want[cd.principal] {
			continue
		}
		granted = append(granted, cd)
	}
	if len(granted) == 0 {
		return nil, ErrNoPrincipals
	}

	ttl := c.DefaultTTL
	principals := make([]string, 0, len(granted))
	sensitive := false
	for _, cd := range granted {
		principals = append(principals, cd.principal)
		sensitive = sensitive || cd.sensitive
		if cd.expiresAt != nil {
			ttl = minDur(ttl, cd.expiresAt.Sub(now))
		}
	}
	if sensitive {
		// Fail closed (M2): an empty RequiredACR (config not validated)
		// refuses; only the explicit ACRNone skips step-up.
		if c.RequiredACR != ACRNone && (c.RequiredACR == "" || id.ACR != c.RequiredACR) {
			return nil, ErrStepUp
		}
		ttl = minDur(ttl, c.SensitiveTTL)
	}
	if software {
		ttl = minDur(ttl, c.SoftwareKeyTTL)
	}
	if ttl <= 0 {
		return nil, ErrNoPrincipals
	}
	return &Decision{Principals: principals, TTL: ttl}, nil
}

// principalsFor returns legacy principals: groups directly under GroupPrefix
// and the optional ssh_principals claim. Names containing ':' are dropped:
// that namespace is reserved for "<server>:<account>" principals, which only
// grants may confer (a Keycloak group named "db1:root" must not bypass them).
func (c *Config) principalsFor(id *authn.Identity) []string {
	set := map[string]bool{}
	for _, r := range c.Roles(id) {
		set[r] = true
	}
	for _, p := range id.SSHPrincipals {
		set[p] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		if p != "" && !strings.Contains(p, api.PrincipalSeparator) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// HardwareBacked reports whether the device key may be treated as
// hardware-protected. The client-declared KeyProtection is only a claim: it
// counts solely when the CA verified attestation evidence at enrollment
// (d.Attested). Every other device is treated as a software key (TTL capped
// at SoftwareKeyTTL, SoftwareKeyDenied and prod principals refused),
// whatever it declared.
func HardwareBacked(d *registry.Device) bool {
	return d.Attested && d.KeyProtection != registry.KeySoftware && registry.ValidKeyProtection(d.KeyProtection)
}

func matches(p string, patterns []string) bool {
	for _, pat := range patterns {
		if ok, _ := path.Match(pat, p); ok {
			return true
		}
	}
	return false
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
