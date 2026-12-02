// Package policy maps a verified identity + device to certificate parameters.
package policy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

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
	// RequireAttestation: "off" | "record" | "enforce". "enforce" accepts
	// only platform attestation (PlatformAttested), never an admin one.
	RequireAttestation string `yaml:"require_attestation"`
	// AdminAttestation (default false): administrators may attest devices
	// as hardware-backed out of band (POST /v1/admin/devices/{id}/attest,
	// docs/vi/dev/keys.md 3.1), i.e. trust in the administrator replaces hardware
	// evidence. It is also the kill switch: while false, existing admin
	// attestations are ignored (the device is a software key again).
	AdminAttestation bool `yaml:"admin_attestation"`

	// HostTTL is the lifetime of host certificates (default 30 days).
	HostTTL time.Duration `yaml:"host_ttl"`
	// Hosts lists which sshtrust-node identities may obtain host certificates
	// for which hostnames (static rules, one per node client).
	Hosts []HostRule `yaml:"hosts"`
	// HostAllow: hostname patterns (same label-wise globs as Hosts; exact
	// names may be a single label, globs need two literal labels) shared by
	// every server of the registry. The node of a server (node_client = azp)
	// may obtain a host certificate for exactly that server's hostname when
	// it matches one of these; see DecideHostWith. Empty = that path is off
	// and only Hosts applies (fail closed). Both empty = no node can obtain
	// host certificates.
	HostAllow []string `yaml:"host_allow"`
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
	if c.AdminAttestation {
		w = append(w, "policy.admin_attestation: true — quản trị viên được tự xác nhận thiết bị là khóa phần cứng mà CA không có "+
			"bằng chứng phần cứng nào (tin quản trị viên thay cho attestation): thiết bị đã xác nhận nhận được principal prod và "+
			"software_key_denied; một tài khoản admin bị chiếm có thể mở prod cho thiết bị của người khác. Tắt ngay khi có verifier attestation thật")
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
	for _, t := range []struct {
		name string
		d    time.Duration
	}{
		{"policy.default_ttl", c.DefaultTTL},
		{"policy.sensitive_ttl", c.SensitiveTTL},
		{"policy.software_key_ttl", c.SoftwareKeyTTL},
	} {
		if err := checkUserTTL(t.name, t.d); err != nil {
			return err
		}
	}
	if c.AdminAttestation && c.RequireAttestation == "enforce" {
		return fmt.Errorf("policy.admin_attestation: true không dùng được với require_attestation: enforce — enforce chỉ nhận " +
			"attestation thật của nền tảng, thiết bị do quản trị viên xác nhận vẫn bị từ chối; tắt admin_attestation hoặc dùng record")
	}
	return c.validateHosts()
}

// User certificate lifetimes configurable in policy are bounded: a typo such
// as "8760h" must not silently turn short-lived certificates into long-lived
// ones.
const (
	MinUserTTL = time.Minute
	MaxUserTTL = 24 * time.Hour
)

// checkUserTTL: 0 means "not set" (Defaults fills it in).
func checkUserTTL(name string, d time.Duration) error {
	if d != 0 && (d < MinUserTTL || d > MaxUserTTL) {
		return fmt.Errorf("%s phải trong khoảng %s..%s (chứng chỉ người dùng là chứng chỉ ngắn hạn), nhận %s", name, MinUserTTL, MaxUserTTL, d)
	}
	return nil
}

// Decision is what the CA will sign.
type Decision struct {
	Principals []string
	TTL        time.Duration
	// Sensitive: at least one granted principal is sensitive (step-up MFA was
	// required). The server then issues the certificate without
	// permit-agent-forwarding (docs/vi/dev/keys.md 3.4).
	Sensitive bool
	// Sources explains Principals for the audit trail, one entry per
	// principal in the same order. Not part of the authorisation decision.
	Sources []PrincipalSource
}

// PrincipalSource is where one certificate principal comes from.
type PrincipalSource struct {
	Principal string
	// Via is the winning source: a ServerAccess.Via for grant principals,
	// "legacy:group:<group>" or "legacy:claim" (ssh_principals) for legacy
	// principals.
	Via string
	// Subjects are every source that matched, deduplicated and sorted:
	// "user", "device", "group:<group>", "role:<realm role>" (groups under
	// GroupPrefix and filtered realm roles only), "everyone", or
	// "legacy:claim".
	Subjects []string
	// Targets of the grants giving this principal ("server",
	// "server-group:<name>", "tag:<tag>"), sorted (none for legacy).
	Targets []string
	// ServerGroupIDs of the server groups among Targets, sorted.
	ServerGroupIDs []string
	// GrantIDs of the grants giving this principal, sorted (none for legacy).
	GrantIDs []string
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
	src       PrincipalSource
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
	// enforce is about hardware evidence: an admin attestation never
	// satisfies it (it must not make enforce weaker).
	if c.RequireAttestation == "enforce" && !PlatformAttested(d) {
		return nil, ErrNotAttested
	}
	d = c.effectiveDevice(d)

	var cands []candidate
	groups := c.Roles(id)
	for _, p := range c.principalsFor(id) {
		// The root principal is sensitive and hardware-only whatever the
		// patterns say (docs/vi/dev/keys.md 3.3), like the root account of a server.
		root := p == RootAccount
		cands = append(cands, candidate{principal: p, sensitive: root || matches(p, c.Sensitive), hwOnly: root || matches(p, c.SoftwareKeyDenied),
			src: legacySource(p, groups, id.SSHPrincipals)})
	}
	// d is id's active device here (checked above).
	for _, a := range c.ServerAccessOn(id, d, grants, now) {
		cands = append(cands, candidate{principal: a.Principal, sensitive: a.Sensitive, hwOnly: a.HardwareKeyRequired, expiresAt: a.ExpiresAt,
			src: PrincipalSource{Principal: a.Principal, Via: a.Via, Subjects: slices.Clone(a.Subjects),
				Targets: slices.Clone(a.Targets), ServerGroupIDs: slices.Clone(a.ServerGroupIDs), GrantIDs: slices.Clone(a.GrantIDs)}})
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
	sources := make([]PrincipalSource, 0, len(granted))
	sensitive := false
	for _, cd := range granted {
		principals = append(principals, cd.principal)
		sources = append(sources, cd.src)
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
	return &Decision{Principals: principals, TTL: ttl, Sensitive: sensitive, Sources: sources}, nil
}

// legacySource explains legacy principal p: a group under GroupPrefix wins
// over the ssh_principals claim when both give it.
func legacySource(p string, groups, claim []string) PrincipalSource {
	src := PrincipalSource{Principal: p}
	if slices.Contains(groups, p) {
		src.Via = "legacy:group:" + p
		src.Subjects = append(src.Subjects, "group:"+p)
	}
	if slices.Contains(claim, p) {
		if src.Via == "" {
			src.Via = "legacy:claim"
		}
		src.Subjects = append(src.Subjects, "legacy:claim")
	}
	return src
}

// legacyPrincipalRe is the only shape of a legacy principal. It has no ',',
// ':' , whitespace or glob characters: the CA joins principals with ',' for
// Vault (a name "dev,prod-web" would become two principals) and the
// sensitive/software_key_denied rules match a principal as one whole string.
var legacyPrincipalRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// ValidLegacyPrincipal reports whether name may be a legacy principal
// (Keycloak group under GroupPrefix, or ssh_principals claim value).
func ValidLegacyPrincipal(name string) bool { return legacyPrincipalRe.MatchString(name) }

// principalsFor returns legacy principals: groups directly under GroupPrefix
// and the optional ssh_principals claim, that satisfy ValidLegacyPrincipal.
// Other names are dropped silently. This also excludes ':', the namespace
// reserved for "<server>:<account>" principals, which only grants may confer
// (a Keycloak group named "db1:root" must not bypass them).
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
		if ValidLegacyPrincipal(p) {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

// HardwareBacked reports whether the device key may be treated as
// hardware-protected. The client-declared KeyProtection is only a claim: it
// counts solely when d.Attested. Callers pass the device as the policy sees
// it (effectiveDevice: platform attestation, or admin attestation while
// AdminAttestation is on); a stored registry.Device has Attested only for
// platform attestation. Every other device is treated as a software key (TTL capped
// at SoftwareKeyTTL, SoftwareKeyDenied and prod principals refused),
// whatever it declared.
func HardwareBacked(d *registry.Device) bool {
	return d.Attested && d.KeyProtection != registry.KeySoftware && registry.ValidKeyProtection(d.KeyProtection)
}

// PlatformAttested reports whether d has platform attestation (evidence
// checked by the CA's verifier): the stored Attested flag, never set by an
// admin attestation. Rows without a method (before migration 0010, or
// built in tests) count as platform when attested; an inconsistent row
// claiming both admin and attested does not.
func PlatformAttested(d *registry.Device) bool {
	return d.Attested && d.AttestationMethod != registry.AttestAdmin
}

// AdminAttested reports whether an administrator attested d (docs/vi/dev/keys.md
// 3.1), whether or not this policy honours it.
func AdminAttested(d *registry.Device) bool {
	return d.AttestationMethod == registry.AttestAdmin
}

// EffectiveAttested reports whether this policy treats d as attested:
// platform attestation, or admin attestation while AdminAttestation is on.
// It is DeviceResponse.attested.
func (c *Config) EffectiveAttested(d *registry.Device) bool {
	if AdminAttested(d) {
		return c.AdminAttestation
	}
	return PlatformAttested(d)
}

// effectiveDevice is d as this policy sees it: a copy whose Attested is
// EffectiveAttested (d itself when unchanged).
func (c *Config) effectiveDevice(d *registry.Device) *registry.Device {
	if eff := c.EffectiveAttested(d); eff != d.Attested {
		cp := *d
		cp.Attested = eff
		return &cp
	}
	return d
}

// HardwareBackedCert reports whether a certificate for certKey on d gets
// hardware-key treatment under this policy: HardwareBackedKey on d as the
// policy sees it (admin attestation ignored while AdminAttestation is off).
// For audit and display; DecideCert is the decision.
func (c *Config) HardwareBackedCert(d *registry.Device, certKey ssh.PublicKey) bool {
	return HardwareBackedKey(c.effectiveDevice(d), certKey)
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
