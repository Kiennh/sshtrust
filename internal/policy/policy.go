// Package policy maps a verified identity + device to certificate parameters.
package policy

import (
	"errors"
	"fmt"
	"path"
	"sort"
	"strings"
	"time"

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
	RequiredACR  string        `yaml:"required_acr"` // ACR value meaning "MFA done"
	// SoftwareKeyTTL caps certs for devices without hardware-backed keys
	// (MVP clients, Termius-compat mode, machines without TPM).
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

// Validate checks values that Defaults cannot fix. Call after Defaults.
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

// Decide applies the policy. requested may be empty (= all allowed principals).
func (c *Config) Decide(id *authn.Identity, d *registry.Device, requested []string) (*Decision, error) {
	if d.OwnerSub != id.Subject {
		return nil, ErrDeviceOwner
	}
	if d.Status != registry.StatusActive {
		return nil, ErrDeviceInactive
	}
	if c.RequireAttestation == "enforce" && !d.Attested {
		return nil, ErrNotAttested
	}

	allowed := c.principalsFor(id)
	software := d.KeyProtection == registry.KeySoftware
	if software {
		allowed = filterOut(allowed, c.SoftwareKeyDenied)
	}
	granted := allowed
	if len(requested) > 0 {
		granted = intersect(allowed, requested)
	}
	if len(granted) == 0 {
		return nil, ErrNoPrincipals
	}

	ttl := c.DefaultTTL
	if anyMatch(granted, c.Sensitive) {
		if c.RequiredACR != "" && id.ACR != c.RequiredACR {
			return nil, ErrStepUp
		}
		ttl = minDur(ttl, c.SensitiveTTL)
	}
	if software {
		ttl = minDur(ttl, c.SoftwareKeyTTL)
	}
	return &Decision{Principals: granted, TTL: ttl}, nil
}

func (c *Config) principalsFor(id *authn.Identity) []string {
	set := map[string]bool{}
	for _, g := range id.Groups {
		if strings.HasPrefix(g, c.GroupPrefix) {
			if p := strings.TrimPrefix(g, c.GroupPrefix); p != "" && !strings.Contains(p, "/") {
				set[p] = true
			}
		}
	}
	for _, p := range id.SSHPrincipals {
		set[p] = true
	}
	out := make([]string, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func anyMatch(ps, patterns []string) bool {
	for _, p := range ps {
		if matches(p, patterns) {
			return true
		}
	}
	return false
}

func matches(p string, patterns []string) bool {
	for _, pat := range patterns {
		if ok, _ := path.Match(pat, p); ok {
			return true
		}
	}
	return false
}

func filterOut(ps, patterns []string) []string {
	var out []string
	for _, p := range ps {
		if !matches(p, patterns) {
			out = append(out, p)
		}
	}
	return out
}

func intersect(a, b []string) []string {
	set := map[string]bool{}
	for _, x := range b {
		set[x] = true
	}
	var out []string
	for _, x := range a {
		if set[x] {
			out = append(out, x)
		}
	}
	return out
}

func minDur(a, b time.Duration) time.Duration {
	if a < b {
		return a
	}
	return b
}
