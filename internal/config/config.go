// Package config loads the CA server configuration (YAML + env overrides).
package config

import (
	"fmt"
	"log/slog"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/policy"
)

type CA struct {
	Listen string `yaml:"listen"` // ":8443"
	TLS    struct {
		Cert string `yaml:"cert"`
		Key  string `yaml:"key"`
	} `yaml:"tls"`

	Keycloak struct {
		Issuer   string `yaml:"issuer"`   // https://sso.evgcorp.net/realms/<company-realm>
		Audience string `yaml:"audience"` // sshtrust-ca
	} `yaml:"keycloak"`

	Database struct {
		DSN string `yaml:"dsn"` // empty = in-memory (dev only)
	} `yaml:"database"`

	// Signer: "local" (dev, key files) or "vault" (production).
	Signer struct {
		Type  string `yaml:"type"`
		Local struct {
			UserCAKey string `yaml:"user_ca_key"`
			HostCAKey string `yaml:"host_ca_key"`
		} `yaml:"local"`
		Vault struct {
			Addr      string `yaml:"addr"`
			UserMount string `yaml:"user_mount"`
			UserRole  string `yaml:"user_role"`
			HostMount string `yaml:"host_mount"`
			HostRole  string `yaml:"host_role"`
			// Token comes from env SSHTRUST_VAULT_TOKEN (AppRole/K8s auth in prod).
		} `yaml:"vault"`
	} `yaml:"signer"`

	AdminGroup  string `yaml:"admin_group"`  // "/sshtrust/admins"
	AutoApprove bool   `yaml:"auto_approve"` // dev only — no MDM, so prod uses admin approval

	Audit struct {
		// RetentionDays: how long audit_events / issued_certs / host_certs rows
		// are kept. 0 = keep forever; otherwise MinAuditRetentionDays..MaxAuditRetentionDays.
		RetentionDays int `yaml:"retention_days"`
	} `yaml:"audit"`

	Policy policy.Config `yaml:"policy"`
}

func Load(path string) (*CA, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c CA
	// Parse first, then expand: env values can never become YAML structure.
	if err := yaml.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	if err := c.expandEnv(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = ":8443"
	}
	if c.Signer.Type == "" {
		c.Signer.Type = "local"
	}
	c.Policy.Defaults()
	if c.Keycloak.Issuer == "" || c.Keycloak.Audience == "" {
		return nil, fmt.Errorf("keycloak.issuer and keycloak.audience are required")
	}
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

// envRef matches ${NAME} only. Bare $NAME, $1, "$$" and lone '$' are left
// untouched, so secrets such as DSN passwords may contain '$'.
var envRef = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

// expandEnv substitutes ${VAR} in the allow-listed string fields below —
// deployment-specific addresses, paths and secrets. Policy and other fields
// are never expanded. Expansion is single-pass (a value containing "${X}" is
// not expanded again). A referenced variable that is unset is an error, so a
// missing SSHTRUST_DB_DSN cannot silently fall back to the in-memory store;
// a variable set to "" expands to "".
func (c *CA) expandEnv() error {
	fields := []struct {
		name string
		v    *string
	}{
		{"listen", &c.Listen},
		{"tls.cert", &c.TLS.Cert},
		{"tls.key", &c.TLS.Key},
		{"keycloak.issuer", &c.Keycloak.Issuer},
		{"keycloak.audience", &c.Keycloak.Audience},
		{"database.dsn", &c.Database.DSN},
		{"signer.local.user_ca_key", &c.Signer.Local.UserCAKey},
		{"signer.local.host_ca_key", &c.Signer.Local.HostCAKey},
		{"signer.vault.addr", &c.Signer.Vault.Addr},
	}
	for _, f := range fields {
		var missing []string
		*f.v = envRef.ReplaceAllStringFunc(*f.v, func(m string) string {
			name := m[2 : len(m)-1]
			val, ok := os.LookupEnv(name)
			if !ok {
				missing = append(missing, name)
			}
			return val
		})
		if len(missing) > 0 {
			return fmt.Errorf("%s: biến môi trường chưa đặt: %s", f.name, strings.Join(missing, ", "))
		}
	}
	return nil
}

// Warnings lists risky but permitted settings; the CA logs them at startup.
func (c *CA) Warnings() []string {
	return c.Policy.HostWarnings()
}

// LogWarnings writes every Warnings entry at WARN level.
func (c *CA) LogWarnings(log *slog.Logger) {
	for _, w := range c.Warnings() {
		log.Warn("config", "warning", w)
	}
}

const (
	// MinAuditRetentionDays: issued certs must outlive their validity (host
	// certs: up to policy.MaxHostTTL = 90 days) so incidents can be traced.
	MinAuditRetentionDays = 90
	// MaxAuditRetentionDays: ~100 years; larger values are almost certainly typos.
	MaxAuditRetentionDays = 36500
)

// Validate checks semantic constraints after defaults are applied.
func (c *CA) Validate() error {
	if d := c.Audit.RetentionDays; d != 0 && (d < MinAuditRetentionDays || d > MaxAuditRetentionDays) {
		return fmt.Errorf("audit.retention_days phải là 0 (giữ vĩnh viễn) hoặc trong khoảng %d..%d, nhận %d",
			MinAuditRetentionDays, MaxAuditRetentionDays, d)
	}
	if err := c.Policy.Validate(); err != nil {
		return err
	}
	return nil
}
