// Package config loads the CA server configuration (YAML + env overrides).
package config

import (
	"fmt"
	"os"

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
		RetentionDays int `yaml:"retention_days"` // 0 = keep forever
	} `yaml:"audit"`

	Policy policy.Config `yaml:"policy"`
}

func Load(path string) (*CA, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c CA
	if err := yaml.Unmarshal([]byte(os.ExpandEnv(string(b))), &c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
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
	return &c, nil
}
