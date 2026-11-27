package config_test

import (
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/policy"
)

func TestCORSOrigins(t *testing.T) {
	ok := []string{"https://admin.evg.vn", "http://localhost:5173", "https://[::1]:8443"}
	for _, o := range ok {
		if _, err := config.Load(writeConfig(t, minimalValid+"cors_origins: [\""+o+"\"]\n")); err != nil {
			t.Errorf("%s: %v", o, err)
		}
	}
	bad := []string{"*", "https://*.evg.vn", "https://admin.evg.vn/", "https://admin.evg.vn/path", "admin.evg.vn",
		"ftp://admin.evg.vn", "https://user@admin.evg.vn", "https://Admin.evg.vn", "null", "https://admin.evg.vn?x=1"}
	for _, o := range bad {
		if _, err := config.Load(writeConfig(t, minimalValid+"cors_origins: [\""+o+"\"]\n")); err == nil {
			t.Errorf("%s accepted", o)
		}
	}
}

func TestShippedConfigs(t *testing.T) {
	// The dev file leaves admin_portal_client to `make real-config`.
	dev, err := config.Load(config.WithPortalClient(t, "../../configs/ca.dev.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(dev.Seed.Servers) != 1 || dev.Seed.Servers[0].Name != "sshd-1" || dev.Seed.Servers[0].Port != 2222 ||
		len(dev.Seed.Grants) != 1 || dev.Seed.Grants[0].Subject != "dev-team" {
		t.Fatalf("dev seed %+v cors %v", dev.Seed, dev.CORSOrigins)
	}
	if dev.AuditRetention() != 365*24*time.Hour {
		t.Fatalf("retention %v", dev.AuditRetention())
	}
	t.Setenv("SSHTRUST_DB_DSN", "postgres://x")
	prod, err := config.Load("../../configs/ca.prod.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if len(prod.Seed.Servers) != 0 || len(prod.Seed.Grants) != 0 {
		t.Fatal("prod example must not seed")
	}
	// Step-up MFA stays on in both shipped configs (M2).
	for name, c := range map[string]*config.CA{"dev": dev, "prod": prod} {
		if c.Policy.RequiredACR == "" || c.Policy.RequiredACR == policy.ACRNone {
			t.Errorf("%s: required_acr = %q", name, c.Policy.RequiredACR)
		}
	}
}

func TestSeedNeedsEnabled(t *testing.T) {
	body := minimalValid + `
seed:
  servers:
    - { name: s1, hostname: h, env: dev, accounts: [a] }
`
	if _, err := config.Load(writeConfig(t, body)); err == nil {
		t.Fatal("seed entries without enabled must be rejected")
	}
	c, err := config.Load(writeConfig(t, body+"  enabled: true\n"))
	if err != nil || !c.Seed.Enabled {
		t.Fatalf("%+v %v", c, err)
	}
}
