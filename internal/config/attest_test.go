package config_test

import (
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/config"
)

// policy.admin_attestation (docs/vi/dev/keys.md 3.1): default off, on in the dev
// config, off in the prod example, refused together with enforce.
func TestAdminAttestationConfig(t *testing.T) {
	c, err := config.Load(writeConfig(t, minimalValid))
	if err != nil || c.Policy.AdminAttestation {
		t.Fatalf("default must be false: %+v %v", c.Policy.AdminAttestation, err)
	}
	for _, w := range c.Warnings() {
		if strings.Contains(w, "admin_attestation") {
			t.Fatalf("unexpected warning: %s", w)
		}
	}

	c, err = config.Load(writeConfig(t, minimalValid+"policy:\n  admin_attestation: true\n"))
	if err != nil || !c.Policy.AdminAttestation {
		t.Fatalf("on: %+v %v", c, err)
	}
	if !strings.Contains(strings.Join(c.Warnings(), "\n"), "policy.admin_attestation: true") {
		t.Fatalf("admin_attestation on must be warned about: %v", c.Warnings())
	}

	_, err = config.Load(writeConfig(t, minimalValid+"policy:\n  admin_attestation: true\n  require_attestation: enforce\n"))
	if err == nil || !strings.Contains(err.Error(), "admin_attestation") {
		t.Fatalf("admin_attestation with enforce must be refused, got %v", err)
	}

	dev, err := config.Load(config.WithPortalClient(t, "../../configs/ca.dev.yaml"))
	if err != nil || !dev.Policy.AdminAttestation {
		t.Fatalf("dev config: admin_attestation must be true: %v", err)
	}
	t.Setenv("SSHTRUST_DB_DSN", "postgres://x")
	prod, err := config.Load("../../configs/ca.prod.example.yaml")
	if err != nil || prod.Policy.AdminAttestation {
		t.Fatalf("prod example: admin_attestation must be false: %v", err)
	}
}
