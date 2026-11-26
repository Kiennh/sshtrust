package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func loadBody(t *testing.T, body string) (*CA, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.yaml")
	if err := os.WriteFile(p, []byte("keycloak:\n  issuer: https://sso.example.test/realms/corp\n  audience: sshtrust-ca\n"+body), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestAuditRetentionDays(t *testing.T) {
	ok := map[string]int{"": 0, "audit:\n  retention_days: 0\n": 0, "audit:\n  retention_days: 90\n": 90, "audit:\n  retention_days: 365\n": 365, "audit:\n  retention_days: 36500\n": 36500}
	for body, want := range ok {
		c, err := loadBody(t, body)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if c.Audit.RetentionDays != want {
			t.Fatalf("%q: got %d", body, c.Audit.RetentionDays)
		}
	}
	for _, d := range []string{"-1", "1", "89", "36501", "abc"} {
		if _, err := loadBody(t, "audit:\n  retention_days: "+d+"\n"); err == nil {
			t.Errorf("retention_days %s accepted", d)
		} else if d != "abc" && !strings.Contains(err.Error(), "audit.retention_days") {
			t.Errorf("retention_days %s: error should name the field, got %v", d, err)
		}
	}
}

func TestPolicyHostsValidatedOnLoad(t *testing.T) {
	c, err := loadBody(t, "policy:\n  hosts:\n    - client: sshtrust-node-prod\n      hostnames: [\"*.prod.evg.internal\"]\n")
	if err != nil {
		t.Fatal(err)
	}
	if c.Policy.HostTTL != 30*24*time.Hour || len(c.Policy.Hosts) != 1 {
		t.Fatalf("policy %+v", c.Policy)
	}
	for _, body := range []string{
		"policy:\n  hosts:\n    - client: n\n      hostnames: [\"*\"]\n",
		"policy:\n  hosts:\n    - hostnames: [\"*.prod.evg.internal\"]\n",
		"policy:\n  host_ttl: 2160h1s\n",
		"policy:\n  require_attestation: maybe\n",
	} {
		if _, err := loadBody(t, body); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
}

// The shipped config files must stay loadable.
func TestShippedConfigsLoad(t *testing.T) {
	t.Setenv("SSHTRUST_DB_DSN", "postgres://x")
	files, _ := filepath.Glob("../../configs/*.yaml")
	if len(files) == 0 {
		t.Fatal("no configs found")
	}
	for _, f := range files {
		c, err := Load(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if c.Audit.RetentionDays == 0 {
			t.Errorf("%s: audit.retention_days should be set explicitly", f)
		}
	}
}

func TestKeycloakProvisioner(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil || c.NodeClientProvisioning() {
		t.Fatalf("default must be off: %v", err)
	}
	t.Setenv("PROV_SECRET_FILE", "/run/secrets/prov")
	c, err = loadBody(t, "  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: ${PROV_SECRET_FILE}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !c.NodeClientProvisioning() || c.Keycloak.Provisioner.ClientSecretFile != "/run/secrets/prov" {
		t.Fatalf("provisioner = %+v", c.Keycloak.Provisioner)
	}
	for _, body := range []string{
		"  provisioner:\n    client_id: sshtrust-provisioner\n",
		"  provisioner:\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: \"bad id\"\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: \"x;rm\"\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: sshtrust-ca\n    client_secret_file: /run/secrets/prov\n",
		"  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: relative/prov\n",
		"  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: ${PROV_UNSET_VAR}\n",
	} {
		if _, err := loadBody(t, body); err == nil {
			t.Errorf("accepted %q", body)
		}
	}
	// The provisioner secret travels to the issuer host: http only for loopback.
	for issuer, ok := range map[string]bool{
		"https://sso.example.test/realms/corp": true,
		"http://localhost:8080/realms/dev":     true,
		"http://keycloak:8080/realms/dev":      false,
		"https://sso.example.test/":            false,
	} {
		p := filepath.Join(t.TempDir(), "ca.yaml")
		os.WriteFile(p, []byte("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n  provisioner:\n    client_id: p\n    client_secret_file: /s\n"), 0o600)
		if _, err := Load(p); (err == nil) != ok {
			t.Errorf("issuer %s: err=%v, want ok=%v", issuer, err, ok)
		}
	}
}
