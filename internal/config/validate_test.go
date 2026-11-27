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

func TestKeycloakAdminAPI(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil || c.Keycloak.AdminAPI {
		t.Fatalf("default must be off: %v", err)
	}
	const clients = "  admin_portal_client: sshtrust-admin\n  admin_elevated_client: sshtrust-admin-elevated\n"
	c, err = loadBody(t, "  admin_api: true\n"+clients)
	if err != nil || !c.Keycloak.AdminAPI || c.Keycloak.AdminPortalClient != "sshtrust-admin" || c.Keycloak.AdminElevatedClient != "sshtrust-admin-elevated" {
		t.Fatalf("admin_api: %+v %v", c, err)
	}
	// The admin's token travels to the issuer host: http only for loopback,
	// and the issuer must have the /realms/<realm> shape.
	for issuer, ok := range map[string]bool{
		"https://sso.example.test/realms/corp": true,
		"http://localhost:8080/realms/dev":     true,
		"http://keycloak:8080/realms/dev":      false,
		"https://sso.example.test/":            false,
	} {
		p := filepath.Join(t.TempDir(), "ca.yaml")
		os.WriteFile(p, []byte("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n  admin_api: true\n"+clients), 0o600)
		if _, err := Load(p); (err == nil) != ok {
			t.Errorf("issuer %s: err=%v, want ok=%v", issuer, err, ok)
		}
		// Feature off: the issuer shape is not required here.
		os.WriteFile(p, []byte("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n"), 0o600)
		if _, err := Load(p); err != nil {
			t.Errorf("issuer %s without admin_api: %v", issuer, err)
		}
	}
}

// H1: with admin_api, the portal and elevated clients are required, valid,
// distinct and not the CA audience. Without admin_api they stay optional.
func TestAdminClients(t *testing.T) {
	if _, err := loadBody(t, "  admin_api: true\n"); err == nil || !strings.Contains(err.Error(), "admin_portal_client") {
		t.Fatalf("admin_api without clients: %v", err)
	}
	if _, err := loadBody(t, "  admin_api: true\n  admin_portal_client: sshtrust-admin\n"); err == nil || !strings.Contains(err.Error(), "admin_elevated_client") {
		t.Fatalf("admin_api without elevated client: %v", err)
	}
	for body, want := range map[string]string{
		"  admin_api: true\n  admin_portal_client: a\n  admin_elevated_client: a\n":           "khác nhau",
		"  admin_api: true\n  admin_portal_client: sshtrust-ca\n  admin_elevated_client: e\n": "keycloak.audience",
		"  admin_api: true\n  admin_portal_client: p\n  admin_elevated_client: sshtrust-ca\n": "keycloak.audience",
		"  admin_api: true\n  admin_portal_client: \"bad id\"\n  admin_elevated_client: e\n":  "admin_portal_client",
		"  admin_portal_client: p\n  admin_elevated_client: \"x;y\"\n":                        "admin_elevated_client",
		"  admin_portal_client: same\n  admin_elevated_client: same\n":                        "khác nhau",
	} {
		if _, err := loadBody(t, body); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want mention of %q", body, err, want)
		}
	}
	// Optional without admin_api (existing deployments keep working).
	for _, body := range []string{"", "  admin_portal_client: sshtrust-admin\n", "  admin_elevated_client: sshtrust-admin-elevated\n"} {
		if _, err := loadBody(t, body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
	c, _ := loadBody(t, "")
	if w := strings.Join(c.Warnings(), "\n"); !strings.Contains(w, "admin_portal_client") {
		t.Errorf("missing admin clients should warn: %q", w)
	}
}

// keycloak.provisioner / keycloak.directory were removed: a config that
// still has them (even empty, even alongside admin_api) must not start.
func TestRemovedKeycloakKeysRejected(t *testing.T) {
	for body, key := range map[string]string{
		"  provisioner:\n    client_id: sshtrust-provisioner\n    client_secret_file: /run/secrets/prov\n": "keycloak.provisioner",
		"  directory:\n    client_id: sshtrust-directory\n    client_secret_file: /run/secrets/dir\n":      "keycloak.directory",
		"  provisioner: {}\n": "keycloak.provisioner",
		"  directory:\n":      "keycloak.directory",
		"  admin_api: true\n  provisioner:\n    client_id: p\n": "keycloak.provisioner",
	} {
		_, err := loadBody(t, body)
		if err == nil {
			t.Errorf("accepted %q", body)
			continue
		}
		for _, want := range []string{key, "keycloak.admin_api: true", "realm-management", "manage-clients", "view-users"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q: error %q should mention %q", body, err, want)
			}
		}
	}
	// Same names elsewhere are not affected.
	if _, err := loadBody(t, "policy:\n  group_prefix: /directory/\n"); err != nil {
		t.Error(err)
	}
}

func TestAdminReauthMaxAge(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil || c.AdminReauthMaxAge != 5*time.Minute {
		t.Fatalf("default: %v %v", c.AdminReauthMaxAge, err)
	}
	for v, want := range map[string]time.Duration{"1m": time.Minute, "15m": 15 * time.Minute, "1h": time.Hour, "90s": 90 * time.Second} {
		c, err := loadBody(t, "admin_reauth_max_age: "+v+"\n")
		if err != nil || c.AdminReauthMaxAge != want {
			t.Errorf("%s: %v %v", v, c, err)
		}
	}
	for _, v := range []string{"59s", "1h1s", "-5m", "24h", "abc"} {
		_, err := loadBody(t, "admin_reauth_max_age: "+v+"\n")
		if err == nil {
			t.Errorf("admin_reauth_max_age %s accepted", v)
		} else if v != "abc" && !strings.Contains(err.Error(), "admin_reauth_max_age") {
			t.Errorf("%s: error should name the field: %v", v, err)
		}
	}
}
