package config

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

// loadBody loads a minimal valid config (with the required
// keycloak.admin_portal_client) followed by body.
func loadBody(t *testing.T, body string) (*CA, error) {
	t.Helper()
	return loadKeycloak(t, "  admin_portal_client: sshtrust-admin\n"+body)
}

// loadKeycloak is loadBody without a default admin_portal_client.
func loadKeycloak(t *testing.T, body string) (*CA, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.yaml")
	if err := os.WriteFile(p, []byte(withStepUp("keycloak:\n  issuer: https://sso.example.test/realms/corp\n  audience: sshtrust-ca\n"+body)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

// WithStepUp exports withStepUp to package config_test.
var WithStepUp = withStepUp

// withStepUp adds policy.required_acr: "2" (mandatory, see
// policy.ValidateRequiredACR) to a test config body that does not set it,
// inside its policy: section when it has one.
func withStepUp(body string) string {
	const line = "  required_acr: \"2\"\n"
	switch {
	case strings.Contains(body, "required_acr"):
		return body
	case strings.HasPrefix(body, "policy:\n"):
		return "policy:\n" + line + body[len("policy:\n"):]
	case strings.Contains(body, "\npolicy:\n"):
		return strings.Replace(body, "\npolicy:\n", "\npolicy:\n"+line, 1)
	}
	if body != "" && !strings.HasSuffix(body, "\n") {
		body += "\n"
	}
	return body + "policy:\n" + line
}

// WithPortalClient exports withPortalClient to package config_test.
var WithPortalClient = withPortalClient

// withPortalClient copies a shipped config, inserting
// keycloak.admin_portal_client after keycloak.audience when it is missing,
// as `make real-config` does for configs/ca.dev.yaml.
func withPortalClient(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	if !strings.Contains(s, "\n  admin_portal_client:") {
		lines := strings.Split(s, "\n")
		for i, l := range lines {
			if strings.HasPrefix(l, "  audience:") {
				lines = slices.Insert(lines, i+1, "  admin_portal_client: sshtrust-admin")
				break
			}
		}
		s = strings.Join(lines, "\n")
	}
	p := filepath.Join(t.TempDir(), filepath.Base(path))
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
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
		// configs/ca.dev.yaml leaves admin_portal_client to `make real-config`.
		c, err := Load(withPortalClient(t, f))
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
	c, err = loadKeycloak(t, "  admin_api: true\n"+clients)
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
		os.WriteFile(p, []byte(withStepUp("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n  admin_api: true\n"+clients)), 0o600)
		if _, err := Load(p); (err == nil) != ok {
			t.Errorf("issuer %s: err=%v, want ok=%v", issuer, err, ok)
		}
		// Feature off: the issuer shape is not required here.
		os.WriteFile(p, []byte(withStepUp("keycloak:\n  issuer: "+issuer+"\n  audience: sshtrust-ca\n  admin_portal_client: sshtrust-admin\n")), 0o600)
		if _, err := Load(p); err != nil {
			t.Errorf("issuer %s without admin_api: %v", issuer, err)
		}
	}
}

// keycloak.admin_portal_client is required in every configuration, with or
// without admin_api: /v1/admin/* never accepts tokens of other clients (the
// CLI), and there is no "any client" mode.
func TestAdminPortalClientAlwaysRequired(t *testing.T) {
	for _, body := range []string{
		"",
		"  admin_api: false\n",
		"  admin_api: true\n",
		"  admin_elevated_client: sshtrust-admin-elevated\n",
		"  admin_api: true\n  admin_elevated_client: sshtrust-admin-elevated\n",
		"  admin_portal_client: \"\"\n",
	} {
		_, err := loadKeycloak(t, body)
		if err == nil {
			t.Errorf("%q: config without admin_portal_client accepted", body)
			continue
		}
		for _, want := range []string{"keycloak.admin_portal_client bắt buộc", "admin portal", "CLI"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%q: error %q should mention %q", body, err, want)
			}
		}
	}
	// An env reference that expands to "" is missing too.
	t.Setenv("SSHTRUST_TEST_EMPTY_PORTAL", "")
	if _, err := loadKeycloak(t, "  admin_portal_client: ${SSHTRUST_TEST_EMPTY_PORTAL}\n"); err == nil ||
		!strings.Contains(err.Error(), "admin_portal_client") {
		t.Errorf("empty env admin_portal_client: %v", err)
	}
}

// H1: the portal client is always required; with admin_api the elevated
// client is too. Both must be valid, distinct and not the CA audience.
func TestAdminClients(t *testing.T) {
	if _, err := loadBody(t, "  admin_api: true\n"); err == nil || !strings.Contains(err.Error(), "admin_elevated_client") {
		t.Fatalf("admin_api without elevated client: %v", err)
	}
	for body, want := range map[string]string{
		"  admin_api: true\n  admin_portal_client: a\n  admin_elevated_client: a\n":           "khác nhau",
		"  admin_api: true\n  admin_portal_client: sshtrust-ca\n  admin_elevated_client: e\n": "keycloak.audience",
		"  admin_api: true\n  admin_portal_client: p\n  admin_elevated_client: sshtrust-ca\n": "keycloak.audience",
		"  admin_api: true\n  admin_portal_client: \"bad id\"\n  admin_elevated_client: e\n":  "admin_portal_client",
		"  admin_portal_client: \"bad id\"\n":                                                 "admin_portal_client",
		"  admin_portal_client: sshtrust-ca\n":                                                "keycloak.audience",
		"  admin_portal_client: p\n  admin_elevated_client: \"x;y\"\n":                        "admin_elevated_client",
		"  admin_portal_client: same\n  admin_elevated_client: same\n":                        "khác nhau",
	} {
		if _, err := loadKeycloak(t, body); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: err = %v, want mention of %q", body, err, want)
		}
	}
	// Without admin_api the elevated client stays optional.
	for _, body := range []string{"  admin_portal_client: sshtrust-admin\n",
		"  admin_portal_client: sshtrust-admin\n  admin_elevated_client: sshtrust-admin-elevated\n"} {
		if _, err := loadKeycloak(t, body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
	// Startup warnings: only the missing elevated client is worth one; the
	// portal client can no longer be missing.
	c, err := loadBody(t, "")
	if err != nil {
		t.Fatal(err)
	}
	w := strings.Join(c.Warnings(), "\n")
	if !strings.Contains(w, "admin_elevated_client") || strings.Contains(w, "admin_portal_client") || strings.Contains(w, "mọi client") {
		t.Errorf("warnings without elevated client: %q", w)
	}
	c, err = loadBody(t, "  admin_elevated_client: sshtrust-admin-elevated\n")
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(c.Warnings(), "\n"); strings.Contains(w, "admin_") {
		t.Errorf("no admin client warning expected: %q", w)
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

// Security review M2: policy.required_acr is mandatory; turning step-up MFA
// off takes the explicit value "none", which loads with a warning.
func TestRequiredACRMandatory(t *testing.T) {
	const base = "keycloak:\n  issuer: https://sso.example.test/realms/corp\n  audience: sshtrust-ca\n  admin_portal_client: sshtrust-admin\n"
	write := func(body string) string {
		p := filepath.Join(t.TempDir(), "ca.yaml")
		if err := os.WriteFile(p, []byte(base+body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for _, body := range []string{"", "policy:\n  default_ttl: 8h\n", "policy:\n  required_acr: \"\"\n", "policy:\n  required_acr: \" \"\n"} {
		_, err := Load(write(body))
		if err == nil || !strings.Contains(err.Error(), "policy.required_acr") {
			t.Errorf("%q: want required_acr error, got %v", body, err)
		}
	}
	c, err := Load(write("policy:\n  required_acr: none\n"))
	if err != nil {
		t.Fatalf("none: %v", err)
	}
	if !slices.ContainsFunc(c.Warnings(), func(w string) bool { return strings.Contains(w, "required_acr") }) {
		t.Fatalf("none must warn: %v", c.Warnings())
	}
	c, err = Load(write("policy:\n  required_acr: \"2\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if slices.ContainsFunc(c.Warnings(), func(w string) bool { return strings.Contains(w, "required_acr") }) {
		t.Fatalf("acr 2 must not warn: %v", c.Warnings())
	}
}
