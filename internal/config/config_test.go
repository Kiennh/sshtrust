package config_test

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/config"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.yaml")
	if err := os.WriteFile(p, []byte(config.WithStepUp(body)), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const minimalValid = `
keycloak:
  issuer: https://sso.example.test/realms/corp
  audience: sshtrust-ca
  admin_portal_client: sshtrust-admin
`

func TestLoadAppliesDefaults(t *testing.T) {
	c, err := config.Load(writeConfig(t, minimalValid))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Listen != ":8443" {
		t.Errorf("Listen = %q, want :8443", c.Listen)
	}
	if c.Signer.Type != "local" {
		t.Errorf("Signer.Type = %q, want local", c.Signer.Type)
	}
	if c.Keycloak.Issuer != "https://sso.example.test/realms/corp" || c.Keycloak.Audience != "sshtrust-ca" {
		t.Errorf("keycloak = %+v", c.Keycloak)
	}
	if c.Policy.GroupPrefix != "/ssh/" {
		t.Errorf("Policy.GroupPrefix = %q, want /ssh/", c.Policy.GroupPrefix)
	}
	if c.Policy.DefaultTTL != 8*time.Hour {
		t.Errorf("Policy.DefaultTTL = %v, want 8h", c.Policy.DefaultTTL)
	}
	if c.Policy.SensitiveTTL != time.Hour {
		t.Errorf("Policy.SensitiveTTL = %v, want 1h", c.Policy.SensitiveTTL)
	}
	if c.Policy.SoftwareKeyTTL != time.Hour {
		t.Errorf("Policy.SoftwareKeyTTL = %v, want 1h", c.Policy.SoftwareKeyTTL)
	}
	if c.Policy.RequireAttestation != "record" {
		t.Errorf("Policy.RequireAttestation = %q, want record", c.Policy.RequireAttestation)
	}
	if c.AutoApprove {
		t.Error("AutoApprove must default to false")
	}
}

func TestLoadKeepsExplicitValues(t *testing.T) {
	body := `
listen: ":9443"
tls:
  cert: /etc/sshtrust/tls.crt
  key: /etc/sshtrust/tls.key
keycloak:
  issuer: https://sso.example.test/realms/corp
  audience: sshtrust-ca
  admin_portal_client: sshtrust-admin
database:
  dsn: postgres://sshtrust@db.internal/sshtrust
signer:
  type: vault
  vault:
    addr: https://vault.internal:8200
    user_mount: ssh-user
    user_role: user-signer
    host_mount: ssh-host
    host_role: host-signer
admin_group: /sshtrust/admins
auto_approve: true
audit:
  retention_days: 90
policy:
  group_prefix: /corp/ssh/
  default_ttl: 2h
  sensitive_ttl: 15m
  software_key_ttl: 30m
  required_acr: "2"
`
	c, err := config.Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Listen != ":9443" || c.TLS.Cert != "/etc/sshtrust/tls.crt" || c.TLS.Key != "/etc/sshtrust/tls.key" {
		t.Errorf("listen/tls = %q %+v", c.Listen, c.TLS)
	}
	if c.Database.DSN != "postgres://sshtrust@db.internal/sshtrust" {
		t.Errorf("dsn = %q", c.Database.DSN)
	}
	if c.Signer.Type != "vault" || c.Signer.Vault.Addr != "https://vault.internal:8200" ||
		c.Signer.Vault.UserMount != "ssh-user" || c.Signer.Vault.UserRole != "user-signer" ||
		c.Signer.Vault.HostMount != "ssh-host" || c.Signer.Vault.HostRole != "host-signer" {
		t.Errorf("signer = %+v", c.Signer)
	}
	if c.AdminGroup != "/sshtrust/admins" || !c.AutoApprove || c.Audit.RetentionDays != 90 {
		t.Errorf("admin/auto_approve/audit = %q %v %d", c.AdminGroup, c.AutoApprove, c.Audit.RetentionDays)
	}
	if c.Policy.GroupPrefix != "/corp/ssh/" || c.Policy.DefaultTTL != 2*time.Hour ||
		c.Policy.SensitiveTTL != 15*time.Minute || c.Policy.SoftwareKeyTTL != 30*time.Minute ||
		c.Policy.RequiredACR != "2" {
		t.Errorf("policy = %+v", c.Policy)
	}
}

func TestLoadRequiresKeycloakIssuerAndAudience(t *testing.T) {
	cases := map[string]string{
		"missing issuer":   "keycloak:\n  audience: sshtrust-ca\n",
		"missing audience": "keycloak:\n  issuer: https://sso.example.test/realms/corp\n",
		"empty keycloak":   "listen: \":8443\"\n",
		"empty file":       "",
	}
	for name, body := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := config.Load(writeConfig(t, body)); err == nil {
				t.Fatal("expected error")
			}
		})
	}
}

func TestLoadMissingFile(t *testing.T) {
	_, err := config.Load(filepath.Join(t.TempDir(), "nope.yaml"))
	if !os.IsNotExist(err) {
		t.Fatalf("err = %v, want not-exist", err)
	}
}

func TestLoadInvalidYAML(t *testing.T) {
	_, err := config.Load(writeConfig(t, "keycloak: [unclosed\n"))
	if err == nil || !strings.Contains(err.Error(), "parse") {
		t.Fatalf("err = %v, want parse error", err)
	}
}

func TestLoadInvalidDuration(t *testing.T) {
	body := minimalValid + "policy:\n  default_ttl: eight-hours\n"
	if _, err := config.Load(writeConfig(t, body)); err == nil {
		t.Fatal("invalid duration accepted")
	}
}

func TestLoadExpandsEnvironment(t *testing.T) {
	t.Setenv("SSHTRUST_TEST_ISSUER", "https://sso.example.test/realms/from-env")
	t.Setenv("SSHTRUST_TEST_DSN", "postgres://u:p@db/x")
	body := `
keycloak:
  issuer: ${SSHTRUST_TEST_ISSUER}
  audience: sshtrust-ca
  admin_portal_client: sshtrust-admin
database:
  dsn: ${SSHTRUST_TEST_DSN}
`
	c, err := config.Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Keycloak.Issuer != "https://sso.example.test/realms/from-env" {
		t.Errorf("issuer = %q", c.Keycloak.Issuer)
	}
	if c.Database.DSN != "postgres://u:p@db/x" {
		t.Errorf("dsn = %q", c.Database.DSN)
	}
}

func TestLoadUnsetEnvironmentVariableFailsRequiredFields(t *testing.T) {
	// Biến chưa đặt → chuỗi rỗng → phải bị bắt bởi kiểm tra bắt buộc.
	os.Unsetenv("SSHTRUST_TEST_UNSET_ISSUER")
	body := "keycloak:\n  issuer: ${SSHTRUST_TEST_UNSET_ISSUER}\n  audience: sshtrust-ca\n"
	if _, err := config.Load(writeConfig(t, body)); err == nil {
		t.Fatal("unset env var for issuer accepted")
	}
}

// Hồi quy: trước đây os.ExpandEnv chạy trên toàn file TRƯỚC khi parse YAML,
// nên giá trị env được chèn thô vào YAML (ví dụ đổi audience qua flow mapping
// + comment). Nay YAML được parse trước, chỉ giá trị chuỗi được mở rộng.
func TestLoadEnvValueCannotInjectYAMLKeys(t *testing.T) {
	t.Setenv("SSHTRUST_TEST_INJECT", "https://sso.example.test/realms/x, audience: injected}  #")
	// '{' là ký tự flow trong YAML nên tham chiếu trong flow mapping phải đặt
	// trong ngoặc kép; dạng block không cần.
	for name, body := range map[string]string{
		"flow":  "keycloak: {issuer: \"${SSHTRUST_TEST_INJECT}\", audience: sshtrust-ca, admin_portal_client: sshtrust-admin}\n",
		"block": "keycloak:\n  issuer: ${SSHTRUST_TEST_INJECT}\n  audience: sshtrust-ca\n  admin_portal_client: sshtrust-admin\n",
	} {
		t.Run(name, func(t *testing.T) {
			c, err := config.Load(writeConfig(t, body))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if c.Keycloak.Audience != "sshtrust-ca" {
				t.Fatalf("env value overrode audience: %q", c.Keycloak.Audience)
			}
			if c.Keycloak.Issuer != "https://sso.example.test/realms/x, audience: injected}  #" {
				t.Fatalf("issuer must be the raw env value, got %q", c.Keycloak.Issuer)
			}
		})
	}
}

func TestLoadEnvKeepsDollarInValues(t *testing.T) {
	// Mật khẩu DSN chứa '$' (kể cả dạng $VAR trần) phải giữ nguyên, cả khi
	// viết thẳng trong file lẫn khi đến từ env.
	t.Setenv("SSHTRUST_TEST_DSN", "postgres://u:p$a$$w${X}rd@db/x")
	t.Setenv("HOME", "/should-not-appear")
	body := minimalValid + "database:\n  dsn: ${SSHTRUST_TEST_DSN}\ntls:\n  cert: /etc/$HOME/a$b.crt\n"
	c, err := config.Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.Database.DSN != "postgres://u:p$a$$w${X}rd@db/x" {
		t.Errorf("dsn = %q (env value must not be re-expanded)", c.Database.DSN)
	}
	if c.TLS.Cert != "/etc/$HOME/a$b.crt" {
		t.Errorf("tls.cert = %q (bare $VAR must stay literal)", c.TLS.Cert)
	}
}

func TestLoadEnvOnlyAllowListedFields(t *testing.T) {
	t.Setenv("SSHTRUST_TEST_GROUP", "/evil")
	body := minimalValid + "admin_group: ${SSHTRUST_TEST_GROUP}\npolicy:\n  group_prefix: ${SSHTRUST_TEST_GROUP}\n"
	c, err := config.Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if c.AdminGroup != "${SSHTRUST_TEST_GROUP}" || c.Policy.GroupPrefix != "${SSHTRUST_TEST_GROUP}" {
		t.Fatalf("non-allow-listed fields expanded: %q %q", c.AdminGroup, c.Policy.GroupPrefix)
	}
}

func TestLoadEnvUnsetVariableIsError(t *testing.T) {
	_ = os.Unsetenv("SSHTRUST_TEST_UNSET_DSN")
	body := minimalValid + "database:\n  dsn: ${SSHTRUST_TEST_UNSET_DSN}\n"
	_, err := config.Load(writeConfig(t, body))
	if err == nil || !strings.Contains(err.Error(), "SSHTRUST_TEST_UNSET_DSN") {
		t.Fatalf("err = %v, want unset-variable error (no silent in-memory fallback)", err)
	}
	// Set but empty is allowed (explicit choice).
	t.Setenv("SSHTRUST_TEST_EMPTY_DSN", "")
	c, err := config.Load(writeConfig(t, minimalValid+"database:\n  dsn: ${SSHTRUST_TEST_EMPTY_DSN}\n"))
	if err != nil {
		t.Fatalf("empty env: %v", err)
	}
	if c.Database.DSN != "" {
		t.Fatalf("dsn = %q, want empty", c.Database.DSN)
	}
}

func TestLogWarningsForWildcardHostRules(t *testing.T) {
	body := minimalValid + `policy:
  hosts:
    - client: sshtrust-node-db1-prod
      subject: 11111111-2222-3333-4444-555555555555
      hostnames: ["db1.prod.evg.internal"]
    - client: sshtrust-node-dev
      subject: 66666666-2222-3333-4444-555555555555
      hostnames: ["*.dev.evg.internal"]
`
	c, err := config.Load(writeConfig(t, body))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	var buf bytes.Buffer
	c.LogWarnings(slog.New(slog.NewTextHandler(&buf, nil)))
	out := buf.String()
	if strings.Count(out, "policy.hosts") != 1 || !strings.Contains(out, "*.dev.evg.internal") {
		t.Fatalf("want one WARN for the wildcard rule, got:\n%s", out)
	}
	if strings.Contains(out, "db1.prod.evg.internal") {
		t.Fatalf("exact pinned rule must not warn:\n%s", out)
	}
}
