package config

import (
	"strings"
	"testing"
)

func TestSignerTypeMustBeLocalOrVault(t *testing.T) {
	for _, typ := range []string{"Vault", "vaul", "file", "hsm", "local ", "VAULT"} {
		_, err := loadBody(t, "signer:\n  type: \""+typ+"\"\n")
		if err == nil || !strings.Contains(err.Error(), "signer.type") {
			t.Errorf("type %q: err = %v, want signer.type error", typ, err)
		}
	}
	for _, body := range []string{"", "signer:\n  type: local\n", "signer:\n  type: vault\n  vault:\n    addr: http://v:8200\n    user_mount: ssh-user\n    user_role: u\n    host_mount: ssh-host\n    host_role: h\n"} {
		if _, err := loadBody(t, body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// Security review M3: one key must not serve as both user CA and host CA.
func TestSignerRejectsSharedUserAndHostCA(t *testing.T) {
	cases := []struct{ name, body string }{
		{"vault same mount", "signer:\n  type: vault\n  vault:\n    user_mount: ssh\n    host_mount: ssh\n"},
		{"vault same mount, slashes", "signer:\n  type: vault\n  vault:\n    user_mount: ssh\n    host_mount: /ssh/\n"},
		{"local same file", "signer:\n  type: local\n  local:\n    user_ca_key: /k/ca\n    host_ca_key: /k/ca\n"},
		{"local same file, unclean", "signer:\n  type: local\n  local:\n    user_ca_key: /k/ca\n    host_ca_key: /k/./x/../ca\n"},
		{"default type local, same file", "signer:\n  local:\n    user_ca_key: /k/ca\n    host_ca_key: /k/ca\n"},
	}
	for _, tc := range cases {
		_, err := loadBody(t, tc.body)
		if err == nil || !strings.Contains(err.Error(), "signer.") {
			t.Errorf("%s: err = %v, want signer error", tc.name, err)
		}
	}
	// Distinct mounts / files, and a vault without host mount, are fine.
	for _, body := range []string{
		"signer:\n  type: vault\n  vault:\n    addr: https://v:8200\n    user_mount: ssh-user\n    user_role: u\n    host_mount: ssh-host\n    host_role: h\n",
		"signer:\n  type: vault\n  vault:\n    addr: https://v:8200\n    user_mount: ssh-user\n    user_role: u\n",
		"signer:\n  local:\n    user_ca_key: /k/user\n    host_ca_key: /k/host\n",
	} {
		if _, err := loadBody(t, body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

// Security review L6: configurable certificate lifetimes are bounded.
func TestPolicyTTLsAreBounded(t *testing.T) {
	for _, key := range []string{"default_ttl", "sensitive_ttl", "software_key_ttl"} {
		for _, v := range []string{"25h", "720h", "8760h", "-1h", "30s"} {
			_, err := loadBody(t, "policy:\n  "+key+": "+v+"\n")
			if err == nil || !strings.Contains(err.Error(), "policy."+key) {
				t.Errorf("%s=%s: err = %v, want policy.%s error", key, v, err, key)
			}
		}
		for _, v := range []string{"1m", "30m", "8h", "24h"} {
			if _, err := loadBody(t, "policy:\n  "+key+": "+v+"\n"); err != nil {
				t.Errorf("%s=%s: %v", key, v, err)
			}
		}
	}
}

func TestAutoApproveWarns(t *testing.T) {
	has := func(c *CA) bool {
		for _, w := range c.Warnings() {
			if strings.Contains(w, "auto_approve") {
				return true
			}
		}
		return false
	}
	on, err := loadBody(t, "auto_approve: true\n")
	if err != nil {
		t.Fatal(err)
	}
	if !has(on) {
		t.Fatal("auto_approve: true must warn at startup")
	}
	off, err := loadBody(t, "auto_approve: false\n")
	if err != nil {
		t.Fatal(err)
	}
	if has(off) {
		t.Fatal("auto_approve: false must not warn")
	}
}

func TestKRLRateLimitConfig(t *testing.T) {
	c, err := loadBody(t, "rate_limits:\n  krl_per_minute: 30\n")
	if err != nil || c.RateLimits.KRLPerMinute != 30 {
		t.Fatalf("krl_per_minute: %v %+v", err, c.RateLimits)
	}
	if _, err := loadBody(t, "rate_limits:\n  krl_per_minute: 100001\n"); err == nil || !strings.Contains(err.Error(), "krl_per_minute") {
		t.Fatalf("over the maximum: %v", err)
	}
	off, err := loadBody(t, "rate_limits:\n  krl_per_minute: -1\n")
	if err != nil {
		t.Fatal(err)
	}
	warned := false
	for _, w := range off.Warnings() {
		warned = warned || strings.Contains(w, "krl_per_minute")
	}
	if !warned {
		t.Fatal("disabling the KRL limit must warn")
	}
}

func vaultBody(kv ...string) string {
	m := map[string]string{"addr": "https://vault.internal:8200", "user_mount": "ssh-user", "user_role": "u", "host_mount": "ssh-host", "host_role": "h"}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	b := "signer:\n  type: vault\n  vault:\n"
	for _, k := range []string{"addr", "user_mount", "user_role", "host_mount", "host_role"} {
		if m[k] != "" {
			b += "    " + k + ": \"" + m[k] + "\"\n"
		}
	}
	return b
}

// R4-02: signer.vault is validated when signer.type is vault.
func TestVaultSignerConfigIsValidated(t *testing.T) {
	bad := []struct {
		name string
		body string
		want string
	}{
		{"addr empty", vaultBody("addr", ""), "signer.vault.addr"},
		{"addr no scheme", vaultBody("addr", "vault:8200"), "signer.vault.addr"},
		{"addr ftp", vaultBody("addr", "ftp://vault:8200"), "signer.vault.addr"},
		{"addr no host", vaultBody("addr", "https://"), "signer.vault.addr"},
		{"addr userinfo", vaultBody("addr", "https://root:pw@vault:8200"), "userinfo"},
		{"addr trailing slash", vaultBody("addr", "https://vault:8200/"), "'/'"},
		{"addr query", vaultBody("addr", "https://vault:8200?x=1"), "query"},
		{"addr empty query", vaultBody("addr", "https://vault:8200/?"), "signer.vault.addr"},
		{"addr fragment", vaultBody("addr", "https://vault:8200#x"), "signer.vault.addr"},
		{"user_mount empty", vaultBody("user_mount", ""), "user_mount"},
		{"user_role empty", vaultBody("user_role", ""), "user_role"},
		{"host_mount without role", vaultBody("host_role", ""), "host_role"},
		{"mount slash", vaultBody("user_mount", "/ssh-user"), "user_mount"},
		{"mount trailing slash", vaultBody("user_mount", "ssh-user/"), "user_mount"},
		{"mount dotdot", vaultBody("user_mount", "ssh/../sys"), "user_mount"},
		{"mount query", vaultBody("user_mount", "ssh?x"), "user_mount"},
		{"mount fragment", vaultBody("host_mount", "ssh#x"), "host_mount"},
		{"mount space", vaultBody("host_mount", "ssh host"), "host_mount"},
		{"role slash", vaultBody("user_role", "a/b"), "user_role"},
		{"role dotdot", vaultBody("host_role", ".."), "host_role"},
		{"role query", vaultBody("host_role", "r?x=1"), "host_role"},
	}
	for _, tc := range bad {
		_, err := loadBody(t, tc.body)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want %q", tc.name, err, tc.want)
		}
	}
	if _, err := loadBody(t, vaultBody("addr", "https://root:pw@vault:8200")); err == nil || strings.Contains(err.Error(), "root:pw") {
		t.Errorf("userinfo error leaks the credentials: %v", err)
	}
	good := []string{
		vaultBody(),
		vaultBody("addr", "http://vault:8200"),
		vaultBody("addr", "http://127.0.0.1:8200"),
		vaultBody("addr", "https://vault.internal/prefix"),
		vaultBody("addr", "https://[::1]:8200"),
		vaultBody("user_mount", "ssh/user", "host_mount", "ssh/host"),
		vaultBody("host_mount", "", "host_role", ""),
	}
	for _, body := range good {
		if _, err := loadBody(t, body); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
	// signer.type local ignores the vault block (dev config keeps a sample).
	if _, err := loadBody(t, "signer:\n  type: local\n  vault:\n    addr: bogus/\n"); err != nil {
		t.Errorf("local signer with an unused vault block: %v", err)
	}
}

// R4-02: plain http to a remote Vault warns; loopback, a single-label service
// name and https do not.
func TestVaultPlainHTTPWarning(t *testing.T) {
	has := func(addr string) bool {
		c, err := loadBody(t, vaultBody("addr", addr))
		if err != nil {
			t.Fatalf("%s: %v", addr, err)
		}
		for _, w := range c.Warnings() {
			if strings.Contains(w, "signer.vault.addr") {
				return true
			}
		}
		return false
	}
	for _, a := range []string{"http://vault.evgcorp.net:8200", "http://10.0.0.5:8200", "http://vault.internal", "http://[2001:db8::1]:8200"} {
		if !has(a) {
			t.Errorf("%s: no warning", a)
		}
	}
	for _, a := range []string{"http://vault:8200", "http://localhost:8200", "http://127.0.0.1:8200", "http://[::1]:8200", "https://vault.evgcorp.net:8200", "https://10.0.0.5:8200"} {
		if has(a) {
			t.Errorf("%s: unexpected warning", a)
		}
	}
}

// R4-03: DSNEnvVars names the variables database.dsn read.
func TestDSNEnvVars(t *testing.T) {
	t.Setenv("SSHTRUST_DB_DSN", "postgres://u:p@h/db")
	c, err := loadBody(t, "database:\n  dsn: \"${SSHTRUST_DB_DSN}\"\n")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.DSNEnvVars(); len(got) != 1 || got[0] != "SSHTRUST_DB_DSN" || c.Database.DSN != "postgres://u:p@h/db" {
		t.Fatalf("DSNEnvVars = %v, dsn %q", got, c.Database.DSN)
	}
	c, err = loadBody(t, "database:\n  dsn: postgres://u@h/db\n")
	if err != nil || len(c.DSNEnvVars()) != 0 {
		t.Fatalf("literal dsn: %v %v", err, c)
	}
}
