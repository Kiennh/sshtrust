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
	for _, body := range []string{"", "signer:\n  type: local\n", "signer:\n  type: vault\n  vault:\n    addr: http://v:8200\n    user_mount: ssh-user\n    host_mount: ssh-host\n"} {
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
		"signer:\n  type: vault\n  vault:\n    user_mount: ssh-user\n    host_mount: ssh-host\n",
		"signer:\n  type: vault\n  vault:\n    user_mount: ssh-user\n",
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
