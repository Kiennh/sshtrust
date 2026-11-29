package config

import (
	"strings"
	"testing"
)

// rate_limits.client_config_per_minute: own budget for /v1/client-config,
// 0 = default, negative = off, bounded like the other limits (L3).
func TestClientConfigPerMinute(t *testing.T) {
	c, err := loadBody(t, "rate_limits:\n  client_config_per_minute: 30\n  install_per_minute: 60\n")
	if err != nil || c.RateLimits.ClientConfigPerMinute != 30 || c.RateLimits.InstallPerMinute != 60 {
		t.Fatalf("got %+v, %v", c, err)
	}
	// Unset = 0 here (the server applies its default).
	if c, err = loadBody(t, ""); err != nil || c.RateLimits.ClientConfigPerMinute != 0 {
		t.Fatalf("unset: %v %v", c, err)
	}
	// Negative disables, with a warning (it is a public route).
	c, err = loadBody(t, "rate_limits:\n  client_config_per_minute: -1\n")
	if err != nil {
		t.Fatal(err)
	}
	if w := strings.Join(c.Warnings(), "\n"); !strings.Contains(w, "client_config_per_minute") {
		t.Errorf("no warning for disabled limit: %q", w)
	}
	_, err = loadBody(t, "rate_limits:\n  client_config_per_minute: 100001\n")
	if err == nil || !strings.Contains(err.Error(), "rate_limits.client_config_per_minute") {
		t.Errorf("over bound accepted: %v", err)
	}
}

// expose_host_pattern: default true; false hides host_pattern.
func TestExposeHostPattern(t *testing.T) {
	for body, want := range map[string]bool{
		"":                             true,
		"expose_host_pattern: true\n":  true,
		"expose_host_pattern: false\n": false,
	} {
		c, err := loadBody(t, body)
		if err != nil {
			t.Fatalf("%q: %v", body, err)
		}
		if got := c.HostPatternExposed(); got != want {
			t.Errorf("%q: exposed=%v, want %v", body, got, want)
		}
	}
	if !(&CA{}).HostPatternExposed() {
		t.Error("zero CA must expose by default")
	}
	// Not a bool: refused by the YAML decoder, never silently true.
	if _, err := loadBody(t, "expose_host_pattern: maybe\n"); err == nil {
		t.Error("non-bool accepted")
	}
}

// expose_host_pattern: false, or no host patterns at all, warns at startup:
// clients have no local override and the iOS app refuses "*".
func TestHostPatternWarnings(t *testing.T) {
	const marker = "app iOS"
	has := func(c *CA) bool { return strings.Contains(strings.Join(c.Warnings(), "\n"), marker) }
	c, err := loadBody(t, "expose_host_pattern: false\npolicy:\n  host_allow: [\"*.prod.evg.internal\"]\n")
	if err != nil || !has(c) {
		t.Errorf("expose=false: err %v, warnings %q", err, c.Warnings())
	}
	if c, err = loadBody(t, "policy:\n  host_allow: [\"*.prod.evg.internal\"]\n"); err != nil || has(c) {
		t.Errorf("host_allow set: err %v, warnings %q", err, c.Warnings())
	}
	if c, err = loadBody(t, ""); err != nil || !has(c) {
		t.Errorf("no host patterns: err %v, warnings %q", err, c.Warnings())
	}
	// policy.hosts alone is enough for a host_pattern.
	body := "policy:\n  hosts:\n    - client: sshtrust-node-db1\n      hostnames: [db1.evg.internal]\n"
	if c, err = loadBody(t, body); err != nil || has(c) {
		t.Errorf("policy.hosts set: err %v, warnings %q", err, c.Warnings())
	}
}

// rate_limits.auth_failed_per_minute (R6-01a): per-IP budget of failed
// bearer authentications; 0 = default, negative = off, bounded like the rest.
func TestAuthFailedPerMinute(t *testing.T) {
	c, err := loadBody(t, "rate_limits:\n  auth_failed_per_minute: 60\n")
	if err != nil || c.RateLimits.AuthFailedPerMinute != 60 {
		t.Fatalf("got %+v, %v", c, err)
	}
	if c, err = loadBody(t, ""); err != nil || c.RateLimits.AuthFailedPerMinute != 0 {
		t.Fatalf("unset: %v %v", c, err)
	}
	if c, err = loadBody(t, "rate_limits:\n  auth_failed_per_minute: -1\n"); err != nil || c.RateLimits.AuthFailedPerMinute != -1 {
		t.Fatalf("negative must be accepted (off): %v %v", c, err)
	}
	_, err = loadBody(t, "rate_limits:\n  auth_failed_per_minute: 100001\n")
	if err == nil || !strings.Contains(err.Error(), "rate_limits.auth_failed_per_minute") {
		t.Errorf("over bound accepted: %v", err)
	}
}
