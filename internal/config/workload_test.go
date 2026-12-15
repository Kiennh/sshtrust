package config

import (
	"strings"
	"testing"
	"time"
)

const wlGoodBlock = `workload:
  enabled: true
  issuers:
    - name: github
      kind: github
      issuer: https://token.actions.githubusercontent.com
      audience: sshtrust-ca
      require_claims: { repository_owner: evgcorp }
    - name: agents
      kind: keycloak
      audience: sshtrust-agents
`

func TestLoadWorkloadBlock(t *testing.T) {
	c, err := loadBody(t, wlGoodBlock)
	if err != nil {
		t.Fatal(err)
	}
	w := c.Workload
	if !w.Enabled || w.MaxTTL != 15*time.Minute || w.MaxTokenAge != 10*time.Minute || w.SensitiveApprovals != 1 ||
		w.ReviewDays != 90 || w.MaxPending != 50 || w.PendingTTL != 168*time.Hour || w.MaxServers != 20 || w.RequestsPerMinute != 30 {
		t.Fatalf("defaults not applied: %+v", w)
	}
	// A keycloak issuer left empty takes keycloak.issuer.
	if w.Issuers[1].Issuer != "https://sso.example.test/realms/corp" || w.Issuers[0].RequireClaims["repository_owner"] != "evgcorp" {
		t.Fatalf("issuers: %+v", w.Issuers)
	}
	// 1 approval is the default and gives no warning (docs O4).
	for _, wn := range c.Warnings() {
		if strings.Contains(wn, "workload") || strings.Contains(wn, "sensitive_approvals") {
			t.Fatalf("unexpected warning: %s", wn)
		}
	}
}

func TestLoadWorkloadDisabledByDefault(t *testing.T) {
	c, err := loadBody(t, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Workload.Enabled || len(c.Workload.Issuers) != 0 {
		t.Fatalf("workload on without being asked: %+v", c.Workload)
	}
}

func TestLoadWorkloadCustomCeilings(t *testing.T) {
	c, err := loadBody(t, strings.Replace(wlGoodBlock, "  enabled: true\n",
		"  enabled: true\n  max_ttl: 10m\n  max_token_age: 5m\n  max_servers: 5\n  sensitive_approvals: 2\n  review_days: 30\n  max_pending: 10\n  pending_ttl: 24h\n  requests_per_minute: 6\n", 1))
	if err != nil {
		t.Fatal(err)
	}
	w := c.Workload
	if w.MaxTTL != 10*time.Minute || w.MaxTokenAge != 5*time.Minute || w.MaxServers != 5 || w.SensitiveApprovals != 2 ||
		w.ReviewDays != 30 || w.MaxPending != 10 || w.PendingTTL != 24*time.Hour || w.RequestsPerMinute != 6 {
		t.Fatalf("%+v", w)
	}
}

func TestLoadWorkloadRefusals(t *testing.T) {
	cases := map[string]struct {
		body string
		want string // part of the error
	}{
		"enabled, no issuers": {"workload:\n  enabled: true\n", "issuers rỗng"},
		"github without require_claims": {`workload:
  enabled: true
  issuers:
    - { name: github, kind: github, issuer: "https://token.actions.githubusercontent.com", audience: sshtrust-ca }
`, "require_claims"},
		"http issuer": {`workload:
  enabled: true
  issuers:
    - { name: k8s, kind: kubernetes, issuer: "http://k8s.example", audience: sshtrust-ca }
`, "https"},
		"keycloak points elsewhere": {`workload:
  enabled: true
  issuers:
    - { name: agents, kind: keycloak, issuer: "https://other.example/realms/x", audience: sshtrust-ca }
`, "keycloak.issuer"},
		"max_ttl above 15m": {strings.Replace(wlGoodBlock, "  enabled: true\n", "  enabled: true\n  max_ttl: 1h\n", 1), "max_ttl"},
		"approvals 99":      {strings.Replace(wlGoodBlock, "  enabled: true\n", "  enabled: true\n  sensitive_approvals: 99\n", 1), "sensitive_approvals"},
		// Unknown keys are refused: a typo must not silently keep a default,
		// and invented switches must not look accepted.
		"auto_approve":               {strings.Replace(wlGoodBlock, "  enabled: true\n", "  enabled: true\n  auto_approve: true\n", 1), "auto_approve"},
		"typo in a key":              {strings.Replace(wlGoodBlock, "  enabled: true\n", "  enabled: true\n  sensitive_approval: 2\n", 1), "sensitive_approval"},
		"unknown key in an issuer":   {strings.Replace(wlGoodBlock, "      kind: keycloak\n", "      kind: keycloak\n      auto_approve: true\n", 1), "auto_approve"},
		"approve_for in an issuer":   {strings.Replace(wlGoodBlock, "      kind: keycloak\n", "      kind: keycloak\n      approve_for: [x]\n", 1), "approve_for"},
		"wrong type for max_servers": {strings.Replace(wlGoodBlock, "  enabled: true\n", "  enabled: true\n  max_servers: many\n", 1), "max_servers"},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := loadBody(t, tc.body)
			if err == nil {
				t.Fatal("loaded")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}

// A copy of the CA struct built in code (not Load) still validates the block.
func TestValidateWorkloadOnBuiltConfig(t *testing.T) {
	c, err := loadBody(t, wlGoodBlock)
	if err != nil {
		t.Fatal(err)
	}
	c.Workload.Issuers[0].RequireClaims = nil
	if err := c.Validate(); err == nil {
		t.Fatal("github issuer without require_claims accepted by Validate")
	}
}

// L1: a keycloak workload issuer with the audience of user tokens is refused at load.
func TestLoadWorkloadKeycloakAudienceEqualsUserAudience(t *testing.T) {
	_, err := loadBody(t, strings.Replace(wlGoodBlock, "audience: sshtrust-agents", "audience: sshtrust-ca", 1))
	if err == nil || !strings.Contains(err.Error(), "keycloak.audience") {
		t.Fatalf("err = %v", err)
	}
}
