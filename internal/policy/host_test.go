package policy

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
)

func hostCfg() *Config {
	c := &Config{Hosts: []HostRule{
		{Client: "sshtrust-node-prod", Hostnames: []string{"*.prod.evg.internal", "10.0.0.5"}},
		{Client: "sshtrust-node-dev", Hostnames: []string{"*.dev.evg.internal"}},
	}}
	c.Defaults()
	return c
}

func node(client string) *authn.Identity {
	return &authn.Identity{Subject: "sa-" + client, PreferredUsername: "service-account-" + client, AuthorizedParty: client}
}

func TestDecideHostAllowed(t *testing.T) {
	d, err := hostCfg().DecideHost(node("sshtrust-node-prod"), []string{"DB1.prod.evg.internal.", "10.0.0.5", "db1.prod.evg.internal"})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Hostnames) != 2 || d.Hostnames[0] != "db1.prod.evg.internal" || d.Hostnames[1] != "10.0.0.5" {
		t.Fatalf("hostnames %v", d.Hostnames)
	}
	if d.TTL != 30*24*time.Hour {
		t.Fatalf("ttl %s", d.TTL)
	}
}

func TestDecideHostDenied(t *testing.T) {
	c := hostCfg()
	human := &authn.Identity{Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "sshtrust-node-prod"}
	many := make([]string, MaxHostnames+1)
	for i := range many {
		many[i] = "a.prod.evg.internal"
	}
	cases := []struct {
		name string
		id   *authn.Identity
		req  []string
		want error
	}{
		{"nil identity", nil, []string{"a.prod.evg.internal"}, ErrNotNodeIdentity},
		{"human token via node client", human, []string{"a.prod.evg.internal"}, ErrNotNodeIdentity},
		{"human token via user client", &authn.Identity{PreferredUsername: "kien", AuthorizedParty: "sshtrust-client"}, []string{"a.prod.evg.internal"}, ErrNotNodeIdentity},
		{"unknown node client", node("sshtrust-node-other"), []string{"a.prod.evg.internal"}, ErrUnknownNode},
		{"no hostnames", node("sshtrust-node-prod"), nil, ErrNoHostnames},
		{"too many", node("sshtrust-node-prod"), many, ErrTooManyHostnames},
		{"other environment", node("sshtrust-node-dev"), []string{"db1.prod.evg.internal"}, ErrHostNotAllowed},
		{"one bad among good", node("sshtrust-node-prod"), []string{"a.prod.evg.internal", "evil.com"}, ErrHostNotAllowed},
		{"star crosses label", node("sshtrust-node-prod"), []string{"a.b.prod.evg.internal"}, ErrHostNotAllowed},
		{"suffix trick", node("sshtrust-node-prod"), []string{"aprod.evg.internal"}, ErrHostNotAllowed},
		{"wildcard requested", node("sshtrust-node-prod"), []string{"*.prod.evg.internal"}, ErrBadHostname},
		{"comma", node("sshtrust-node-prod"), []string{"a.prod.evg.internal,evil.com"}, ErrBadHostname},
		{"empty label", node("sshtrust-node-prod"), []string{"a..prod.evg.internal"}, ErrBadHostname},
		{"leading dash", node("sshtrust-node-prod"), []string{"-a.prod.evg.internal"}, ErrBadHostname},
		{"blank", node("sshtrust-node-prod"), []string{" "}, ErrBadHostname},
		{"ip not listed", node("sshtrust-node-prod"), []string{"10.0.0.6"}, ErrHostNotAllowed},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := c.DecideHost(tc.id, tc.req); !errors.Is(err, tc.want) {
				t.Fatalf("want %v, got %v", tc.want, err)
			}
		})
	}
}

func TestDecideHostNoRulesDeniesAll(t *testing.T) {
	c := &Config{}
	c.Defaults()
	if _, err := c.DecideHost(node("sshtrust-node-prod"), []string{"a.prod.evg.internal"}); !errors.Is(err, ErrUnknownNode) {
		t.Fatalf("got %v", err)
	}
}

func TestValidateHosts(t *testing.T) {
	if err := hostCfg().Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	bad := []Config{
		{Hosts: []HostRule{{Client: "", Hostnames: []string{"*.prod.evg.internal"}}}},
		{Hosts: []HostRule{{Client: "n", Hostnames: nil}}},
		{Hosts: []HostRule{{Client: "n", Hostnames: []string{"*"}}}},
		{Hosts: []HostRule{{Client: "n", Hostnames: []string{"*.*"}}}},
		{Hosts: []HostRule{{Client: "n", Hostnames: []string{"*.internal"}}}},
		{Hosts: []HostRule{{Client: "n", Hostnames: []string{"[.evg.internal"}}}},
		{Hosts: []HostRule{{Client: "n", Hostnames: []string{"a/b.evg.internal"}}}},
		{HostTTL: -time.Hour},
		{HostTTL: MaxHostTTL + time.Hour},
		{RequireAttestation: "maybe"},
	}
	for i, c := range bad {
		c.Defaults()
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: want error for %+v", i, c)
		}
	}
}

func TestIsServiceAccountClientIDClaims(t *testing.T) {
	base := func() *authn.Identity { return node("sshtrust-node-db1") }
	cases := []struct {
		name string
		mod  func(*authn.Identity)
		want bool
	}{
		{"no client id claims (old realms)", func(*authn.Identity) {}, true},
		{"client_id matches azp", func(id *authn.Identity) { id.ClientID = "sshtrust-node-db1" }, true},
		{"legacy clientId matches azp", func(id *authn.Identity) { id.LegacyClientID = "sshtrust-node-db1" }, true},
		{"client_id differs from azp", func(id *authn.Identity) { id.ClientID = "sshtrust-client" }, false},
		{"legacy clientId differs from azp", func(id *authn.Identity) { id.LegacyClientID = "sshtrust-client" }, false},
		{"one matches, other differs", func(id *authn.Identity) {
			id.ClientID = "sshtrust-node-db1"
			id.LegacyClientID = "other"
		}, false},
		{"empty azp", func(id *authn.Identity) { id.AuthorizedParty = "" }, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id := base()
			tc.mod(id)
			if got := IsServiceAccount(id); got != tc.want {
				t.Fatalf("IsServiceAccount = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestDecideHostSubjectPinning(t *testing.T) {
	c := &Config{Hosts: []HostRule{
		{Client: "sshtrust-node-db1-prod", Subject: "sa-uuid-db1", Hostnames: []string{"db1.prod.evg.internal"}},
	}}
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	good := &authn.Identity{Subject: "sa-uuid-db1", PreferredUsername: "service-account-sshtrust-node-db1-prod",
		AuthorizedParty: "sshtrust-node-db1-prod", ClientID: "sshtrust-node-db1-prod"}
	if _, err := c.DecideHost(good, []string{"db1.prod.evg.internal"}); err != nil {
		t.Fatalf("pinned service account rejected: %v", err)
	}
	// A human whose username mimics the service account, holding a token
	// with the node client's azp, has a different sub.
	impostor := &authn.Identity{Subject: "human-uuid", PreferredUsername: "service-account-sshtrust-node-db1-prod",
		AuthorizedParty: "sshtrust-node-db1-prod"}
	if _, err := c.DecideHost(impostor, []string{"db1.prod.evg.internal"}); !errors.Is(err, ErrNodeSubject) {
		t.Fatalf("impostor: want ErrNodeSubject, got %v", err)
	}
	// Same sub but client_id disagrees with azp.
	mixed := *good
	mixed.ClientID = "sshtrust-client"
	if _, err := c.DecideHost(&mixed, []string{"db1.prod.evg.internal"}); !errors.Is(err, ErrNotNodeIdentity) {
		t.Fatalf("client_id mismatch: want ErrNotNodeIdentity, got %v", err)
	}
	// Exact-hostname rule: a sibling host is out of scope.
	if _, err := c.DecideHost(good, []string{"db2.prod.evg.internal"}); !errors.Is(err, ErrHostNotAllowed) {
		t.Fatalf("sibling host: want ErrHostNotAllowed, got %v", err)
	}
}

func TestValidateHostsSubjectConsistency(t *testing.T) {
	bad := &Config{Hosts: []HostRule{
		{Client: "n", Subject: "s1", Hostnames: []string{"a.prod.evg.internal"}},
		{Client: "n", Hostnames: []string{"b.prod.evg.internal"}},
	}}
	bad.Defaults()
	if err := bad.Validate(); err == nil {
		t.Fatal("rules of one client with different subjects accepted")
	}
	ok := &Config{Hosts: []HostRule{
		{Client: "n", Subject: "s1", Hostnames: []string{"a.prod.evg.internal"}},
		{Client: "n", Subject: "s1", Hostnames: []string{"b.prod.evg.internal"}},
		{Client: "m", Hostnames: []string{"c.prod.evg.internal"}},
	}}
	ok.Defaults()
	if err := ok.Validate(); err != nil {
		t.Fatalf("consistent rules rejected: %v", err)
	}
}

func TestHostWarnings(t *testing.T) {
	c := &Config{Hosts: []HostRule{
		{Client: "sshtrust-node-db1-prod", Subject: "sa-db1", Hostnames: []string{"db1.prod.evg.internal", "10.0.0.5"}},
		{Client: "sshtrust-node-dev", Subject: "sa-dev", Hostnames: []string{"*.dev.evg.internal", "web?.dev.evg.internal"}},
		{Client: "sshtrust-node-db2-prod", Hostnames: []string{"db2.prod.evg.internal"}},
	}}
	c.Defaults()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	w := c.HostWarnings()
	if len(w) != 3 {
		t.Fatalf("want 3 warnings (2 wildcard + 1 missing subject), got %d: %q", len(w), w)
	}
	for _, s := range w[:2] {
		if !strings.Contains(s, "sshtrust-node-dev") || !strings.Contains(s, "wildcard") {
			t.Errorf("wildcard warning wrong: %q", s)
		}
	}
	if !strings.Contains(w[2], "sshtrust-node-db2-prod") || !strings.Contains(w[2], "subject") {
		t.Errorf("subject warning wrong: %q", w[2])
	}
	exact := &Config{Hosts: []HostRule{{Client: "n", Subject: "s", Hostnames: []string{"db1.prod.evg.internal"}}}}
	if w := exact.HostWarnings(); len(w) != 0 {
		t.Fatalf("exact pinned rule warned: %q", w)
	}
}

func TestCheckHumanIdentity(t *testing.T) {
	for _, id := range []*authn.Identity{
		nil,
		{Subject: "sa", PreferredUsername: "service-account-sshtrust-node-dev", AuthorizedParty: "sshtrust-node-dev"},
		{Subject: "sa", PreferredUsername: "service-account-sshtrust-admin", AuthorizedParty: "sshtrust-admin", ClientID: "sshtrust-admin"},
	} {
		if err := CheckHumanIdentity(id); !errors.Is(err, ErrServiceAccountToken) {
			t.Errorf("%+v: err = %v, want ErrServiceAccountToken", id, err)
		}
	}
	for _, id := range []*authn.Identity{
		{Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "sshtrust-client"},
		// client_id claim mismatching azp: not a service account of azp.
		{Subject: "u2", PreferredUsername: "service-account-x", AuthorizedParty: "y"},
	} {
		if err := CheckHumanIdentity(id); err != nil {
			t.Errorf("%+v: %v", id, err)
		}
	}
}

func TestCheckProvisionableNodeClient(t *testing.T) {
	c := &Config{Hosts: []HostRule{
		{Client: "sshtrust-node-prod", Hostnames: []string{"*.prod.evg.internal"}},
		{Client: "sshtrust-node-db1", Subject: "sa-db1", Hostnames: []string{"db1.prod.evg.internal"}},
		{Client: "mixed", Subject: "s", Hostnames: []string{"a.evg.internal"}},
		{Client: "mixed", Hostnames: []string{"b.evg.internal"}},
	}}
	for _, bad := range []string{"sshtrust-node-prod", "SSHTrust-Node-Prod", "mixed"} {
		if err := c.CheckProvisionableNodeClient(bad); !errors.Is(err, ErrNodeClientHostRule) {
			t.Errorf("%s: err = %v", bad, err)
		}
	}
	for _, ok := range []string{"sshtrust-node-db1", "sshtrust-node-new", "sshtrust-node-prod2"} {
		if err := c.CheckProvisionableNodeClient(ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
}
