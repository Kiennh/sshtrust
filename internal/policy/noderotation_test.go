package policy

import (
	"errors"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

var rotatedAt = time.Date(2026, 11, 29, 9, 0, 0, 500_000_000, time.UTC) // half a second into the second

func tokenAt(client, sub string, iat int64) *authn.Identity {
	return &authn.Identity{Subject: sub, PreferredUsername: "service-account-" + client, AuthorizedParty: client, IssuedAt: iat}
}

// R2-01, R3-01: tokens issued at or before the rotation of the node client's
// secret plus NodeTokenRotationSkew (whole seconds, mark rounded down), and
// tokens without iat, are stale. The skew keeps a token made with the old
// secret out when Keycloak's clock is ahead of the CA's.
func TestNodeTokenPredatesRotation(t *testing.T) {
	sv := regSrv("1", "db1", "db1.prod.evg.internal", "node-db1", "sa-node-db1")
	never := *sv
	rotated := *sv
	rotated.NodeClientRotatedAt = rotatedAt
	mark := rotatedAt.Unix()
	skew := int64(NodeTokenRotationSkew / time.Second)
	if skew != 60 {
		t.Fatalf("skew %ds: update docs/vi/dev/keys.md section 9 with it", skew)
	}
	for _, tc := range []struct {
		name string
		id   *authn.Identity
		sv   *registry.Server
		want bool
	}{
		{"never rotated, old token", tokenAt("node-db1", "sa-node-db1", 1), &never, false},
		{"never rotated, no iat", tokenAt("node-db1", "sa-node-db1", 0), &never, false},
		{"issued long before", tokenAt("node-db1", "sa-node-db1", mark-3600), &rotated, true},
		{"issued one second before", tokenAt("node-db1", "sa-node-db1", mark-1), &rotated, true},
		{"issued in the second of the rotation", tokenAt("node-db1", "sa-node-db1", mark), &rotated, true},
		{"Keycloak one second ahead of the CA (R3-01)", tokenAt("node-db1", "sa-node-db1", mark+1), &rotated, true},
		{"Keycloak a few seconds ahead of the CA", tokenAt("node-db1", "sa-node-db1", mark+5), &rotated, true},
		{"iat = mark + skew: still refused", tokenAt("node-db1", "sa-node-db1", mark+skew), &rotated, true},
		{"iat = mark + skew + 1s: accepted", tokenAt("node-db1", "sa-node-db1", mark+skew+1), &rotated, false},
		{"long after", tokenAt("node-db1", "sa-node-db1", mark+3600), &rotated, false},
		{"no iat after a rotation: fail closed", tokenAt("node-db1", "sa-node-db1", 0), &rotated, true},
		{"negative iat", tokenAt("node-db1", "sa-node-db1", -5), &rotated, true},
		{"nil identity", nil, &rotated, false},
		{"nil server", tokenAt("node-db1", "sa-node-db1", 1), nil, false},
	} {
		if got := NodeTokenPredatesRotation(tc.id, tc.sv); got != tc.want {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
		}
	}
}

// The decision refuses a stale token before anything else about the request,
// for the registry path and for a client that also has a static rule.
func TestDecideHostRefusesTokenBeforeRotation(t *testing.T) {
	c := regCfg("*.prod.evg.internal")
	c.Hosts = []HostRule{{Client: "node-db1", Hostnames: []string{"db1.prod.evg.internal", "x.prod.evg.internal"}}}
	svs := regServers()
	svs[0].NodeClientRotatedAt = rotatedAt
	mark := rotatedAt.Unix()
	skew := int64(NodeTokenRotationSkew / time.Second)

	for _, iat := range []int64{0, mark - 60, mark, mark + 1, mark + skew} {
		_, err := c.DecideHostIn(tokenAt("node-db1", "sa-node-db1", iat), []string{"db1.prod.evg.internal"}, svs, c.HostAllow)
		var he *HostError
		if !errors.Is(err, ErrNodeTokenRotated) || !errors.As(err, &he) || he.Server != "db1" || he.Source != SourceServerRegistry {
			t.Errorf("iat %d: %v", iat, err)
		}
		// The static rule does not rescue it: same client, same secret.
		if _, err := c.DecideHostIn(tokenAt("node-db1", "sa-node-db1", iat), []string{"x.prod.evg.internal"}, svs, c.HostAllow); !errors.Is(err, ErrNodeTokenRotated) {
			t.Errorf("iat %d static hostname: %v", iat, err)
		}
	}
	if _, err := c.DecideHostIn(tokenAt("node-db1", "sa-node-db1", mark+skew+1), []string{"db1.prod.evg.internal"}, svs, c.HostAllow); err != nil {
		t.Fatalf("fresh token: %v", err)
	}
	// A wrong sub gets the sub error, never the rotation hint.
	reg := regCfg("*.prod.evg.internal")
	if _, err := reg.DecideHostIn(tokenAt("node-db1", "human-1", mark-60), []string{"db1.prod.evg.internal"}, svs, reg.HostAllow); errors.Is(err, ErrNodeTokenRotated) || !errors.Is(err, ErrNodeSubject) {
		t.Errorf("wrong sub: %v", err)
	}
	// Other clients are untouched, whatever their iat.
	if _, err := c.DecideHostIn(tokenAt("node-db2", "x", 0), []string{"db2.prod.evg.internal"}, svs, c.HostAllow); err != nil {
		t.Errorf("other client: %v", err)
	}
}
