package policy

import (
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func cfg() *Config {
	c := &Config{Sensitive: []string{"root", "prod-*"}, RequiredACR: "2", SoftwareKeyDenied: []string{"prod-*"}}
	c.Defaults()
	return c
}

func dev(prot registry.KeyProtection) *registry.Device {
	return &registry.Device{OwnerSub: "u1", Status: registry.StatusActive, KeyProtection: prot}
}

func TestPrincipalsFromGroups(t *testing.T) {
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/dev-team", "/other/x", "/ssh/a/b"}}
	d, err := cfg().Decide(id, dev(registry.KeyTPM), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Principals) != 1 || d.Principals[0] != "dev-team" || d.TTL != 8*time.Hour {
		t.Fatalf("got %+v", d)
	}
}

func TestSensitiveNeedsStepUp(t *testing.T) {
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/prod-admin"}, ACR: "1"}
	if _, err := cfg().Decide(id, dev(registry.KeyTPM), nil); err != ErrStepUp {
		t.Fatalf("want ErrStepUp, got %v", err)
	}
	id.ACR = "2"
	d, err := cfg().Decide(id, dev(registry.KeyTPM), nil)
	if err != nil || d.TTL != time.Hour {
		t.Fatalf("got %+v %v", d, err)
	}
}

func TestSoftwareKeyRestricted(t *testing.T) {
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/prod-admin", "/ssh/dev-team"}, ACR: "2"}
	d, err := cfg().Decide(id, dev(registry.KeySoftware), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Principals) != 1 || d.Principals[0] != "dev-team" || d.TTL != time.Hour {
		t.Fatalf("got %+v", d)
	}
}

func TestDeviceChecks(t *testing.T) {
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/dev-team"}}
	d := dev(registry.KeyTPM)
	d.Status = registry.StatusPending
	if _, err := cfg().Decide(id, d, nil); err != ErrDeviceInactive {
		t.Fatalf("got %v", err)
	}
	d = dev(registry.KeyTPM)
	d.OwnerSub = "someone-else"
	if _, err := cfg().Decide(id, d, nil); err != ErrDeviceOwner {
		t.Fatalf("got %v", err)
	}
}
