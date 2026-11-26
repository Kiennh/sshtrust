package policy

import (
	"errors"
	"slices"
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

// dev is an active, unattested device that merely declares prot.
func dev(prot registry.KeyProtection) *registry.Device {
	return &registry.Device{OwnerSub: "u1", Status: registry.StatusActive, KeyProtection: prot}
}

// hwDev is an active device whose attestation the CA verified; only such
// devices get hardware-key privileges.
func hwDev(prot registry.KeyProtection) *registry.Device {
	d := dev(prot)
	d.Attested = true
	return d
}

// A declared hardware key_protection without verified attestation must be
// treated exactly like a software key: no prod/SoftwareKeyDenied principals
// and TTL capped at SoftwareKeyTTL.
func TestUnattestedHardwareClaimIsSoftware(t *testing.T) {
	prod := srv("s1", "db1", registry.EnvProd, "app")
	nonProd := srv("s2", "sshd-1", registry.EnvDev, "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", prod, "app", registry.SubjectUser, "kien", nil),
		grant("g2", nonProd, "ubuntu-dev", registry.SubjectUser, "kien", nil),
	}
	devices := []struct {
		name     string
		d        *registry.Device
		hardware bool
	}{
		{"software", dev(registry.KeySoftware), false},
		{"software attested", hwDev(registry.KeySoftware), false},
		{"secure_enclave attested", hwDev(registry.KeySecureEnclave), true},
		{"secure_enclave unattested", dev(registry.KeySecureEnclave), false},
		{"tpm attested", hwDev(registry.KeyTPM), true},
		{"tpm unattested", dev(registry.KeyTPM), false},
		{"android_keystore unattested", dev(registry.KeyAndroidKS), false},
		{"fido2 unattested", dev(registry.KeyFIDO2), false},
		{"unknown value attested", hwDev(registry.KeyProtection("hsm")), false},
	}
	for _, tc := range devices {
		t.Run(tc.name, func(t *testing.T) {
			if got := HardwareBacked(tc.d); got != tc.hardware {
				t.Fatalf("HardwareBacked = %v, want %v", got, tc.hardware)
			}
			id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "2",
				Groups: []string{"/ssh/prod-admin", "/ssh/dev-team"}}

			// Prod server principal only.
			d, err := cfg().DecideAccess(id, tc.d, []string{"db1:app"}, grants, t0)
			if tc.hardware {
				if err != nil || !slices.Equal(d.Principals, []string{"db1:app"}) || d.TTL != time.Hour {
					t.Fatalf("prod: got %+v %v", d, err)
				}
			} else if !errors.Is(err, ErrNoPrincipals) {
				t.Fatalf("prod: want ErrNoPrincipals, got %+v %v", d, err)
			}

			// SoftwareKeyDenied legacy principal only.
			if _, err := cfg().DecideAccess(id, tc.d, []string{"prod-admin"}, grants, t0); tc.hardware != (err == nil) {
				t.Fatalf("prod-admin: hardware=%v err=%v", tc.hardware, err)
			}

			// Non-prod principals: always allowed; TTL depends on hardware.
			d, err = cfg().DecideAccess(id, tc.d, []string{"sshd-1:ubuntu-dev", "dev-team"}, grants, t0)
			if err != nil || len(d.Principals) != 2 {
				t.Fatalf("non-prod: got %+v %v", d, err)
			}
			wantTTL := time.Hour // SoftwareKeyTTL
			if tc.hardware {
				wantTTL = 8 * time.Hour // DefaultTTL
			}
			if d.TTL != wantTTL {
				t.Fatalf("non-prod TTL = %v, want %v", d.TTL, wantTTL)
			}

			// All principals at once: prod ones silently dropped for software.
			d, err = cfg().DecideAccess(id, tc.d, nil, grants, t0)
			if err != nil {
				t.Fatal(err)
			}
			want := []string{"dev-team", "sshd-1:ubuntu-dev"}
			if tc.hardware {
				want = []string{"dev-team", "prod-admin", "db1:app", "sshd-1:ubuntu-dev"}
			}
			if !slices.Equal(d.Principals, want) {
				t.Fatalf("all: got %v, want %v", d.Principals, want)
			}
		})
	}
}

// enforce mode still refuses unattested devices outright, whatever they claim.
func TestEnforceRefusesUnattested(t *testing.T) {
	c := cfg()
	c.RequireAttestation = "enforce"
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/dev-team"}}
	for _, p := range []registry.KeyProtection{registry.KeySoftware, registry.KeyTPM, registry.KeySecureEnclave} {
		if _, err := c.Decide(id, dev(p), nil); !errors.Is(err, ErrNotAttested) {
			t.Fatalf("%s: want ErrNotAttested, got %v", p, err)
		}
	}
	if _, err := c.Decide(id, hwDev(registry.KeyTPM), nil); err != nil {
		t.Fatalf("attested tpm: %v", err)
	}
}

// With the default "record" mode an unattested device is not refused, it is
// only downgraded to software-key treatment.
func TestRecordModeDowngradesUnattested(t *testing.T) {
	c := cfg()
	if c.RequireAttestation != "record" {
		t.Fatalf("default require_attestation = %q", c.RequireAttestation)
	}
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/dev-team"}}
	d, err := c.Decide(id, dev(registry.KeySecureEnclave), nil)
	if err != nil || d.TTL != c.SoftwareKeyTTL {
		t.Fatalf("got %+v %v", d, err)
	}
}

func TestPrincipalsFromGroups(t *testing.T) {
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/dev-team", "/other/x", "/ssh/a/b"}}
	d, err := cfg().Decide(id, hwDev(registry.KeyTPM), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Principals) != 1 || d.Principals[0] != "dev-team" || d.TTL != 8*time.Hour {
		t.Fatalf("got %+v", d)
	}
}

func TestSensitiveNeedsStepUp(t *testing.T) {
	id := &authn.Identity{Subject: "u1", Groups: []string{"/ssh/prod-admin"}, ACR: "1"}
	if _, err := cfg().Decide(id, hwDev(registry.KeyTPM), nil); err != ErrStepUp {
		t.Fatalf("want ErrStepUp, got %v", err)
	}
	id.ACR = "2"
	d, err := cfg().Decide(id, hwDev(registry.KeyTPM), nil)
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
	d := hwDev(registry.KeyTPM)
	d.Status = registry.StatusPending
	if _, err := cfg().Decide(id, d, nil); err != ErrDeviceInactive {
		t.Fatalf("got %v", err)
	}
	d = hwDev(registry.KeyTPM)
	d.OwnerSub = "someone-else"
	if _, err := cfg().Decide(id, d, nil); err != ErrDeviceOwner {
		t.Fatalf("got %v", err)
	}
}
