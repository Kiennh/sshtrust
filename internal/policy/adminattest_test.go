package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// adminAttested is an active device declaring prot with a real device key,
// attested by an administrator (docs/vi/dev/keys.md 3.1), as stored: Attested
// (platform attestation) stays false.
func adminAttested(t *testing.T, prot registry.KeyProtection) (*registry.Device, ssh.PublicKey) {
	t.Helper()
	d, pub := keyedDev(t, prot, false)
	d.AttestationMethod = registry.AttestAdmin
	d.AttestedBy, d.AttestedAt, d.AttestationNote = "a1", t0, "xem trực tiếp máy, chip T2"
	return d, pub
}

func adminCfg() *Config {
	c := cfg()
	c.AdminAttestation = true
	return c
}

// prodSetup: a prod server and a dev server granted to kien.
func prodSetup() (*authn.Identity, []registry.Access) {
	prod := srv("s1", "db1", registry.EnvProd, "app")
	nonProd := srv("s2", "sshd-1", registry.EnvDev, "ubuntu-dev")
	return &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "2", Groups: []string{"/ssh/dev-team"}},
		[]registry.Access{
			grant("g1", prod, "app", registry.SubjectUser, "kien", nil),
			grant("g2", nonProd, "ubuntu-dev", registry.SubjectUser, "kien", nil),
		}
}

// An admin attestation makes the device hardware-backed under the policy
// (HardwareBacked is unchanged: attested && protection != software, on the
// device as the policy sees it), and a certificate on the device key itself
// gets the prod principal with the right MFA ACR, capped at SensitiveTTL.
// The stored record alone is NOT hardware-backed (security review M1: a CA
// build ignorant of admin attestation reads it as a software key).
func TestAdminAttestedDeviceKeyGetsProd(t *testing.T) {
	c := adminCfg()
	id, grants := prodSetup()
	for _, prot := range []registry.KeyProtection{registry.KeyTPM, registry.KeySecureEnclave, registry.KeyAndroidKS, registry.KeyFIDO2} {
		d, devPub := adminAttested(t, prot)
		if HardwareBacked(d) || HardwareBackedKey(d, devPub) {
			t.Fatalf("%s: the stored record must not be hardware-backed by itself", prot)
		}
		if !c.HardwareBackedCert(d, devPub) || !c.EffectiveAttested(d) {
			t.Fatalf("%s: admin-attested device must be hardware-backed under the policy", prot)
		}
		if PlatformAttested(d) || !AdminAttested(d) {
			t.Fatalf("%s: method helpers wrong", prot)
		}
		dec, err := c.DecideCert(id, d, devPub, []string{"db1:app"}, grants, t0)
		if err != nil || !slices.Equal(dec.Principals, []string{"db1:app"}) || dec.TTL != c.SensitiveTTL {
			t.Fatalf("%s: device key prod: %+v %v", prot, dec, err)
		}
		// Non-sensitive principals: no software TTL cap.
		dec, err = c.DecideCert(id, d, devPub, []string{"sshd-1:ubuntu-dev"}, grants, t0)
		if err != nil || dec.TTL != c.DefaultTTL {
			t.Fatalf("%s: device key dev TTL: %+v %v", prot, dec, err)
		}
	}
}

// Prod still needs step-up MFA: an admin attestation only lifts the "no
// software keys" rule.
func TestAdminAttestedProdStillNeedsStepUp(t *testing.T) {
	c := adminCfg()
	id, grants := prodSetup()
	d, devPub := adminAttested(t, registry.KeyTPM)
	for _, acr := range []string{"", "1", "3"} {
		id.ACR = acr
		if _, err := c.DecideCert(id, d, devPub, []string{"db1:app"}, grants, t0); !errors.Is(err, ErrStepUp) {
			t.Fatalf("acr %q: want ErrStepUp, got %v", acr, err)
		}
	}
}

// A certificate on any other key of an admin-attested device is a software
// key: prod dropped, TTL capped.
func TestAdminAttestedOtherKeyIsSoftware(t *testing.T) {
	c := adminCfg()
	id, grants := prodSetup()
	d, _ := adminAttested(t, registry.KeySecureEnclave)
	other := p256Signer(t).PublicKey()
	if c.HardwareBackedCert(d, other) {
		t.Fatal("other key must not be hardware-backed")
	}
	if _, err := c.DecideCert(id, d, other, []string{"db1:app"}, grants, t0); !errors.Is(err, ErrNoPrincipals) {
		t.Fatalf("other key prod: want ErrNoPrincipals, got %v", err)
	}
	dec, err := c.DecideCert(id, d, other, nil, grants, t0)
	if err != nil || slices.Contains(dec.Principals, "db1:app") || dec.TTL != c.SoftwareKeyTTL {
		t.Fatalf("other key: %+v %v", dec, err)
	}
}

// A device declaring software is never hardware-backed, whatever its
// attestation fields say (the store refuses to attest it; policy is the
// second line).
func TestAdminAttestedSoftwareDeclarationStaysSoftware(t *testing.T) {
	c := adminCfg()
	id, grants := prodSetup()
	d, devPub := adminAttested(t, registry.KeySoftware)
	if c.HardwareBackedCert(d, devPub) {
		t.Fatal("software declaration must never be hardware-backed")
	}
	if _, err := c.DecideCert(id, d, devPub, []string{"db1:app"}, grants, t0); !errors.Is(err, ErrNoPrincipals) {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
	if registry.AdminAttestable(registry.KeySoftware) || registry.AdminAttestable("hsm") || !registry.AdminAttestable(registry.KeyTPM) {
		t.Fatal("AdminAttestable wrong")
	}
}

// policy.admin_attestation off is the kill switch: existing admin
// attestations are ignored (software-key treatment), platform ones are not.
func TestAdminAttestationIgnoredWhenDisabled(t *testing.T) {
	c := cfg() // AdminAttestation false
	id, grants := prodSetup()
	d, devPub := adminAttested(t, registry.KeyTPM)
	if c.HardwareBackedCert(d, devPub) || c.EffectiveAttested(d) {
		t.Fatal("admin attestation must not count while disabled")
	}
	// Even an inconsistent row claiming attested=true with method admin
	// (never written by the stores) does not count while disabled, and never
	// counts as platform attestation.
	bad, badPub := adminAttested(t, registry.KeyTPM)
	bad.Attested = true
	if c.HardwareBackedCert(bad, badPub) || PlatformAttested(bad) {
		t.Fatal("inconsistent admin row must not count")
	}
	if _, err := c.DecideCert(id, d, devPub, []string{"db1:app"}, grants, t0); !errors.Is(err, ErrNoPrincipals) {
		t.Fatalf("disabled: want ErrNoPrincipals, got %v", err)
	}
	dec, err := c.DecideCert(id, d, devPub, nil, grants, t0)
	if err != nil || dec.TTL != c.SoftwareKeyTTL {
		t.Fatalf("disabled TTL: %+v %v", dec, err)
	}
	// The caller's record is not modified.
	if d.Attested || d.AttestationMethod != registry.AttestAdmin {
		t.Fatalf("device mutated: %+v", d)
	}
	// Enabled: the caller's record is not modified either (copy).
	if _, err := adminCfg().DecideCert(id, d, devPub, []string{"db1:app"}, grants, t0); err != nil || d.Attested {
		t.Fatalf("enabled: %v, record %+v", err, d)
	}
	// Platform attestation (explicit or legacy without a method) still counts.
	for _, m := range []registry.AttestationMethod{registry.AttestPlatform, ""} {
		p, pPub := keyedDev(t, registry.KeyTPM, true)
		p.AttestationMethod = m
		if _, err := c.DecideCert(id, p, pPub, []string{"db1:app"}, grants, t0); err != nil {
			t.Fatalf("platform %q: %v", m, err)
		}
	}
}

// require_attestation: enforce accepts platform attestation only; an admin
// attestation never satisfies it (enforce must not become weaker).
func TestEnforceIgnoresAdminAttestation(t *testing.T) {
	id, grants := prodSetup()
	for _, adminOn := range []bool{false, true} {
		c := cfg()
		c.RequireAttestation = "enforce"
		c.AdminAttestation = adminOn // Validate refuses this pair; policy must hold anyway
		d, devPub := adminAttested(t, registry.KeyTPM)
		for _, k := range []ssh.PublicKey{devPub, p256Signer(t).PublicKey()} {
			if _, err := c.DecideCert(id, d, k, nil, grants, t0); !errors.Is(err, ErrNotAttested) {
				t.Fatalf("admin_attestation=%v: want ErrNotAttested, got %v", adminOn, err)
			}
		}
		p, pPub := keyedDev(t, registry.KeyTPM, true)
		p.AttestationMethod = registry.AttestPlatform
		if _, err := c.DecideCert(id, p, pPub, []string{"db1:app"}, grants, t0); err != nil {
			t.Fatalf("platform under enforce: %v", err)
		}
	}
}

// Device checks come first: an admin attestation does not help an
// inactive or foreign device.
func TestAdminAttestedDeviceStateAndOwner(t *testing.T) {
	c := adminCfg()
	id, grants := prodSetup()
	for _, st := range []registry.DeviceStatus{registry.StatusPending, registry.StatusRevoked} {
		d, devPub := adminAttested(t, registry.KeyTPM)
		d.Status = st
		if _, err := c.DecideCert(id, d, devPub, nil, grants, t0); !errors.Is(err, ErrDeviceInactive) {
			t.Fatalf("%s: %v", st, err)
		}
	}
	d, devPub := adminAttested(t, registry.KeyTPM)
	d.OwnerSub = "someone-else"
	if _, err := c.DecideCert(id, d, devPub, nil, grants, t0); !errors.Is(err, ErrDeviceOwner) {
		t.Fatalf("owner: %v", err)
	}
}

func TestValidateAdminAttestation(t *testing.T) {
	c := cfg()
	c.RequiredACR = "2"
	c.AdminAttestation = true
	for _, mode := range []string{"off", "record"} {
		c.RequireAttestation = mode
		if err := c.Validate(); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
	c.RequireAttestation = "enforce"
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "admin_attestation") {
		t.Fatalf("enforce + admin_attestation must be refused, got %v", err)
	}
	c.AdminAttestation = false
	if err := c.Validate(); err != nil {
		t.Fatalf("enforce alone: %v", err)
	}
	// Warning only when on.
	if w := strings.Join(c.Warnings(), "\n"); strings.Contains(w, "admin_attestation") {
		t.Fatalf("unexpected warning: %s", w)
	}
	c.RequireAttestation, c.AdminAttestation = "record", true
	if w := strings.Join(c.Warnings(), "\n"); !strings.Contains(w, "policy.admin_attestation: true") {
		t.Fatalf("missing warning: %s", w)
	}
}
