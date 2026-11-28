package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func TestValidLegacyPrincipal(t *testing.T) {
	valid := []string{"dev-team", "a", "A.b_c-1", "0day", strings.Repeat("a", 64)}
	invalid := []string{
		"", "dev,prod-web", "dev,root", "root,", ",root", "a b", " a", "a ", "*", "prod-*", "a?", "a[b]", "db1:root", ":x",
		"-x", ".x", "_x", "dév", "dev\nroot", "dev\x00", "a/b", "a\\b", "a;b", "a@b", strings.Repeat("a", 65),
	}
	for _, n := range valid {
		if !ValidLegacyPrincipal(n) {
			t.Errorf("%q must be valid", n)
		}
	}
	for _, n := range invalid {
		if ValidLegacyPrincipal(n) {
			t.Errorf("%q must be invalid", n)
		}
	}
}

// Security review H1: a legacy principal such as "dev,prod-web" matched
// neither the sensitive nor the software_key_denied globs (they match the
// whole string), then the Vault signer split it into dev + prod-web. Names
// outside the strict shape must never reach the certificate, from a Keycloak
// group or from the ssh_principals claim, whatever the device or ACR.
func TestLegacyPrincipalOddNamesNeverIssued(t *testing.T) {
	odd := []string{"dev,prod-web", "dev,root", "dev, prod-web", "dev\nprod-web", "prod-*", "*", "dev team", "-dev"}
	for _, name := range odd {
		for _, src := range []string{"group", "claim"} {
			t.Run(src+"/"+strings.NewReplacer("\n", `\n`, " ", "_").Replace(name), func(t *testing.T) {
				id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}
				if src == "group" {
					id.Groups = []string{"/ssh/" + name}
				} else {
					id.SSHPrincipals = []string{name}
				}
				// Software key without MFA, the weakest requester: exactly the
				// case the sensitive/hardware rules were meant to refuse.
				for _, d := range []*registry.Device{dev(registry.KeySoftware), hwDev(registry.KeyTPM)} {
					if dec, err := cfg().Decide(id, d, nil); !errors.Is(err, ErrNoPrincipals) {
						t.Fatalf("all allowed: got %+v %v, want ErrNoPrincipals", dec, err)
					}
					if dec, err := cfg().Decide(id, d, []string{name}); !errors.Is(err, ErrNoPrincipals) {
						t.Fatalf("explicit request: got %+v %v, want ErrNoPrincipals", dec, err)
					}
				}
			})
		}
	}
}

// A bad name next to good ones is dropped; the good ones stay.
func TestLegacyPrincipalOddNameDroppedGoodKept(t *testing.T) {
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien",
		Groups: []string{"/ssh/dev,root", "/ssh/dev-team"}, SSHPrincipals: []string{"ops", "a b"}}
	d, err := cfg().Decide(id, dev(registry.KeySoftware), nil)
	if err != nil || !slices.Equal(d.Principals, []string{"dev-team", "ops"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	if d.Sensitive {
		t.Fatal("dev-team/ops are not sensitive")
	}
}

// Security review L3: the legacy principal "root" is sensitive and
// hardware-only even when policy.sensitive / software_key_denied do not list
// it (like the root account of a server).
func TestLegacyRootPrincipalAlwaysSensitiveAndHardwareOnly(t *testing.T) {
	c := &Config{RequiredACR: "2"} // no Sensitive, no SoftwareKeyDenied patterns
	c.Defaults()
	for _, src := range []string{"group", "claim"} {
		t.Run(src, func(t *testing.T) {
			id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "2"}
			if src == "group" {
				id.Groups = []string{"/ssh/root"}
			} else {
				id.SSHPrincipals = []string{"root"}
			}
			// Software key: refused.
			if dec, err := c.Decide(id, dev(registry.KeySoftware), nil); !errors.Is(err, ErrNoPrincipals) {
				t.Fatalf("software key: got %+v %v, want ErrNoPrincipals", dec, err)
			}
			if dec, err := c.Decide(id, dev(registry.KeySoftware), []string{"root"}); !errors.Is(err, ErrNoPrincipals) {
				t.Fatalf("software key, explicit: got %+v %v, want ErrNoPrincipals", dec, err)
			}
			// Hardware key without MFA: step-up required.
			noMFA := *id
			noMFA.ACR = "1"
			if dec, err := c.Decide(&noMFA, hwDev(registry.KeyTPM), nil); !errors.Is(err, ErrStepUp) {
				t.Fatalf("no MFA: got %+v %v, want ErrStepUp", dec, err)
			}
			// Hardware key with MFA: issued, short TTL, flagged sensitive.
			dec, err := c.Decide(id, hwDev(registry.KeyTPM), nil)
			if err != nil || !slices.Equal(dec.Principals, []string{"root"}) || dec.TTL != time.Hour || !dec.Sensitive {
				t.Fatalf("hardware+MFA: got %+v %v", dec, err)
			}
		})
	}
}

// Decision.Sensitive follows the granted principals only: asking for just the
// non-sensitive one gives a non-sensitive decision even if the user could
// also have a sensitive one.
func TestDecisionSensitiveFlag(t *testing.T) {
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "2", Groups: []string{"/ssh/dev-team", "/ssh/prod-admin"}}
	hw := hwDev(registry.KeyTPM)
	d, err := cfg().Decide(id, hw, []string{"dev-team"})
	if err != nil || d.Sensitive || d.TTL != 8*time.Hour {
		t.Fatalf("dev-team: got %+v %v", d, err)
	}
	d, err = cfg().Decide(id, hw, nil)
	if err != nil || !d.Sensitive || d.TTL != time.Hour {
		t.Fatalf("all: got %+v %v", d, err)
	}
}
