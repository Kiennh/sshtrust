package policy

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Security review M2: an empty RequiredACR (config never validated) must
// never grant sensitive principals without step-up; only the explicit
// ACRNone disables step-up.
func TestEmptyRequiredACRFailsClosed(t *testing.T) {
	prod := srv("s1", "db1", registry.EnvProd, "app")
	rootSrv := srv("s2", "sshd-1", registry.EnvDev, "root", "deploy")
	grants := []registry.Access{
		grant("g1", prod, "app", registry.SubjectUser, "kien", nil),
		grant("g2", rootSrv, "root", registry.SubjectUser, "kien", nil),
		grant("g3", rootSrv, "deploy", registry.SubjectUser, "kien", nil),
	}
	for _, acr := range []string{"", "0", "1", "2", "none"} {
		c := cfg()
		c.RequiredACR = ""
		id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: acr, Groups: []string{"/ssh/prod-admin", "/ssh/dev-team"}}
		for _, p := range []string{"db1:app", "sshd-1:root", "prod-admin"} {
			if _, err := c.DecideAccess(id, hwDev(registry.KeyTPM), []string{p}, grants, t0); !errors.Is(err, ErrStepUp) {
				t.Errorf("acr %q, %s: want ErrStepUp, got %v", acr, p, err)
			}
		}
		// Non-sensitive principals are unaffected.
		if d, err := c.DecideAccess(id, hwDev(registry.KeyTPM), []string{"sshd-1:deploy", "dev-team"}, grants, t0); err != nil || len(d.Principals) != 2 {
			t.Errorf("acr %q non-sensitive: %+v %v", acr, d, err)
		}
	}
}

func TestRequiredACRNoneDisablesStepUp(t *testing.T) {
	prod := srv("s1", "db1", registry.EnvProd, "app")
	grants := []registry.Access{grant("g1", prod, "app", registry.SubjectUser, "kien", nil)}
	c := cfg()
	c.RequiredACR = ACRNone
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"} // no acr at all
	d, err := c.DecideAccess(id, hwDev(registry.KeyTPM), []string{"db1:app"}, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"db1:app"}) || d.TTL != c.SensitiveTTL {
		t.Fatalf("none: %+v %v", d, err)
	}
}

func TestValidateRequiredACR(t *testing.T) {
	for _, v := range []string{"", " ", "\t", " 2", "2 "} {
		c := cfg()
		c.RequiredACR = v
		if err := c.ValidateRequiredACR(); err == nil {
			t.Errorf("%q accepted", v)
		} else if v == "" && (!strings.Contains(err.Error(), "required_acr") || !strings.Contains(err.Error(), ACRNone)) {
			t.Errorf("message should name the key and the explicit opt-out: %v", err)
		}
	}
	for _, v := range []string{"2", "gold", ACRNone} {
		c := cfg()
		c.RequiredACR = v
		if err := c.ValidateRequiredACR(); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
}

func TestWarningsRequiredACRNone(t *testing.T) {
	c := cfg()
	for _, w := range c.Warnings() {
		if strings.Contains(w, "required_acr") {
			t.Fatalf("unexpected warning with acr %q: %s", c.RequiredACR, w)
		}
	}
	c.RequiredACR = ACRNone
	found := false
	for _, w := range c.Warnings() {
		found = found || strings.Contains(w, "required_acr")
	}
	if !found {
		t.Fatalf("no warning for required_acr: none: %v", c.Warnings())
	}
}
