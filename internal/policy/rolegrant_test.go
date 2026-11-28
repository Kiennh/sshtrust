package policy

import (
	"slices"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func withRoles(id *authn.Identity, roles ...string) *authn.Identity {
	id.RealmAccess.Roles = roles
	return id
}

func TestGrantRolesFiltersToken(t *testing.T) {
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien"},
		"ssh-ops", "ssh-ops", "offline_access", "uma_authorization", "default-roles-evg", "Default-Roles-EVG",
		"OFFLINE_ACCESS", "client:role", "a/b", "", " ssh-ops", "-x", "ok.v2_dev-1")
	got := cfg().GrantRoles(id)
	if want := []string{"ok.v2_dev-1", "ssh-ops"}; !slices.Equal(got, want) {
		t.Fatalf("GrantRoles = %v, want %v", got, want)
	}
	if got := cfg().GrantRoles(&authn.Identity{}); len(got) != 0 {
		t.Fatalf("no realm_access: %v", got)
	}
	subj := cfg().AccessSubjects(withRoles(&authn.Identity{PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}, "ssh-ops", "dev-team"), "dev1")
	if subj.Username != "kien" || subj.DeviceID != "dev1" ||
		!slices.Equal(subj.Groups, []string{"dev-team"}) || !slices.Equal(subj.Roles, []string{"dev-team", "ssh-ops"}) {
		t.Fatalf("AccessSubjects = %+v", subj)
	}
}

func TestRoleGrantToPrincipal(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev", "deploy")
	grants := []registry.Access{grant("g1", s, "deploy", registry.SubjectRole, "ssh-ops", nil)}
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien"}, "ssh-ops")
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"sshd-1:deploy"}) || d.TTL != 8*time.Hour {
		t.Fatalf("got %+v %v", d, err)
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if len(acc) != 1 || acc[0].Via != "role:ssh-ops" || !slices.Equal(acc[0].GrantIDs, []string{"g1"}) {
		t.Fatalf("got %+v", acc)
	}
	// Without the role in the token: nothing.
	if _, err := cfg().DecideAccess(&authn.Identity{Subject: "u1", PreferredUsername: "kien"}, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

func TestRoleGrantSubjectExactMatch(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", s, "ubuntu-dev", registry.SubjectRole, "ssh-*", nil),
		grant("g2", s, "ubuntu-dev", registry.SubjectRole, "SSH-OPS", nil),
		grant("g3", s, "ubuntu-dev", registry.SubjectRole, "ssh-op", nil),
		// a role grant never matches a group or username of the same name,
		// and a group grant never matches a realm role.
		grant("g4", s, "ubuntu-dev", registry.SubjectRole, "dev-team", nil),
		grant("g5", s, "ubuntu-dev", registry.SubjectRole, "kien", nil),
		grant("g6", s, "ubuntu-dev", registry.SubjectGroup, "ssh-ops", nil),
		grant("g7", s, "ubuntu-dev", registry.SubjectUser, "ssh-ops", nil),
		// client roles ("<client>:<role>") are not role subjects.
		grant("g8", s, "ubuntu-dev", registry.SubjectRole, "sshtrust-cli:ssh-ops", nil),
	}
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"},
		ResourceAccess: map[string]authn.ClientRoles{"sshtrust-cli": {Roles: []string{"ssh-ops"}}}}, "ssh-ops")
	if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
		t.Fatalf("no grant should match, got %+v", acc)
	}
}

// A role grant to a role Keycloak gives everyone never matches, even if it
// reached the store (e.g. inserted before validation existed).
func TestReservedRoleGrantNeverMatches(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev")
	var grants []registry.Access
	roles := []string{"offline_access", "uma_authorization", "default-roles-evg", "Default-Roles-Master"}
	for i, r := range roles {
		grants = append(grants, grant("g"+string(rune('0'+i)), s, "ubuntu-dev", registry.SubjectRole, r, nil))
	}
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien"}, roles...)
	if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
		t.Fatalf("reserved role matched: %+v", acc)
	}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

// Realm roles are never legacy principals (unlike groups under
// group_prefix): a role named like a server principal or a login name must
// not end up in certificates.
func TestRealmRolesAreNotLegacyPrincipals(t *testing.T) {
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}},
		"root", "ubuntu", "ssh-ops")
	d, err := cfg().Decide(id, hwDev(registry.KeyTPM), nil)
	if err != nil || !slices.Equal(d.Principals, []string{"dev-team"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	if _, err := cfg().Decide(id, hwDev(registry.KeyTPM), []string{"root"}); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

// Role grants to sensitive principals follow exactly the group rules:
// step-up MFA, sensitive TTL, refused to software keys.
func TestRoleGrantProdRules(t *testing.T) {
	p := srv("s1", "db1", registry.EnvProd, "app")
	d1 := srv("s2", "sshd-1", registry.EnvDev, "root", "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", p, "app", registry.SubjectRole, "dba", nil),
		grant("g2", d1, "root", registry.SubjectRole, "dba", nil),
		grant("g3", d1, "ubuntu-dev", registry.SubjectRole, "dba", nil),
	}
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "1"}, "dba")
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrStepUp {
		t.Fatalf("want ErrStepUp, got %v", err)
	}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), []string{"sshd-1:root"}, grants, t0); err != ErrStepUp {
		t.Fatalf("root via role: want ErrStepUp, got %v", err)
	}
	id.ACR = "2"
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != time.Hour || !slices.Equal(slices.Sorted(slices.Values(d.Principals)), []string{"db1:app", "sshd-1:root", "sshd-1:ubuntu-dev"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	// Software key: prod principal dropped, TTL capped.
	d, err = cfg().DecideAccess(id, dev(registry.KeySoftware), nil, grants, t0)
	if err != nil || slices.Contains(d.Principals, "db1:app") || d.TTL > time.Hour {
		t.Fatalf("software: %+v %v", d, err)
	}
	if _, err := cfg().DecideAccess(id, dev(registry.KeySoftware), []string{"db1:app"}, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("software prod: want ErrNoPrincipals, got %v", err)
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if len(acc) != 3 || !acc[0].Sensitive || !acc[0].HardwareKeyRequired || acc[0].Via != "role:dba" {
		t.Fatalf("got %+v", acc)
	}
}

func TestRoleGrantExpiryAndVia(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", s, "ubuntu-dev", registry.SubjectRole, "ops", at(30*time.Minute)),
		grant("g2", s, "ubuntu-dev", registry.SubjectRole, "expired", at(-time.Second)),
	}
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/zz"}}, "ops", "expired")
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != 30*time.Minute || !slices.Equal(slices.Sorted(slices.Values(d.Principals)), []string{"sshd-1:ubuntu-dev", "zz"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if len(acc) != 1 || !slices.Equal(acc[0].GrantIDs, []string{"g1"}) {
		t.Fatalf("expired role grant counted: %+v", acc)
	}
	// Only the expired grant: nothing.
	if acc := cfg().ServerAccess(id, grants[1:], t0); len(acc) != 0 {
		t.Fatalf("got %+v", acc)
	}
	// Via: group beats role, user beats both.
	grants = append(grants, grant("g3", s, "ubuntu-dev", registry.SubjectGroup, "zz", nil))
	if acc := cfg().ServerAccess(id, grants, t0); acc[0].Via != "group:zz" || acc[0].ExpiresAt != nil {
		t.Fatalf("got %+v", acc[0])
	}
	grants = append(grants, grant("g4", s, "ubuntu-dev", registry.SubjectUser, "kien", nil))
	if acc := cfg().ServerAccess(id, grants, t0); acc[0].Via != "user" || !slices.Equal(acc[0].GrantIDs, []string{"g1", "g3", "g4"}) {
		t.Fatalf("got %+v", acc[0])
	}
}
