package policy

import (
	"slices"
	"testing"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Decision.Sources explains every principal (security review L3, audit):
// winning via, every matched subject, every grant; only filtered groups and
// roles; legacy principals marked as such. Sources never change Principals.
func TestDecisionSources(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev", "deploy", "app")
	grants := []registry.Access{
		grant("g1", s, "deploy", registry.SubjectRole, "ops", nil),
		grant("g2", s, "deploy", registry.SubjectUser, "kien", nil),
		grant("g3", s, "ubuntu-dev", registry.SubjectRole, "ops", nil),
		grant("g4", s, "ubuntu-dev", registry.SubjectGroup, "zz", nil),
		// Reserved role in the token never matches, even if a grant existed.
		grant("g5", s, "app", registry.SubjectRole, "offline_access", nil),
	}
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien",
		Groups: []string{"/ssh/zz", "/other/yy"}, SSHPrincipals: []string{"zz", "alice"}}, "ops", "offline_access")
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Sources) != len(d.Principals) {
		t.Fatalf("sources %d principals %d", len(d.Sources), len(d.Principals))
	}
	got := map[string]PrincipalSource{}
	for i, src := range d.Sources {
		if src.Principal != d.Principals[i] {
			t.Fatalf("source %d is %q, principal %q", i, src.Principal, d.Principals[i])
		}
		got[src.Principal] = src
	}
	want := map[string]PrincipalSource{
		"alice":         {Principal: "alice", Via: "legacy:claim", Subjects: []string{"legacy:claim"}},
		"zz":            {Principal: "zz", Via: "legacy:group:zz", Subjects: []string{"group:zz", "legacy:claim"}},
		"sshd-1:deploy": {Principal: "sshd-1:deploy", Via: "user", Subjects: []string{"role:ops", "user"}, GrantIDs: []string{"g1", "g2"}},
		"sshd-1:ubuntu-dev": {Principal: "sshd-1:ubuntu-dev", Via: "group:zz", Subjects: []string{"group:zz", "role:ops"},
			GrantIDs: []string{"g3", "g4"}},
	}
	if len(got) != len(want) {
		t.Fatalf("sources %+v", d.Sources)
	}
	for p, w := range want {
		g := got[p]
		if g.Via != w.Via || !slices.Equal(g.Subjects, w.Subjects) || !slices.Equal(g.GrantIDs, w.GrantIDs) {
			t.Fatalf("%s: got %+v, want %+v", p, g, w)
		}
	}

	// Requested subset: Sources follow Principals.
	d, err = cfg().DecideAccess(id, hwDev(registry.KeyTPM), []string{"sshd-1:ubuntu-dev"}, grants, t0)
	if err != nil || len(d.Sources) != 1 || d.Sources[0].Principal != "sshd-1:ubuntu-dev" {
		t.Fatalf("got %+v %v", d, err)
	}
}
