package policy

import (
	"slices"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Grants targeting a server group or a tag (API 0.10.0) and grants to every
// authenticated user. The store pairs a group/tag grant with every server it
// covers (registry.Access); policy re-checks the pairing itself.

const grpWeb = "0000000000000000000000000000aaaa"

// member returns s as a member of the given groups, carrying tags.
func member(s registry.Server, groups []string, tags ...string) registry.Server {
	s.GroupIDs, s.Tags = groups, tags
	return s
}

func groupGrant(id string, s registry.Server, groupID, groupName, account string, st registry.SubjectType, subject string, exp *time.Time) registry.Access {
	return registry.Access{Grant: registry.Grant{ID: id, TargetType: registry.TargetServerGroup, GroupID: groupID, GroupName: groupName,
		Account: account, SubjectType: st, Subject: subject, ExpiresAt: exp}, Server: s}
}

func tagGrant(id string, s registry.Server, tag, account string, st registry.SubjectType, subject string, exp *time.Time) registry.Access {
	return registry.Access{Grant: registry.Grant{ID: id, TargetType: registry.TargetTag, Tag: tag,
		Account: account, SubjectType: st, Subject: subject, ExpiresAt: exp}, Server: s}
}

func everyoneGrant(a registry.Access) registry.Access {
	a.Grant.SubjectType, a.Grant.Subject = registry.SubjectEveryone, registry.EveryoneSubject
	return a
}

var kienID = &authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}

func TestGroupGrantCoversMembers(t *testing.T) {
	w1 := member(srv("s1", "web1", registry.EnvDev, "deploy"), []string{grpWeb})
	w2 := member(srv("s2", "web2", registry.EnvStaging, "deploy", "app"), []string{grpWeb})
	grants := []registry.Access{
		groupGrant("g1", w1, grpWeb, "web", "deploy", registry.SubjectGroup, "dev-team", nil),
		groupGrant("g1", w2, grpWeb, "web", "deploy", registry.SubjectGroup, "dev-team", nil),
	}
	acc := cfg().ServerAccess(kienID, grants, t0)
	if len(acc) != 2 || acc[0].Principal != "web1:deploy" || acc[1].Principal != "web2:deploy" {
		t.Fatalf("got %+v", acc)
	}
	for _, a := range acc {
		if a.Via != "group:dev-team@server-group:web" || !slices.Equal(a.GrantIDs, []string{"g1"}) ||
			!slices.Equal(a.Subjects, []string{"group:dev-team"}) || !slices.Equal(a.Targets, []string{"server-group:web"}) {
			t.Fatalf("source %+v", a)
		}
	}
	d, err := cfg().DecideAccess(kienID, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"dev-team", "web1:deploy", "web2:deploy"}) {
		t.Fatalf("decide %+v %v", d, err)
	}
	if src := d.Sources[1]; src.Via != "group:dev-team@server-group:web" || !slices.Equal(src.Targets, []string{"server-group:web"}) ||
		!slices.Equal(src.ServerGroupIDs, []string{grpWeb}) {
		t.Fatalf("decision source %+v", src)
	}
}

// The store must pair a group grant only with members; policy refuses a
// pairing whose server is not (or no longer) in the group, e.g. a stale read
// after the member was removed.
func TestGroupGrantRefusesNonMembers(t *testing.T) {
	gone := srv("s1", "web1", registry.EnvDev, "deploy") // removed from the group
	other := member(srv("s2", "web2", registry.EnvDev, "deploy"), []string{"0000000000000000000000000000bbbb"})
	grants := []registry.Access{
		groupGrant("g1", gone, grpWeb, "web", "deploy", registry.SubjectUser, "kien", nil),
		groupGrant("g1", other, grpWeb, "web", "deploy", registry.SubjectUser, "kien", nil),
		// Empty group ID never matches a server without groups.
		groupGrant("g2", gone, "", "", "deploy", registry.SubjectUser, "kien", nil),
	}
	if acc := cfg().ServerAccess(kienID, grants, t0); len(acc) != 0 {
		t.Fatalf("non-member covered: %+v", acc)
	}
	if _, err := cfg().DecideAccess(kienID, hwDev(registry.KeyTPM), []string{"web1:deploy", "web2:deploy"}, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

func TestTagGrantExactMatchNoGlob(t *testing.T) {
	s := member(srv("s1", "web1", registry.EnvDev, "deploy"), nil, "web", "linux")
	grants := []registry.Access{
		tagGrant("g1", s, "web*", "deploy", registry.SubjectUser, "kien", nil),
		tagGrant("g2", s, "WEB", "deploy", registry.SubjectUser, "kien", nil),
		tagGrant("g3", s, "we", "deploy", registry.SubjectUser, "kien", nil),
		tagGrant("g4", s, "", "deploy", registry.SubjectUser, "kien", nil),
		tagGrant("g5", s, "db", "deploy", registry.SubjectUser, "kien", nil),
	}
	if acc := cfg().ServerAccess(kienID, grants, t0); len(acc) != 0 {
		t.Fatalf("non-exact tag matched: %+v", acc)
	}
	grants = append(grants, tagGrant("g6", s, "linux", "deploy", registry.SubjectUser, "kien", nil))
	acc := cfg().ServerAccess(kienID, grants, t0)
	if len(acc) != 1 || acc[0].Via != "user@tag:linux" || !slices.Equal(acc[0].GrantIDs, []string{"g6"}) ||
		!slices.Equal(acc[0].Targets, []string{"tag:linux"}) {
		t.Fatalf("got %+v", acc)
	}
}

// A target grant gives only accounts that exist on the covered server, and
// only while not expired.
func TestTargetGrantAccountAndExpiry(t *testing.T) {
	s := member(srv("s1", "web1", registry.EnvDev, "app"), []string{grpWeb}, "web")
	grants := []registry.Access{
		groupGrant("g1", s, grpWeb, "web", "deploy", registry.SubjectUser, "kien", nil), // no deploy on web1
		tagGrant("g2", s, "web", "app", registry.SubjectUser, "kien", at(-time.Second)), // expired
	}
	if acc := cfg().ServerAccess(kienID, grants, t0); len(acc) != 0 {
		t.Fatalf("got %+v", acc)
	}
	grants = append(grants, tagGrant("g3", s, "web", "app", registry.SubjectUser, "kien", at(20*time.Minute)))
	d, err := cfg().DecideAccess(kienID, hwDev(registry.KeyTPM), []string{"web1:app"}, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"web1:app"}) || d.TTL != 20*time.Minute {
		t.Fatalf("got %+v %v", d, err)
	}
}

// Group, tag and direct grants on the same principal merge: every grant ID
// and target is recorded, the latest expiry wins, and Via ranks the subject
// first, then the direct grant before groups before tags.
func TestTargetGrantUnionWithDirect(t *testing.T) {
	s := member(srv("s1", "web1", registry.EnvDev, "deploy"), []string{grpWeb}, "web")
	id := withRoles(&authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}, "ops")
	grants := []registry.Access{
		tagGrant("g1", s, "web", "deploy", registry.SubjectRole, "ops", at(time.Hour)),
		groupGrant("g2", s, grpWeb, "web", "deploy", registry.SubjectRole, "ops", at(2*time.Hour)),
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if len(acc) != 1 || acc[0].Via != "role:ops@server-group:web" || !acc[0].ExpiresAt.Equal(*at(2 * time.Hour)) ||
		!slices.Equal(acc[0].Targets, []string{"server-group:web", "tag:web"}) {
		t.Fatalf("group beats tag: %+v", acc)
	}
	grants = append(grants, grant("g3", s, "deploy", registry.SubjectRole, "ops", nil))
	acc = cfg().ServerAccess(id, grants, t0)
	if acc[0].Via != "role:ops" || acc[0].ExpiresAt != nil || !slices.Equal(acc[0].GrantIDs, []string{"g1", "g2", "g3"}) ||
		!slices.Equal(acc[0].Targets, []string{"server", "server-group:web", "tag:web"}) {
		t.Fatalf("direct beats targets: %+v", acc[0])
	}
	// The subject ranks before the target: a user grant through a tag beats
	// a direct role grant.
	grants = append(grants, tagGrant("g4", s, "web", "deploy", registry.SubjectUser, "kien", nil))
	acc = cfg().ServerAccess(id, grants, t0)
	if acc[0].Via != "user@tag:web" || !slices.Equal(acc[0].Subjects, []string{"role:ops", "user"}) {
		t.Fatalf("user first: %+v", acc[0])
	}
	// Unknown group name: the ID stands in.
	g := groupGrant("g5", s, grpWeb, "", "deploy", registry.SubjectUser, "lan", nil)
	if acc := cfg().ServerAccess(&authn.Identity{Subject: "u2", PreferredUsername: "lan"}, []registry.Access{g}, t0); len(acc) != 1 ||
		acc[0].Via != "user@server-group:"+grpWeb {
		t.Fatalf("fallback name: %+v", acc)
	}
}

// Sensitive principals reached through a group or tag keep every rule:
// step-up, sensitive TTL, refused to software keys.
func TestTargetGrantProdRules(t *testing.T) {
	p := member(srv("s1", "db1", registry.EnvProd, "app"), []string{grpWeb}, "db")
	grants := []registry.Access{
		groupGrant("g1", p, grpWeb, "web", "app", registry.SubjectUser, "kien", nil),
		tagGrant("g2", p, "db", "app", registry.SubjectUser, "kien", nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "1"}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrStepUp {
		t.Fatalf("want ErrStepUp, got %v", err)
	}
	id.ACR = "2"
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != time.Hour || !slices.Equal(d.Principals, []string{"db1:app"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	if _, err := cfg().DecideAccess(id, dev(registry.KeySoftware), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("software key got prod via group/tag: %v", err)
	}
}

func TestEveryoneGrant(t *testing.T) {
	web := member(srv("s1", "web1", registry.EnvDev, "app", "root"), []string{grpWeb}, "web")
	stg := member(srv("s2", "stg1", registry.EnvStaging, "app"), []string{grpWeb}, "web")
	grants := []registry.Access{
		everyoneGrant(grant("g1", web, "app", "", "", nil)),
		everyoneGrant(tagGrant("g2", stg, "web", "app", "", "", nil)),
	}
	anyone := &authn.Identity{Subject: "u9", PreferredUsername: "binh"}
	acc := cfg().ServerAccess(anyone, grants, t0)
	if len(acc) != 2 || acc[0].Principal != "stg1:app" || acc[0].Via != "everyone@tag:web" ||
		acc[1].Principal != "web1:app" || acc[1].Via != "everyone" || !slices.Equal(acc[1].Subjects, []string{"everyone"}) {
		t.Fatalf("got %+v", acc)
	}
	if subj := cfg().AccessSubjects(anyone, ""); !subj.Everyone {
		t.Fatal("AccessSubjects: Everyone not set for a user")
	}
	// Service accounts and incomplete identities are not "everyone".
	for _, id := range []*authn.Identity{
		{Subject: "sa1", PreferredUsername: "service-account-sshtrust-node-dev", AuthorizedParty: "sshtrust-node-dev"},
		{Subject: "u9"},
		{PreferredUsername: "binh"},
	} {
		if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
			t.Errorf("%+v got %+v", id, acc)
		}
		if cfg().AccessSubjects(id, "").Everyone {
			t.Errorf("%+v: Everyone set", id)
		}
	}
	// The subject must be the literal "everyone".
	odd := everyoneGrant(grant("g3", web, "app", "", "", nil))
	odd.Grant.Subject = "binh"
	if acc := cfg().ServerAccess(anyone, []registry.Access{odd}, t0); len(acc) != 0 {
		t.Fatalf("odd subject: %+v", acc)
	}
}

// An everyone grant never gives a sensitive principal — prod servers, root,
// policy.sensitive patterns — even if such a grant reached the store or a
// covered server became prod later (defence in depth behind the API's 400).
func TestEveryoneGrantNeverSensitive(t *testing.T) {
	prod := member(srv("s1", "db1", registry.EnvProd, "app"), []string{grpWeb}, "web")
	dev1 := member(srv("s2", "web1", registry.EnvDev, "root", "app"), []string{grpWeb}, "web")
	pat := member(srv("s3", "prod-cache", registry.EnvDev, "app"), []string{grpWeb}, "web") // policy.sensitive "prod-*"
	grants := []registry.Access{
		everyoneGrant(grant("g1", prod, "app", "", "", nil)),
		everyoneGrant(grant("g2", dev1, "root", "", "", nil)),
		everyoneGrant(grant("g3", pat, "app", "", "", nil)),
		everyoneGrant(groupGrant("g4", prod, grpWeb, "web", "app", "", "", nil)),
		everyoneGrant(tagGrant("g5", prod, "web", "app", "", "", nil)),
		everyoneGrant(tagGrant("g6", pat, "web", "app", "", "", nil)),
		everyoneGrant(tagGrant("g7", dev1, "web", "root", "", "", nil)),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "binh", ACR: "2"} // owner of hwDev
	if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
		t.Fatalf("everyone got sensitive: %+v", acc)
	}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
	for _, c := range []struct {
		s       registry.Server
		account string
	}{{prod, "app"}, {dev1, "root"}, {pat, "app"}} {
		if cfg().EveryoneAllowed(&c.s, c.account) != ErrEveryoneSensitive {
			t.Errorf("EveryoneAllowed(%s, %s) passed", c.s.Name, c.account)
		}
	}
	if err := cfg().EveryoneAllowed(&dev1, "app"); err != nil {
		t.Fatalf("dev app refused: %v", err)
	}
	// The same group gives a non-sensitive member, and a named user still
	// gets the prod principal through a user grant on the same group.
	ok := everyoneGrant(groupGrant("g8", dev1, grpWeb, "web", "app", "", "", nil))
	if acc := cfg().ServerAccess(id, append(grants, ok), t0); len(acc) != 1 || acc[0].Principal != "web1:app" {
		t.Fatalf("got %+v", acc)
	}
	user := groupGrant("g9", prod, grpWeb, "web", "app", registry.SubjectUser, "binh", nil)
	if acc := cfg().ServerAccess(id, append(grants, user), t0); len(acc) != 1 || acc[0].Principal != "db1:app" ||
		acc[0].Via != "user@server-group:web" || !slices.Equal(acc[0].GrantIDs, []string{"g9"}) {
		t.Fatalf("user grant: %+v", acc)
	}
}

// Removing a server from a group (or a tag) takes the access away at the
// next evaluation: the same grant no longer covers it.
func TestTargetGrantFollowsMembership(t *testing.T) {
	in := member(srv("s1", "web1", registry.EnvDev, "deploy"), []string{grpWeb}, "web")
	out := member(srv("s1", "web1", registry.EnvDev, "deploy"), nil)
	g1 := groupGrant("g1", in, grpWeb, "web", "deploy", registry.SubjectUser, "kien", nil)
	g2 := tagGrant("g2", in, "web", "deploy", registry.SubjectUser, "kien", nil)
	if acc := cfg().ServerAccess(kienID, []registry.Access{g1, g2}, t0); len(acc) != 1 {
		t.Fatalf("before: %+v", acc)
	}
	g1.Server, g2.Server = out, out
	if acc := cfg().ServerAccess(kienID, []registry.Access{g1, g2}, t0); len(acc) != 0 {
		t.Fatalf("after removal: %+v", acc)
	}
}

// A device grant through a group still matches only that very device.
func TestTargetDeviceGrantOnlyThatDevice(t *testing.T) {
	s := member(srv("s1", "web1", registry.EnvDev, "deploy"), []string{grpWeb})
	d1, d2 := onDevice("dev1", registry.KeyTPM), onDevice("dev2", registry.KeyTPM)
	grants := []registry.Access{groupGrant("g1", s, grpWeb, "web", "deploy", registry.SubjectDevice, "dev1", nil)}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}
	if acc := cfg().ServerAccessOn(id, d1, grants, t0); len(acc) != 1 || acc[0].Via != "device@server-group:web" {
		t.Fatalf("dev1: %+v", acc)
	}
	if acc := cfg().ServerAccessOn(id, d2, grants, t0); len(acc) != 0 {
		t.Fatalf("dev2: %+v", acc)
	}
}
