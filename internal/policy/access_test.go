package policy

import (
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

var t0 = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)

func srv(id, name string, env registry.Env, accounts ...string) registry.Server {
	return registry.Server{ID: id, Name: name, Hostname: name + ".example", Port: 22, Env: env, Accounts: accounts}
}

func grant(id string, s registry.Server, account string, st registry.SubjectType, subject string, exp *time.Time) registry.Access {
	return registry.Access{
		Grant:  registry.Grant{ID: id, ServerID: s.ID, Account: account, SubjectType: st, Subject: subject, ExpiresAt: exp},
		Server: s,
	}
}

func at(d time.Duration) *time.Time { t := t0.Add(d); return &t }

func TestServerPrincipalFormat(t *testing.T) {
	if got := api.ServerPrincipal("sshd-1", "ubuntu-dev"); got != "sshd-1:ubuntu-dev" {
		t.Fatalf("got %q", got)
	}
}

func TestGrantToPrincipal(t *testing.T) {
	dev1 := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev", "deploy")
	grants := []registry.Access{
		grant("g1", dev1, "ubuntu-dev", registry.SubjectGroup, "dev-team", nil),
		grant("g2", dev1, "deploy", registry.SubjectUser, "kien", nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"dev-team", "sshd-1:deploy", "sshd-1:ubuntu-dev"}
	if !slices.Equal(d.Principals, want) || d.TTL != 8*time.Hour {
		t.Fatalf("got %+v, want %v", d, want)
	}

	// requested narrows to the intersection, including server principals.
	d, err = cfg().DecideAccess(id, hwDev(registry.KeyTPM), []string{"sshd-1:deploy", "sshd-1:root"}, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"sshd-1:deploy"}) {
		t.Fatalf("got %+v %v", d, err)
	}
}

func TestGrantSubjectExactMatch(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", s, "ubuntu-dev", registry.SubjectUser, "kie*", nil),
		grant("g2", s, "ubuntu-dev", registry.SubjectUser, "KIEN", nil),
		grant("g3", s, "ubuntu-dev", registry.SubjectGroup, "dev-*", nil),
		grant("g4", s, "ubuntu-dev", registry.SubjectGroup, "ssh/dev-team", nil),
		// a user grant must not match a role of the same name, and vice versa
		grant("g5", s, "ubuntu-dev", registry.SubjectGroup, "kien", nil),
		grant("g6", s, "ubuntu-dev", registry.SubjectUser, "dev-team", nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team", "/other/kien"}}
	if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
		t.Fatalf("no grant should match, got %+v", acc)
	}
	if _, err := cfg().DecideAccess(&authn.Identity{Subject: "u1", PreferredUsername: "kien"}, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

func TestGrantExpiredOrStale(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev")
	other := srv("s2", "sshd-2", registry.EnvDev, "ubuntu-dev")
	g := grant("g4", s, "ubuntu-dev", registry.SubjectUser, "kien", nil)
	g.Grant.ServerID = other.ID // grant/server mismatch
	grants := []registry.Access{
		grant("g1", s, "ubuntu-dev", registry.SubjectUser, "kien", at(-time.Second)), // expired
		grant("g2", s, "ubuntu-dev", registry.SubjectUser, "kien", at(0)),            // expires exactly now
		grant("g3", s, "removed", registry.SubjectUser, "kien", nil),                 // account no longer on server
		g,
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}
	if acc := cfg().ServerAccess(id, grants, t0); len(acc) != 0 {
		t.Fatalf("got %+v", acc)
	}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

func TestGrantExpiryCapsTTL(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev", "deploy")
	grants := []registry.Access{
		grant("g1", s, "ubuntu-dev", registry.SubjectUser, "kien", at(30*time.Minute)),
		grant("g2", s, "ubuntu-dev", registry.SubjectGroup, "dev-team", at(2*time.Hour)), // later one wins
		grant("g3", s, "deploy", registry.SubjectUser, "kien", nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != 2*time.Hour {
		t.Fatalf("got %+v %v", d, err)
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if len(acc) != 2 || acc[1].Account != "ubuntu-dev" || acc[1].Via != "user" ||
		!acc[1].ExpiresAt.Equal(t0.Add(2*time.Hour)) || !slices.Equal(acc[1].GrantIDs, []string{"g1", "g2"}) {
		t.Fatalf("got %+v", acc)
	}
	if acc[0].Account != "deploy" || acc[0].ExpiresAt != nil {
		t.Fatalf("got %+v", acc[0])
	}
	// No expiry on any matching grant = no expiry.
	grants = append(grants, grant("g4", s, "ubuntu-dev", registry.SubjectGroup, "ops", nil))
	id.Groups = append(id.Groups, "/ssh/ops")
	if acc := cfg().ServerAccess(id, grants, t0); acc[1].ExpiresAt != nil {
		t.Fatalf("got %+v", acc[1])
	}
}

func TestProdServerSensitive(t *testing.T) {
	p := srv("s1", "db1", registry.EnvProd, "app")
	grants := []registry.Access{grant("g1", p, "app", registry.SubjectUser, "kien", nil)}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "1"}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrStepUp {
		t.Fatalf("want ErrStepUp, got %v", err)
	}
	id.ACR = "2"
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != time.Hour || !slices.Equal(d.Principals, []string{"db1:app"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if !acc[0].Sensitive || !acc[0].HardwareKeyRequired {
		t.Fatalf("got %+v", acc[0])
	}
}

func TestProdServerSoftwareKeyDenied(t *testing.T) {
	p := srv("s1", "db1", registry.EnvProd, "app")
	d1 := srv("s2", "sshd-1", registry.EnvDev, "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", p, "app", registry.SubjectUser, "kien", nil),
		grant("g2", d1, "ubuntu-dev", registry.SubjectUser, "kien", nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "2"}
	d, err := cfg().DecideAccess(id, dev(registry.KeySoftware), nil, grants, t0)
	if err != nil || !slices.Equal(d.Principals, []string{"sshd-1:ubuntu-dev"}) || d.TTL != time.Hour {
		t.Fatalf("got %+v %v", d, err)
	}
	// Asking only for the prod principal from a software key is refused.
	if _, err := cfg().DecideAccess(id, dev(registry.KeySoftware), []string{"db1:app"}, grants, t0); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

func TestRootAccountSensitiveEverywhere(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "root", "ubuntu-dev")
	grants := []registry.Access{
		grant("g1", s, "root", registry.SubjectUser, "kien", nil),
		grant("g2", s, "ubuntu-dev", registry.SubjectUser, "kien", nil),
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", ACR: "1"}
	if _, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0); err != ErrStepUp {
		t.Fatalf("want ErrStepUp, got %v", err)
	}
	// Without the root principal no step-up is needed.
	d, err := cfg().DecideAccess(id, hwDev(registry.KeyTPM), []string{"sshd-1:ubuntu-dev"}, grants, t0)
	if err != nil || d.TTL != 8*time.Hour {
		t.Fatalf("got %+v %v", d, err)
	}
	id.ACR = "2"
	d, err = cfg().DecideAccess(id, hwDev(registry.KeyTPM), nil, grants, t0)
	if err != nil || d.TTL != time.Hour || len(d.Principals) != 2 {
		t.Fatalf("got %+v %v", d, err)
	}
	acc := cfg().ServerAccess(id, grants, t0)
	if !acc[0].Sensitive || acc[0].HardwareKeyRequired || acc[1].Sensitive {
		t.Fatalf("got %+v", acc)
	}
}

// Legacy principals must not be able to mint "<server>:<account>" names.
func TestLegacyPrincipalCannotUseServerNamespace(t *testing.T) {
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien",
		Groups: []string{"/ssh/db1:root", "/ssh/dev-team"}, SSHPrincipals: []string{"sshd-1:ubuntu-dev"}}
	d, err := cfg().Decide(id, hwDev(registry.KeyTPM), nil)
	if err != nil || !slices.Equal(d.Principals, []string{"dev-team"}) {
		t.Fatalf("got %+v %v", d, err)
	}
	if _, err := cfg().Decide(id, hwDev(registry.KeyTPM), []string{"db1:root"}); err != ErrNoPrincipals {
		t.Fatalf("want ErrNoPrincipals, got %v", err)
	}
}

func TestDecideAccessDeviceChecksFirst(t *testing.T) {
	s := srv("s1", "sshd-1", registry.EnvDev, "ubuntu-dev")
	grants := []registry.Access{grant("g1", s, "ubuntu-dev", registry.SubjectUser, "kien", nil)}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien"}
	for _, st := range []registry.DeviceStatus{registry.StatusPending, registry.StatusRevoked} {
		d := hwDev(registry.KeyTPM)
		d.Status = st
		if _, err := cfg().DecideAccess(id, d, nil, grants, t0); err != ErrDeviceInactive {
			t.Fatalf("%s: got %v", st, err)
		}
	}
	d := hwDev(registry.KeyTPM)
	d.OwnerSub = "u2"
	if _, err := cfg().DecideAccess(id, d, nil, grants, t0); err != ErrDeviceOwner {
		t.Fatalf("got %v", err)
	}
}

func TestCheckNodeIdentity(t *testing.T) {
	c := cfg()
	c.Hosts = []HostRule{{Client: "node-a", Subject: "sa-a", Hostnames: []string{"a.dev.evg.internal"}}}
	ok := &authn.Identity{Subject: "sa-a", PreferredUsername: "service-account-node-a", AuthorizedParty: "node-a"}
	if err := c.CheckNodeIdentity(ok); err != nil {
		t.Fatal(err)
	}
	bad := *ok
	bad.Subject = "other"
	if err := c.CheckNodeIdentity(&bad); !errors.Is(err, ErrNodeSubject) {
		t.Fatalf("got %v", err)
	}
	human := &authn.Identity{Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "sshtrust-client"}
	if err := c.CheckNodeIdentity(human); !errors.Is(err, ErrNotNodeIdentity) {
		t.Fatalf("got %v", err)
	}
	// Unpinned client (no hosts rule) is accepted on the service-account heuristic.
	unpinned := &authn.Identity{Subject: "sa-b", PreferredUsername: "service-account-node-b", AuthorizedParty: "node-b"}
	if err := c.CheckNodeIdentity(unpinned); err != nil {
		t.Fatal(err)
	}
}

func TestServerRevokePlan(t *testing.T) {
	c := cfg()
	before := srv("s1", "web", registry.EnvDev, "app", "root", "gone")
	after := srv("s1", "web", registry.EnvDev, "app", "root", "new")
	if got := c.ServerRevokePlan(&before, &after); len(got) != 0 {
		t.Fatalf("no env change: %v", got)
	}
	for _, env := range []registry.Env{registry.EnvProd, registry.EnvStaging} {
		after.Env = env
		if got := c.ServerRevokePlan(&before, &after); !slices.Equal(got, []string{"app", "root"}) {
			t.Fatalf("%s: %v", env, got)
		}
	}
	// prod -> dev also revokes.
	before.Env, after.Env = registry.EnvProd, registry.EnvDev
	if got := c.ServerRevokePlan(&before, &after); len(got) != 2 {
		t.Fatalf("prod->dev: %v", got)
	}
}
