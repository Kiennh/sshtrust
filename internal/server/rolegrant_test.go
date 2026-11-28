package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// newRoleFixture adds tokens carrying realm roles: "ops" (role ssh-ops,
// MFA), "ops1" (role ssh-ops, no MFA), "everyone" (only the roles Keycloak
// gives every user).
func newRoleFixture(t *testing.T) *accessFixture {
	t.Helper()
	f := newAccessFixture(t)
	toks := f.srv.Tokens.(fakeTokens)
	toks["ops"] = &authn.Identity{Subject: "u10", PreferredUsername: "minh", AuthorizedParty: "sshtrust-client", ACR: "2",
		RealmAccess: authn.ClientRoles{Roles: []string{"ssh-ops", "offline_access", "default-roles-evg"}}}
	toks["ops1"] = &authn.Identity{Subject: "u11", PreferredUsername: "hoa", AuthorizedParty: "sshtrust-client", ACR: "1",
		RealmAccess: authn.ClientRoles{Roles: []string{"ssh-ops"}}}
	toks["everyone"] = &authn.Identity{Subject: "u12", PreferredUsername: "binh", AuthorizedParty: "sshtrust-client", ACR: "2",
		RealmAccess: authn.ClientRoles{Roles: []string{"offline_access", "uma_authorization", "default-roles-evg"}},
		// client role of the same name: not a realm role
		ResourceAccess: map[string]authn.ClientRoles{"sshtrust-client": {Roles: []string{"ssh-ops"}}}}
	return f
}

func TestAdminRoleGrantValidation(t *testing.T) {
	f := newRoleFixture(t)
	sv := f.createServer(t, sshd1)
	cases := map[string]struct{ subject, msg string }{
		"empty":       {"", "subject (role) không hợp lệ"},
		"space":       {"ssh ops", "subject (role) không hợp lệ"},
		"client role": {"sshtrust-cli:ssh-ops", "subject (role) không hợp lệ"},
		"path":        {"/ssh/ops", "subject (role) không hợp lệ"},
		"glob":        {"ssh-*", "subject (role) không hợp lệ"},
		"leading dot": {".ops", "subject (role) không hợp lệ"},
		"too long":    {strings.Repeat("r", 129), "subject (role) không hợp lệ"},
		"offline":     {"offline_access", "không được cấp quyền"},
		"uma":         {"uma_authorization", "không được cấp quyền"},
		"default":     {"default-roles-evg", "không được cấp quyền"},
		"default up":  {"Default-Roles-EVG", "không được cấp quyền"},
	}
	for name, c := range cases {
		rec := do(t, f.h, "POST", "/v1/admin/grants", "admin",
			api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: c.subject})
		if rec.Code != http.StatusBadRequest || !strings.Contains(decode[api.ErrorResponse](t, rec).Error, c.msg) {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body)
		}
	}
	// The group message names the group, not a role.
	rec := do(t, f.h, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectGroup, Subject: "/ssh/dev-team"})
	if e := decode[api.ErrorResponse](t, rec); rec.Code != http.StatusBadRequest || !strings.HasPrefix(e.Error, "subject (group) không hợp lệ") {
		t.Errorf("group: %d %q", rec.Code, e.Error)
	}
	rec = do(t, f.h, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "realm-role", Subject: "x"})
	if e := decode[api.ErrorResponse](t, rec); rec.Code != http.StatusBadRequest || e.Error != "subject_type phải là user | group | role | device | everyone" {
		t.Errorf("subject_type: %d %q", rec.Code, e.Error)
	}
	// Role grants are dangerous admin operations like every grant: no reauth, no grant.
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = f.now.Add(-time.Hour).Unix()
	if rec := do(t, f.h, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"}); rec.Code != http.StatusUnauthorized {
		t.Errorf("stale admin login: %d %s", rec.Code, rec.Body)
	}
	// Non-admins cannot create role grants.
	if rec := do(t, f.h, "POST", "/v1/admin/grants", "ops",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"}); rec.Code != http.StatusForbidden {
		t.Errorf("non-admin: %d %s", rec.Code, rec.Body)
	}
	if gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{}); len(gs) != 0 {
		t.Fatalf("grants created: %+v", gs)
	}
}

func TestAdminRoleGrantCreateListAudit(t *testing.T) {
	f := newRoleFixture(t)
	sv := f.createServer(t, sshd1)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops", Reason: "on-call"})
	if g.SubjectType != "role" || g.Subject != "ssh-ops" || g.Principal != "sshd-1:deploy" || g.DeviceOwner != "" {
		t.Fatalf("got %+v", g)
	}
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"})
	// Same name as group / user: different grants.
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectGroup, Subject: "ssh-ops"})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectUser, Subject: "ssh-ops"})

	rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?subject_type=role", "admin", nil)
	list := decode[[]api.GrantResponse](t, rec)
	if len(list) != 1 || list[0].ID != g.ID || rec.Header().Get(api.HeaderTotalCount) != "1" {
		t.Fatalf("list role: %+v %v", list, rec.Header())
	}
	list = decode[[]api.GrantResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?subject_type=role&subject=ssh-ops&server_id="+sv.ID, "admin", nil))
	if len(list) != 1 || list[0].ID != g.ID {
		t.Fatalf("list role subject: %+v", list)
	}
	list = decode[[]api.GrantResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?subject=ssh-ops", "admin", nil))
	if len(list) != 3 {
		t.Fatalf("subject view across types: %+v", list)
	}

	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil)
	page := f.audit(t, "admin", "action=grant.create")
	var seen bool
	for _, e := range page.Events {
		if e.TargetID == g.ID {
			seen = true
			if e.Detail["subject_type"] != "role" || e.Detail["subject"] != "ssh-ops" || e.Server != "sshd-1" || e.Account != "deploy" || e.User != "" {
				t.Fatalf("audit create: %+v", e)
			}
		}
	}
	if !seen {
		t.Fatalf("no grant.create for %s: %v", g.ID, actions(page))
	}
	page = f.audit(t, "admin", "action=grant.delete")
	if len(page.Events) != 1 || page.Events[0].Detail["subject_type"] != "role" || page.Events[0].TargetID != g.ID {
		t.Fatalf("audit delete: %+v", page.Events)
	}
}

func TestSignWithRoleGrant(t *testing.T) {
	f := newRoleFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"})
	// Grants to reserved roles cannot exist through the API; plant one in
	// the store directly (memory store refuses it as Postgres would).
	if err := f.store.CreateGrant(context.Background(), &registry.Grant{ID: registry.NewID(), ServerID: sv.ID, Account: "ubuntu-dev",
		SubjectType: registry.SubjectRole, Subject: "offline_access", CreatedBy: "x", CreatedAt: f.now}); err == nil {
		t.Fatal("store accepted a reserved role grant")
	}

	device, devID := f.enrollActive(t, "ops", registry.KeyTPM)
	rec := f.sign(t, "ops", device, devID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	sr := decode[api.SignResponse](t, rec)
	if !slices.Equal(sr.Principals, []string{"sshd-1:deploy"}) {
		t.Fatalf("principals %v", sr.Principals)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sr.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	if c := pk.(*ssh.Certificate); c.KeyId != "minh@"+devID || !slices.Equal(c.ValidPrincipals, []string{"sshd-1:deploy"}) {
		t.Fatalf("cert key id %q principals %v", c.KeyId, c.ValidPrincipals)
	}

	out := decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "ops", nil))
	if len(out) != 1 || len(out[0].Accounts) != 1 || out[0].Accounts[0].Via != "role:ssh-ops" {
		t.Fatalf("my servers: %+v", out)
	}

	// Only roles Keycloak gives everyone, plus a client role of the same
	// name: nothing.
	ed, eID := f.enrollActive(t, "everyone", registry.KeyTPM)
	if rec := f.sign(t, "everyone", ed, eID, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("everyone: %d %s", rec.Code, rec.Body)
	}
	if out := decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "everyone", nil)); len(out) != 0 {
		t.Fatalf("everyone sees %+v", out)
	}
	// kien has group dev-team but no realm role.
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	if rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("kien: %d %s", rec.Code, rec.Body)
	}
	// A pending device of a role holder gets nothing.
	pd, pID := f.enrollActive(t, "ops", registry.KeyTPM)
	_ = f.store.SetDeviceStatus(context.Background(), pID, registry.StatusPending)
	if rec := f.sign(t, "ops", pd, pID, nil); rec.Code == http.StatusOK {
		t.Fatalf("pending device signed: %s", rec.Body)
	}
}

func TestSignProdRoleGrantRules(t *testing.T) {
	f := newRoleFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: api.SubjectRole, Subject: "ssh-ops"})

	soft, softID := f.enrollActive(t, "ops", registry.KeySoftware)
	if rec := f.sign(t, "ops", soft, softID, []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("software key got prod principal via role: %d %s", rec.Code, rec.Body)
	}
	hw, hwID := f.enrollAttested(t, "ops", registry.KeyTPM)
	rec := f.signKey(t, "ops", hw, hwID, hw.PublicKey(), []string{"db1:app"})
	if rec.Code != http.StatusOK {
		t.Fatalf("hw: %d %s", rec.Code, rec.Body)
	}
	if sr := decode[api.SignResponse](t, rec); sr.ValidUntil.Sub(f.now) > time.Hour+time.Minute {
		t.Fatalf("prod TTL too long: %v", sr.ValidUntil.Sub(f.now))
	}
	// No MFA: step-up required, as for group grants.
	hw1, hw1ID := f.enrollAttested(t, "ops1", registry.KeyTPM)
	rec = f.signKey(t, "ops1", hw1, hw1ID, hw1.PublicKey(), []string{"db1:app"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step-up") {
		t.Fatalf("ops1: %d %s", rec.Code, rec.Body)
	}
}

func TestDeleteRoleGrantRevokesEveryone(t *testing.T) {
	f := newRoleFixture(t)
	sv := f.createServer(t, sshd1)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectUser, Subject: "kien"})
	od, oID := f.enrollActive(t, "ops", registry.KeyTPM)
	hd, hID := f.enrollActive(t, "ops1", registry.KeyTPM)
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	var serials []uint64
	for _, c := range []struct {
		tok string
		d   ssh.Signer
		id  string
	}{{"ops", od, oID}, {"ops1", hd, hID}, {"kien", kd, kID}} {
		rec := f.sign(t, c.tok, c.d, c.id, []string{"sshd-1:deploy"})
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", c.tok, rec.Code, rec.Body)
		}
		serials = append(serials, decode[api.SignResponse](t, rec).Serial)
	}
	rr := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil))
	// Everyone's cert with the principal, including kien's (user grant):
	// the CA cannot tell which grant a cert came from.
	if rr.RevokedCerts != 3 || !slices.Equal(slices.Sorted(slices.Values(f.revoked(t))), slices.Sorted(slices.Values(serials))) {
		t.Fatalf("revoked %d %v (serials %v)", rr.RevokedCerts, f.revoked(t), serials)
	}
	if rec := f.sign(t, "ops", od, oID, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("deleted role grant still signs: %d", rec.Code)
	}
}

func TestSeedRoleGrant(t *testing.T) {
	f := newRoleFixture(t)
	seed := config.Seed{
		Enabled: true,
		Servers: []config.SeedServer{{Name: "s1", Hostname: "s1.dev.evg.internal", Env: "dev", Accounts: []string{"a"}}},
		Grants:  []config.SeedGrant{{Server: "s1", Account: "a", SubjectType: "role", Subject: "ssh-ops"}},
	}
	for i := 0; i < 2; i++ {
		if err := f.srv.ApplySeed(context.Background(), seed); err != nil {
			t.Fatal(err)
		}
	}
	gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{SubjectType: registry.SubjectRole})
	if len(gs) != 1 || gs[0].Subject != "ssh-ops" || gs[0].CreatedBy != "seed" {
		t.Fatalf("grants %+v", gs)
	}
	acc, err := f.srv.accessOf(context.Background(), f.srv.Tokens.(fakeTokens)["ops"], nil, f.now)
	if err != nil || len(acc) != 1 || acc[0].Principal != "s1:a" || acc[0].Via != "role:ssh-ops" {
		t.Fatalf("access %+v %v", acc, err)
	}
	for _, subj := range []string{"offline_access", "default-roles-evg", "a:b"} {
		bad := seed
		bad.Grants = []config.SeedGrant{{Server: "s1", Account: "a", SubjectType: "role", Subject: subj}}
		if err := f.srv.ApplySeed(context.Background(), bad); err == nil {
			t.Fatalf("seed role %q accepted", subj)
		}
	}
}
