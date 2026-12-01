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
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Server groups, tags and everyone grants through the HTTP API (0.10.0).

func (f *accessFixture) staleAdmin() {
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = f.now.Add(-time.Hour).Unix()
}

// signOK signs for tok on device and returns the response.
func (f *accessFixture) signOK(t *testing.T, tok string, device ssh.Signer, deviceID string, principals []string) api.SignResponse {
	t.Helper()
	rec := f.sign(t, tok, device, deviceID, principals)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign %s %v: %d %s", tok, principals, rec.Code, rec.Body)
	}
	return decode[api.SignResponse](t, rec)
}

func myVia(t *testing.T, f *accessFixture, tok string) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, s := range decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", tok, nil)) {
		for _, a := range s.Accounts {
			out[a.Principal] = a.Via
		}
	}
	return out
}

func (f *accessFixture) auditActions(t *testing.T, action string) []api.AuditEvent {
	t.Helper()
	return f.audit(t, "admin", "action="+action).Events
}

func TestServerGroupFlow(t *testing.T) {
	f := newRoleFixture(t)
	web1 := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"deploy"}})
	web2 := f.createServer(t, api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Env: "staging", Accounts: []string{"deploy"}})

	for name, req := range map[string]api.ServerGroupRequest{
		"upper":        {Name: "Web"},
		"colon":        {Name: "a:b"},
		"bad id":       {Name: "web", ServerIDs: []string{"nope"}},
		"missing":      {Name: "web", ServerIDs: []string{"0123456789abcdef0123456789abcdef"}},
		"control char": {Name: "web", Description: "a\x00b"},
	} {
		if rec := do(t, f.h, "POST", "/v1/admin/server-groups", "admin", req); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	g := decode[api.ServerGroupResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "web", Description: "web tier", ServerIDs: []string{web1.ID, web1.ID}}))
	if len(g.Servers) != 1 || g.Servers[0].Name != "web1" || g.Grants != 0 || g.CreatedBy != "admin" {
		t.Fatalf("group %+v", g)
	}
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/server-groups", "admin", api.ServerGroupRequest{Name: "web"})
	if sv := decode[api.ServerResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers/"+web1.ID, "admin", nil)); !slices.Equal(sv.ServerGroupIDs, []string{g.ID}) {
		t.Fatalf("server groups %+v", sv)
	}

	gr := f.createGrant(t, api.GrantRequest{TargetType: api.TargetServerGroup, ServerGroupID: g.ID, Account: "deploy",
		SubjectType: api.SubjectRole, Subject: "ssh-ops"})
	if gr.TargetType != "server_group" || gr.ServerGroup != "web" || gr.ServerGroupID != g.ID || gr.Principal != "" || gr.ServerID != "" {
		t.Fatalf("grant %+v", gr)
	}
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/grants", "admin", api.GrantRequest{TargetType: api.TargetServerGroup,
		ServerGroupID: g.ID, Account: "deploy", SubjectType: api.SubjectRole, Subject: "ssh-ops"})

	dev, devID := f.enrollActive(t, "ops", registry.KeyTPM)
	if sr := f.signOK(t, "ops", dev, devID, nil); !slices.Equal(sr.Principals, []string{"web1:deploy"}) {
		t.Fatalf("principals %v", sr.Principals)
	}
	if via := myVia(t, f, "ops"); via["web1:deploy"] != "role:ssh-ops@server-group:web" || len(via) != 1 {
		t.Fatalf("via %v", via)
	}
	// Not holding the role: nothing.
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	if rec := f.sign(t, "kien", kd, kID, []string{"web1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("kien without role: %d %s", rec.Code, rec.Body)
	}

	// Adding a member is granting: recent login required, nothing changes.
	f.staleAdmin()
	if rec := do(t, f.h, "POST", "/v1/admin/server-groups/"+g.ID+"/members", "admin",
		api.ServerGroupMembersRequest{ServerIDs: []string{web2.ID}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale add member: %d %s", rec.Code, rec.Body)
	}
	f.relogin("admin")
	if got, _ := f.store.GetServerGroup(context.Background(), g.ID); len(got.ServerIDs) != 1 {
		t.Fatalf("stale add changed members: %+v", got)
	}
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/server-groups/"+g.ID+"/members", "admin", api.ServerGroupMembersRequest{})
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/server-groups/"+g.ID+"/members", "admin",
		api.ServerGroupMembersRequest{ServerIDs: []string{web2.ID, "0123456789abcdef0123456789abcdef"}})
	f.mustDo(t, http.StatusNotFound, "POST", "/v1/admin/server-groups/0123456789abcdef0123456789abcdef/members", "admin",
		api.ServerGroupMembersRequest{ServerIDs: []string{web2.ID}})
	mr := decode[api.ServerGroupMembersResponse](t, f.mustDo(t, http.StatusOK, "POST", "/v1/admin/server-groups/"+g.ID+"/members", "admin",
		api.ServerGroupMembersRequest{ServerIDs: []string{web2.ID, web1.ID}}))
	if !slices.Equal(mr.Added, []string{web2.ID}) || len(mr.Group.Servers) != 2 || mr.Group.Grants != 1 {
		t.Fatalf("members %+v", mr)
	}
	sr := f.signOK(t, "ops", dev, devID, nil)
	if !slices.Equal(sr.Principals, []string{"web1:deploy", "web2:deploy"}) {
		t.Fatalf("principals after add %v", sr.Principals)
	}

	// Removing web2: its principal is revoked at once, and gone from signing.
	rr := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/server-groups/"+g.ID+"/members/"+web2.ID, "admin", nil))
	if rr.RevokedCerts != 1 || !slices.Equal(f.revoked(t), []uint64{sr.Serial}) {
		t.Fatalf("remove member: %+v revoked %v", rr, f.revoked(t))
	}
	f.mustDo(t, http.StatusNotFound, "DELETE", "/v1/admin/server-groups/"+g.ID+"/members/"+web2.ID, "admin", nil)
	if rec := f.sign(t, "ops", dev, devID, []string{"web2:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("removed member still signs: %d %s", rec.Code, rec.Body)
	}

	// Listing and filtering grants by target.
	list := decode[[]api.GrantResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?target_type=server_group&server_group_id="+g.ID, "admin", nil))
	if len(list) != 1 || list[0].ID != gr.ID || list[0].ServerGroup != "web" {
		t.Fatalf("list %+v", list)
	}
	for _, q := range []string{"target_type=cluster", "server_group_id=nope", "tag=Bad", "subject_type=robot"} {
		f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/grants?"+q, "admin", nil)
	}

	// Rename: no revocation, via follows.
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/server-groups/"+g.ID, "admin", map[string]any{"name": "x", "server_ids": []string{}})
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/server-groups/"+g.ID, "admin", api.ServerGroupRequest{Name: "x", ServerIDs: []string{web2.ID}})
	before := len(f.revoked(t))
	up := decode[api.ServerGroupResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/server-groups/"+g.ID, "admin",
		api.ServerGroupRequest{Name: "frontend"}))
	if up.Name != "frontend" || len(up.Servers) != 1 || len(f.revoked(t)) != before {
		t.Fatalf("rename %+v", up)
	}
	if via := myVia(t, f, "ops"); via["web1:deploy"] != "role:ssh-ops@server-group:frontend" {
		t.Fatalf("via after rename %v", via)
	}
	if gs := decode[[]api.ServerGroupResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/server-groups", "admin", nil)); len(gs) != 1 || gs[0].Grants != 1 {
		t.Fatalf("list groups %+v", gs)
	}

	// Delete the group: grant cascades, web1 cert revoked.
	sr = f.signOK(t, "ops", dev, devID, nil)
	dr := decode[api.ServerGroupDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/server-groups/"+g.ID, "admin", nil))
	if dr.DeletedGrants != 1 || dr.RevokedCerts < 1 || !slices.Contains(f.revoked(t), sr.Serial) {
		t.Fatalf("delete group %+v revoked %v", dr, f.revoked(t))
	}
	if rec := f.sign(t, "ops", dev, devID, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("deleted group still signs: %d", rec.Code)
	}
	f.mustDo(t, http.StatusNotFound, "GET", "/v1/admin/server-groups/"+g.ID, "admin", nil)

	for _, a := range []string{api.ActionServerGroupCreate, api.ActionServerGroupAddMembers, api.ActionServerGroupRemoveMember,
		api.ActionServerGroupUpdate, api.ActionServerGroupDelete} {
		if evs := f.auditActions(t, a); len(evs) == 0 || evs[0].TargetType != "server_group" {
			t.Errorf("audit %s: %+v", a, evs)
		}
	}
	rm := f.auditActions(t, api.ActionServerGroupRemoveMember)[0]
	if rm.Server != "web2" || rm.Detail["revoked_certs"] != float64(1) {
		t.Errorf("remove_member audit %+v", rm)
	}
	gc := f.auditActions(t, api.ActionGrantCreate)
	if gc[0].Detail["target_type"] != "server_group" || gc[0].Detail["server_group"] != "web" || gc[0].Server != "" {
		t.Errorf("grant.create audit %+v", gc[0])
	}
}

func TestServerTagsFlow(t *testing.T) {
	f := newRoleFixture(t)
	web1 := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app"}})
	web2 := f.createServer(t, api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Env: "dev", Accounts: []string{"deploy"}})
	gr := f.createGrant(t, api.GrantRequest{TargetType: api.TargetTag, Tag: "linux", Account: "app", SubjectType: api.SubjectUser, Subject: "kien"})
	if gr.TargetType != "tag" || gr.Tag != "linux" || gr.Principal != "" {
		t.Fatalf("grant %+v", gr)
	}
	dev, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	if rec := f.sign(t, "kien", dev, devID, []string{"web1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("untagged server signed: %d", rec.Code)
	}

	for name, body := range map[string]any{
		"upper":    api.ServerTagsRequest{Tags: []string{"Linux"}},
		"glob":     api.ServerTagsRequest{Tags: []string{"lin*"}},
		"dot":      api.ServerTagsRequest{Tags: []string{"a.b"}},
		"too many": api.ServerTagsRequest{Tags: strings.Split("a b c d e f g h i j k l m n o p q", " ")},
		"missing":  map[string]any{},
		"unknown":  map[string]any{"tags": []string{}, "x": 1},
	} {
		if rec := do(t, f.h, "PUT", "/v1/admin/servers/"+web1.ID+"/tags", "admin", body); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	f.mustDo(t, http.StatusNotFound, "PUT", "/v1/admin/servers/0123456789abcdef0123456789abcdef/tags", "admin", api.ServerTagsRequest{Tags: []string{}})

	// Adding a tag needs a recent login.
	f.staleAdmin()
	if rec := do(t, f.h, "PUT", "/v1/admin/servers/"+web1.ID+"/tags", "admin", api.ServerTagsRequest{Tags: []string{"linux"}}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale add tag: %d %s", rec.Code, rec.Body)
	}
	f.relogin("admin")
	tr := decode[api.ServerTagsResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web1.ID+"/tags", "admin",
		api.ServerTagsRequest{Tags: []string{"linux", "edge", "linux"}}))
	if !slices.Equal(tr.Server.Tags, []string{"edge", "linux"}) || !slices.Equal(tr.Added, []string{"edge", "linux"}) || tr.RevokedCerts != 0 {
		t.Fatalf("tags %+v", tr)
	}
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web2.ID+"/tags", "admin", api.ServerTagsRequest{Tags: []string{"linux"}})
	my := decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "kien", nil))
	if len(my) != 1 || my[0].ID != web1.ID || !slices.Equal(my[0].Tags, []string{"edge", "linux"}) {
		t.Fatalf("my servers with tags %+v", my)
	}
	sr := f.signOK(t, "kien", dev, devID, []string{"web1:app"})
	if via := myVia(t, f, "kien"); via["web1:app"] != "user@tag:linux" || via["web2:deploy"] != "" {
		t.Fatalf("via %v", via)
	}
	// PUT server keeps tags.
	upd := decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web1.ID, "admin",
		api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app"}, Description: "x"}))
	if !slices.Equal(upd.Server.Tags, []string{"edge", "linux"}) {
		t.Fatalf("update dropped tags %+v", upd.Server)
	}
	tags := decode[[]api.TagSummary](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/tags", "admin", nil))
	if len(tags) != 2 || tags[0].Tag != "edge" || tags[1].Tag != "linux" || len(tags[1].Servers) != 2 || tags[1].Grants != 1 {
		t.Fatalf("tags %+v", tags)
	}

	// Removing only: no recent login needed, revokes at once.
	f.staleAdmin()
	tr = decode[api.ServerTagsResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web1.ID+"/tags", "admin",
		api.ServerTagsRequest{Tags: []string{"edge"}}))
	f.relogin("admin")
	if !slices.Equal(tr.Removed, []string{"linux"}) || tr.RevokedCerts != 1 || !slices.Equal(f.revoked(t), []uint64{sr.Serial}) {
		t.Fatalf("untag %+v revoked %v", tr, f.revoked(t))
	}
	if rec := f.sign(t, "kien", dev, devID, []string{"web1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("untagged still signs: %d", rec.Code)
	}
	ev := f.auditActions(t, api.ActionServerTags)[0]
	if ev.Server != "web1" || ev.Detail["revoked_certs"] != float64(1) {
		t.Fatalf("audit %+v", ev)
	}
	// Deleting the tag grant (now covering web2, which lacks "app") works.
	if rr := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+gr.ID, "admin", nil)); rr.RevokedCerts != 0 {
		t.Fatalf("delete %+v", rr)
	}
	if ev := f.auditActions(t, api.ActionGrantDelete)[0]; ev.Detail["tag"] != "linux" || ev.Detail["target_type"] != "tag" {
		t.Fatalf("grant.delete audit %+v", ev)
	}
}

func TestGrantTargetValidation(t *testing.T) {
	f := newRoleFixture(t)
	sv := f.createServer(t, sshd1)
	gid := "0123456789abcdef0123456789abcdef"
	for name, c := range map[string]struct {
		req  api.GrantRequest
		code int
		msg  string
	}{
		"unknown target":     {api.GrantRequest{TargetType: "cluster", ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "target_type phải là"},
		"server plus tag":    {api.GrantRequest{ServerID: sv.ID, Tag: "web", Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "chỉ nhận server_id"},
		"group without id":   {api.GrantRequest{TargetType: "server_group", Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "server_group_id không hợp lệ"},
		"group plus server":  {api.GrantRequest{TargetType: "server_group", ServerGroupID: gid, ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "chỉ nhận server_group_id"},
		"tag glob":           {api.GrantRequest{TargetType: "tag", Tag: "web*", Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "tag không hợp lệ"},
		"tag upper":          {api.GrantRequest{TargetType: "tag", Tag: "Web", Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "tag không hợp lệ"},
		"tag plus group":     {api.GrantRequest{TargetType: "tag", Tag: "web", ServerGroupID: gid, Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "chỉ nhận tag"},
		"tag bad account":    {api.GrantRequest{TargetType: "tag", Tag: "web", Account: "Bad", SubjectType: "user", Subject: "kien"}, 400, "account không hợp lệ"},
		"missing group":      {api.GrantRequest{TargetType: "server_group", ServerGroupID: gid, Account: "deploy", SubjectType: "user", Subject: "kien"}, 404, "không tìm thấy nhóm server"},
		"no server id (old)": {api.GrantRequest{Account: "deploy", SubjectType: "user", Subject: "kien"}, 400, "server_id không hợp lệ"},
	} {
		rec := do(t, f.h, "POST", "/v1/admin/grants", "admin", c.req)
		if rec.Code != c.code || !strings.Contains(decode[api.ErrorResponse](t, rec).Error, c.msg) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{}); len(gs) != 0 {
		t.Fatalf("grants created: %+v", gs)
	}
	// Old clients: server_id only, target_type absent.
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	if g.TargetType != "server" || g.Principal != "sshd-1:deploy" {
		t.Fatalf("server grant %+v", g)
	}
}

func TestEveryoneGrantAPI(t *testing.T) {
	f := newRoleFixture(t)
	web := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app", "root"}})
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	pat := f.createServer(t, api.ServerRequest{Name: "prod-cache", Hostname: "cache.dev.evg.internal", Env: "dev", Accounts: []string{"app"}})
	grp := decode[api.ServerGroupResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "all", ServerIDs: []string{web.ID, db.ID}}))
	for name, c := range map[string]struct {
		req api.GrantRequest
		msg string
	}{
		"prod server":       {api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "everyone"}, "principal nhạy cảm db1:app"},
		"root":              {api.GrantRequest{ServerID: web.ID, Account: "root", SubjectType: "everyone"}, "account root"},
		"sensitive pattern": {api.GrantRequest{ServerID: pat.ID, Account: "app", SubjectType: "everyone"}, "principal nhạy cảm prod-cache:app"},
		"group root":        {api.GrantRequest{TargetType: "server_group", ServerGroupID: grp.ID, Account: "root", SubjectType: "everyone"}, "account root"},
		"tag root":          {api.GrantRequest{TargetType: "tag", Tag: "web", Account: "root", SubjectType: "everyone"}, "account root"},
		"named subject":     {api.GrantRequest{ServerID: web.ID, Account: "app", SubjectType: "everyone", Subject: "binh"}, "bỏ trống subject"},
		"glob subject":      {api.GrantRequest{ServerID: web.ID, Account: "app", SubjectType: "everyone", Subject: "*"}, "bỏ trống subject"},
	} {
		rec := do(t, f.h, "POST", "/v1/admin/grants", "admin", c.req)
		if rec.Code != http.StatusBadRequest || !strings.Contains(decode[api.ErrorResponse](t, rec).Error, c.msg) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// Everyone grants are dangerous like every grant.
	f.staleAdmin()
	if rec := do(t, f.h, "POST", "/v1/admin/grants", "admin", api.GrantRequest{ServerID: web.ID, Account: "app", SubjectType: "everyone"}); rec.Code != http.StatusUnauthorized {
		t.Fatalf("stale: %d", rec.Code)
	}
	f.relogin("admin")
	g := f.createGrant(t, api.GrantRequest{ServerID: web.ID, Account: "app", SubjectType: "everyone"})
	if g.Subject != "everyone" || g.SubjectType != "everyone" {
		t.Fatalf("grant %+v", g)
	}
	// Group target: allowed (prod members are skipped when signing).
	f.createGrant(t, api.GrantRequest{TargetType: "server_group", ServerGroupID: grp.ID, Account: "app", SubjectType: "everyone", Subject: "everyone"})

	ed, eID := f.enrollAttested(t, "everyone", registry.KeyTPM)
	rec := f.signKey(t, "everyone", ed, eID, ed.PublicKey(), nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	got := decode[api.SignResponse](t, rec)
	if !slices.Equal(got.Principals, []string{"web1:app"}) {
		t.Fatalf("everyone principals %v", got.Principals)
	}
	// Even with an attested device key and MFA, prod stays out of reach.
	if rec := f.signKey(t, "everyone", ed, eID, ed.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("everyone got prod: %d %s", rec.Code, rec.Body)
	}
	if via := myVia(t, f, "everyone"); len(via) != 1 || via["web1:app"] != "everyone" {
		t.Fatalf("via %v", via)
	}
	// Deleting the direct everyone grant revokes everyone's certs with the
	// principal; the group grant still gives web1:app afterwards.
	rr := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil))
	if rr.RevokedCerts != 1 || !slices.Contains(f.revoked(t), got.Serial) {
		t.Fatalf("delete %+v %v", rr, f.revoked(t))
	}
	if via := myVia(t, f, "everyone"); via["web1:app"] != "everyone@server-group:all" {
		t.Fatalf("via after delete %v", via)
	}
	// Service accounts are never "everyone" (and cannot sign anyway).
	if rec := do(t, f.h, "GET", "/v1/servers", "node", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("node token on /v1/servers: %d", rec.Code)
	}

	// Seed never creates everyone grants.
	seed := config.Seed{Enabled: true, Grants: []config.SeedGrant{{Server: "web1", Account: "app", SubjectType: "everyone"}}}
	if err := f.srv.ApplySeed(context.Background(), seed); err == nil || !strings.Contains(err.Error(), "everyone") {
		t.Fatalf("seed: %v", err)
	}
}

func TestUserAccessExpandsTargetGrants(t *testing.T) {
	f := newRoleFixture(t)
	web1 := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app"}})
	f.createServer(t, api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Env: "dev", Accounts: []string{"other"}})
	grp := decode[api.ServerGroupResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "web", ServerIDs: []string{web1.ID}}))
	f.createGrant(t, api.GrantRequest{TargetType: "server_group", ServerGroupID: grp.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web1.ID+"/tags", "admin", api.ServerTagsRequest{Tags: []string{"edge"}})
	f.createGrant(t, api.GrantRequest{TargetType: "tag", Tag: "edge", Account: "app", SubjectType: "user", Subject: "kien"})
	ua := decode[api.UserAccessResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users/kien/access", "admin", nil))
	var vias []string
	for _, g := range ua.Grants {
		if g.Principal != "web1:app" {
			t.Fatalf("row %+v", g)
		}
		vias = append(vias, g.Via)
	}
	slices.Sort(vias)
	if !slices.Equal(vias, []string{"user@server-group:web", "user@tag:edge"}) {
		t.Fatalf("vias %v", vias)
	}
}

// Security review M2: adding a login account to a server can grant access
// at once through group/tag/everyone grants naming that account, so it needs
// a recent login; removing one (a revocation) does not.
func TestAddServerAccountNeedsReauth(t *testing.T) {
	f := newRoleFixture(t)
	web := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"app", "old"}})
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web.ID+"/tags", "admin", api.ServerTagsRequest{Tags: []string{"web"}})
	f.createGrant(t, api.GrantRequest{TargetType: api.TargetTag, Tag: "web", Account: "deploy", SubjectType: api.SubjectEveryone})
	put := func(accounts ...string) api.ServerRequest {
		return api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: accounts}
	}
	f.staleAdmin()
	rec := do(t, f.h, "PUT", "/v1/admin/servers/"+web.ID, "admin", put("app", "old", "deploy"))
	if rec.Code != http.StatusUnauthorized || decode[api.ErrorResponse](t, rec).Code != api.ErrCodeReauthRequired {
		t.Fatalf("stale add account: %d %s", rec.Code, rec.Body)
	}
	if sv, _ := f.store.GetServer(context.Background(), web.ID); slices.Contains(sv.Accounts, "deploy") {
		t.Fatalf("account added without re-login: %v", sv.Accounts)
	}
	// Removing only, or editing other fields: no re-login.
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web.ID, "admin", put("app"))
	f.relogin("admin")
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web.ID, "admin", put("app", "deploy"))
	if via := myVia(t, f, "everyone"); via["web1:deploy"] != "everyone@tag:web" {
		t.Fatalf("via %v", via)
	}
}

// Audit details added after the security review: grant.delete lists the
// revoked principals of a group/tag grant (L2), cert.issue the IDs of the
// matched server groups (L3).
func TestTargetGrantAuditDetails(t *testing.T) {
	f := newRoleFixture(t)
	w1 := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"deploy"}})
	w2 := f.createServer(t, api.ServerRequest{Name: "web2", Hostname: "web2.dev.evg.internal", Env: "dev", Accounts: []string{"deploy"}})
	grp := decode[api.ServerGroupResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "web", ServerIDs: []string{w1.ID, w2.ID}}))
	gr := f.createGrant(t, api.GrantRequest{TargetType: api.TargetServerGroup, ServerGroupID: grp.ID, Account: "deploy",
		SubjectType: api.SubjectRole, Subject: "ssh-ops"})
	dev, devID := f.enrollActive(t, "ops", registry.KeyTPM)
	f.signOK(t, "ops", dev, devID, nil)
	issue := f.auditActions(t, api.ActionCertIssue)[0]
	if ids, _ := issue.Detail["matched_server_group_ids"].([]any); len(ids) != 1 || ids[0] != grp.ID {
		t.Fatalf("cert.issue detail %+v", issue.Detail)
	}
	if names, _ := issue.Detail["matched_server_groups"].([]any); len(names) != 1 || names[0] != "web" {
		t.Fatalf("cert.issue detail %+v", issue.Detail)
	}
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+gr.ID, "admin", nil)
	del := f.auditActions(t, api.ActionGrantDelete)[0]
	ps, _ := del.Detail["revoked_principals"].([]any)
	if len(ps) != 2 || ps[0] != "web1:deploy" || ps[1] != "web2:deploy" || del.Detail["revoked_certs"] != float64(1) {
		t.Fatalf("grant.delete detail %+v", del.Detail)
	}
	add := f.auditActions(t, api.ActionServerGroupCreate)[0]
	if names, _ := add.Detail["servers"].([]any); len(names) != 2 {
		t.Fatalf("server_group.create detail %+v", add.Detail)
	}
}
