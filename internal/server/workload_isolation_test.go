package server

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Every admin workload route (and the admin exec-profile routes) is closed to
// everything that is not a human administrator on the admin portal client:
// service accounts (even in the admin group), node and host clients, the
// regular user client, and workload tokens. There is no path by which a
// workload decides about itself.
func TestWorkloadAdminRoutesRefuseEveryNonAdminIdentity(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	a := f.accessOf(f.adminWorkload(wl.ID), "stg")
	base := "/v1/admin/workloads/" + wl.ID
	routes := []struct {
		m, p string
		body any
	}{
		{"GET", "/v1/admin/workloads", nil},
		{"POST", "/v1/admin/workloads", api.WorkloadCreateRequest{Name: "x-wl", Kind: "ci", Issuer: "github", Subject: "repo:evgcorp/x:ref:refs/heads/main"}},
		{"GET", base, nil},
		{"PUT", base, api.WorkloadCreateRequest{Name: wl.Name, Kind: wl.Kind, Issuer: "github", Subject: "repo:evgcorp/evil:ref:refs/heads/main"}},
		{"DELETE", base, nil},
		{"POST", base + "/suspend", nil},
		{"POST", base + "/resume", nil},
		{"POST", base + "/revoke-certs", nil},
		{"POST", base + "/access", stgAccess("more")},
		{"POST", base + "/access/" + a.ID + "/approve", api.WorkloadApproveRequest{Digest: a.Digest}},
		{"POST", base + "/access/" + a.ID + "/reject", api.WorkloadRejectRequest{Note: "no"}},
		{"DELETE", base + "/access/" + a.ID, nil},
		{"GET", "/v1/admin/exec-profiles", nil},
		{"GET", "/v1/admin/exec-profiles/deploy-web", nil},
		{"POST", "/v1/admin/exec-profiles/evil/versions", api.ExecProfileRequest{Argv: []string{"/bin/sh"}, MaxRuntime: 60}},
	}
	before := f.workloadSnapshot()
	for _, tok := range []string{"user", "cli", "sa", "sa-node", "sa-host", "gh-main", "kc-agent", "kc-node", "", "garbage"} {
		for _, r := range routes {
			rec := f.do(r.m, r.p, tok, r.body)
			if rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
				t.Errorf("%s %s as %q: %d %s", r.m, r.p, tok, rec.Code, rec.Body)
			}
		}
	}
	// Tokens that carry the admin group but come from a service account are 403, not merely 401.
	for _, tok := range []string{"sa", "sa-node", "cli"} {
		if rec := f.do("POST", base+"/access/"+a.ID+"/approve", tok, api.WorkloadApproveRequest{Digest: a.Digest}); rec.Code != http.StatusForbidden {
			t.Errorf("approve as %s: %d", tok, rec.Code)
		}
	}
	if after := f.workloadSnapshot(); after != before {
		t.Fatalf("a refused request changed state:\n%s\n%s", before, after)
	}
	// And the node route takes only a node's service account.
	for _, tok := range []string{"user", "admin", "gh-main", "kc-agent"} {
		if rec := f.do("GET", "/v1/node/exec-profiles", tok, nil); rec.Code != http.StatusForbidden && rec.Code != http.StatusUnauthorized {
			t.Errorf("node exec-profiles as %s: %d %s", tok, rec.Code, rec.Body)
		}
	}
	// A service account that owns no server learns nothing (an empty list).
	for _, tok := range []string{"sa", "sa-host"} {
		if rec := f.do("GET", "/v1/node/exec-profiles", tok, nil); rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "deploy-web") {
			t.Errorf("node exec-profiles as %s: %d %s", tok, rec.Code, rec.Body)
		}
	}
	// Workload routes refuse every human, node and admin token.
	for _, tok := range []string{"user", "admin", "sa", "sa-node", "sa-host"} {
		for _, r := range []struct{ m, p string }{{"POST", "/v1/workload/enroll"}, {"GET", "/v1/workload/me"}, {"POST", "/v1/workload/ssh/sign"}} {
			if rec := f.do(r.m, r.p, tok, enrollReq("x-wl")); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
				t.Errorf("%s as %s: %d %s", r.p, tok, rec.Code, rec.Body)
			}
		}
	}
	// The human endpoints refuse a workload token.
	for _, tok := range []string{"gh-main", "kc-agent"} {
		for _, r := range []struct{ m, p string }{{"POST", "/v1/ssh/sign"}, {"POST", "/v1/devices"}, {"GET", "/v1/servers"}, {"GET", "/v1/audit/me"}} {
			if rec := f.do(r.m, r.p, tok, nil); rec.Code != http.StatusUnauthorized && rec.Code != http.StatusForbidden {
				t.Errorf("%s as %s: %d", r.p, tok, rec.Code)
			}
		}
	}
	if list, _ := f.store.ListWorkloads(context.Background(), registry.WorkloadFilter{}); len(list) != 1 {
		t.Fatalf("workloads: %d", len(list))
	}
}

func (f *wlFx) workloadSnapshot() string {
	ctx := context.Background()
	ws, _ := f.store.ListWorkloads(ctx, registry.WorkloadFilter{})
	as, _ := f.store.ListWorkloadAccess(ctx, registry.WorkloadAccessFilter{})
	ps, _ := f.store.ListExecProfiles(ctx)
	var b strings.Builder
	for _, w := range ws {
		b.WriteString(w.Name + "/" + string(w.Status) + "/" + w.Subject + ";")
	}
	for _, a := range as {
		b.WriteString(a.Name + "/" + string(a.Status) + "/" + a.ApprovedDigest + ";")
	}
	b.WriteString(string(rune('0' + len(ps))))
	return b.String()
}

// A workload cannot see another workload through me, nor sign its entry, and
// cross-use of tokens between two workloads yields nothing.
func TestWorkloadsAreIsolatedFromEachOther(t *testing.T) {
	f := newWLFx(t)
	f.activeWorkload()
	f.wlTok.ids["gh-b"] = f.ghToken("repo:evgcorp/b:ref:refs/heads/main", wlWorkflowRef)
	b := f.enroll("gh-b", enrollReq("b-deploy", stgAccess("mine")))
	if len(b.Access) != 1 || b.Access[0].Name != "mine" {
		t.Fatalf("b sees %+v", b.Access)
	}
	req, _ := f.signReq("stg", "web-stg-1") // entry of the other workload
	rec := f.do("POST", "/v1/workload/ssh/sign", "gh-b", req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("b used a's entry: %d %s", rec.Code, rec.Body)
	}
	if rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", func() api.WorkloadSignRequest { r, _ := f.signReq("mine", "web-stg-1"); return r }()); rec.Code != http.StatusNotFound {
		t.Fatalf("a used b's entry: %d %s", rec.Code, rec.Body)
	}
}

// Removing a server from a group, or a tag from a server, revokes the live
// certificates of workloads whose entries reached the server through it.
func TestWorkloadCertsRevokedWhenServerLeavesGroupOrTag(t *testing.T) {
	f := newWLFx(t)
	grp := decode[api.ServerGroupResponse](t, f.must(http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "web", ServerIDs: []string{f.stg.ID, f.stg2.ID}}))
	f.must(http.StatusOK, "PUT", "/v1/admin/servers/"+f.stg.ID+"/tags", "admin", api.ServerTagsRequest{Tags: []string{"blue"}})
	wl := f.enroll("gh-main", enrollReq("web-deploy",
		api.WorkloadAccessRequest{Name: "grp", ServerGroup: grp.Name, Account: "deploy"},
		api.WorkloadAccessRequest{Name: "tag", Tag: "blue", Account: "deploy"}))
	for _, n := range []string{"grp", "tag"} {
		f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+f.accessOf(wl, n).ID+"/approve", "admin",
			api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(wl.ID), n).Digest})
	}
	issue := func(access, server string) uint64 {
		t.Helper()
		req, _ := f.signReq(access, server)
		resp := decode[api.WorkloadSignResponse](t, f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req))
		return parseCert(t, resp.Certificate).Serial
	}
	gs, ts := issue("grp", "web-stg-2"), issue("tag", "web-stg-1")
	if len(f.revokedSerials()) != 0 {
		t.Fatalf("revoked early: %v", f.revokedSerials())
	}
	f.must(http.StatusOK, "DELETE", "/v1/admin/server-groups/"+grp.ID+"/members/"+f.stg2.ID, "admin", nil)
	if r := f.revokedSerials(); !slices.Contains(r, gs) || slices.Contains(r, ts) {
		t.Fatalf("after leaving the group: revoked %v (group cert %d, tag cert %d)", r, gs, ts)
	}
	f.must(http.StatusOK, "PUT", "/v1/admin/servers/"+f.stg.ID+"/tags", "admin", api.ServerTagsRequest{Tags: []string{}})
	if r := f.revokedSerials(); !slices.Contains(r, ts) {
		t.Fatalf("after losing the tag: revoked %v", r)
	}
	// And the entries stop covering it.
	req, _ := f.signReq("grp", "web-stg-2")
	if rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req); rec.Code != http.StatusForbidden {
		t.Fatalf("sign after leaving: %d %s", rec.Code, rec.Body)
	}
}

func TestWorkloadAdminRevokeSuspendAndDeleteRevokeCerts(t *testing.T) {
	f := newWLFx(t)
	wl := f.activeWorkload()
	req, _ := f.signReq("stg", "web-stg-1")
	c1 := parseCert(t, decode[api.WorkloadSignResponse](t, f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req)).Certificate).Serial
	// no recent login needed for the closing operations
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = 1
	got := decode[map[string]any](t, f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/suspend", "admin", nil))
	if got["revoked_certs"].(float64) != 1 || !slices.Contains(f.revokedSerials(), c1) {
		t.Fatalf("suspend: %v revoked %v", got, f.revokedSerials())
	}
	// resume needs the recent login, and the workload is still within its review period
	f.must(http.StatusUnauthorized, "POST", "/v1/admin/workloads/"+wl.ID+"/resume", "admin", nil)
	f.relogin("admin")
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/resume", "admin", nil)
	req, _ = f.signReq("stg", "web-stg-1")
	c2 := parseCert(t, decode[api.WorkloadSignResponse](t, f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req)).Certificate).Serial
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = 1
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/revoke-certs", "admin", nil)
	if !slices.Contains(f.revokedSerials(), c2) {
		t.Fatal("revoke-certs did not revoke")
	}
	f.must(http.StatusOK, "DELETE", "/v1/admin/workloads/"+wl.ID+"/access/"+f.accessOf(f.adminWorkload(wl.ID), "stg").ID, "admin", nil)
	req, _ = f.signReq("stg", "web-stg-1")
	if rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req); rec.Code != http.StatusForbidden {
		t.Fatalf("sign after revoking the entry: %d %s", rec.Code, rec.Body)
	}
}

// Changing what a workload is bound to (rebinding) sends it back to pending,
// revokes its certificates and re-opens its approved entries: the old votes
// were for another identity.
func TestWorkloadRebindingReopensEverything(t *testing.T) {
	f := newWLFx(t)
	wl := f.activeWorkload()
	req, _ := f.signReq("stg", "web-stg-1")
	c := parseCert(t, decode[api.WorkloadSignResponse](t, f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req)).Certificate).Serial
	put := api.WorkloadCreateRequest{Name: wl.Name, Kind: wl.Kind, Owner: "kien", Issuer: "github", Subject: "repo:evgcorp/app:ref:refs/heads/release", Claims: wl.Claims}
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = 1
	f.must(http.StatusUnauthorized, "PUT", "/v1/admin/workloads/"+wl.ID, "admin", put) // identity change needs a recent login
	f.relogin("admin")
	f.must(http.StatusOK, "PUT", "/v1/admin/workloads/"+wl.ID, "admin", put)
	got := f.adminWorkload(wl.ID)
	if got.Status != "pending" || f.accessOf(got, "stg").Status != "pending" || !slices.Contains(f.revokedSerials(), c) {
		t.Fatalf("after rebinding: %s %s revoked %v", got.Status, f.accessOf(got, "stg").Status, f.revokedSerials())
	}
	// name and kind cannot change
	put.Name = "other-name"
	f.must(http.StatusBadRequest, "PUT", "/v1/admin/workloads/"+wl.ID, "admin", put)
	// the old token no longer matches
	req, _ = f.signReq("stg", "web-stg-1")
	if rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req); rec.Code == http.StatusOK {
		t.Fatal("old identity still signs")
	}
}

func TestExecProfileValidation(t *testing.T) {
	f := newWLFx(t)
	post := func(name string, body api.ExecProfileRequest) *httpRec {
		rec := f.do("POST", "/v1/admin/exec-profiles/"+name+"/versions", "admin", body)
		return &httpRec{rec.Code, rec.Body.String()}
	}
	en := map[string]api.ExecParam{"svc": {Enum: []string{"web", "api"}}}
	bad := map[string]api.ExecProfileRequest{
		"relative argv0":   {Argv: []string{"deploy", "{svc}"}, Params: en, MaxRuntime: 60},
		"param as argv0":   {Argv: []string{"{svc}"}, Params: en, MaxRuntime: 60},
		"undeclared param": {Argv: []string{"/bin/x", "{nope}"}, Params: en, MaxRuntime: 60},
		"unused param":     {Argv: []string{"/bin/x"}, Params: en, MaxRuntime: 60},
		"twice":            {Argv: []string{"/bin/x", "{svc}", "{svc}"}, Params: en, MaxRuntime: 60},
		"embedded":         {Argv: []string{"/bin/x", "--s={svc}"}, Params: en, MaxRuntime: 60},
		"enum with space":  {Argv: []string{"/bin/x", "{svc}"}, Params: map[string]api.ExecParam{"svc": {Enum: []string{"a b"}}}, MaxRuntime: 60},
		"enum with ;":      {Argv: []string{"/bin/x", "{svc}"}, Params: map[string]api.ExecParam{"svc": {Enum: []string{"a;rm"}}}, MaxRuntime: 60},
		"both constraints": {Argv: []string{"/bin/x", "{svc}"}, Params: map[string]api.ExecParam{"svc": {Enum: []string{"a"}, Regex: "a"}}, MaxRuntime: 60},
		"no constraint":    {Argv: []string{"/bin/x", "{svc}"}, Params: map[string]api.ExecParam{"svc": {}}, MaxRuntime: 60},
		"bad regex":        {Argv: []string{"/bin/x", "{svc}"}, Params: map[string]api.ExecParam{"svc": {Regex: "("}}, MaxRuntime: 60},
		"shell with param": {Params: en, MaxRuntime: 60},
		"no runtime":       {Argv: []string{"/bin/x"}},
		"long runtime":     {Argv: []string{"/bin/x"}, MaxRuntime: 7200},
	}
	for name, body := range bad {
		if r := post("p-"+strings.ReplaceAll(name, " ", "-"), body); r.code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, r.code, r.body)
		}
	}
	if r := post("Bad_Name", api.ExecProfileRequest{Argv: []string{"/bin/x"}, MaxRuntime: 60}); r.code != http.StatusBadRequest {
		t.Errorf("bad name: %d", r.code)
	}
	// versions are immutable and increase; a broad regex is flagged, a shell profile too
	r := post("deploy-web", api.ExecProfileRequest{Argv: []string{"/usr/local/bin/deploy", "{service}"},
		Params: map[string]api.ExecParam{"service": {Regex: ".*"}}, MaxRuntime: 60})
	if r.code != http.StatusOK || !strings.Contains(r.body, `"version":2`) || !strings.Contains(r.body, "broad_regex:service") {
		t.Fatalf("version 2: %d %s", r.code, r.body)
	}
	r = post("shellish", api.ExecProfileRequest{MaxRuntime: 60, PTY: true})
	if r.code != http.StatusOK || !strings.Contains(r.body, "shell_profile") {
		t.Fatalf("shell profile: %d %s", r.code, r.body)
	}
	list := decode[struct {
		Profiles []api.ExecProfileResponse `json:"profiles"`
	}](t, f.must(http.StatusOK, "GET", "/v1/admin/exec-profiles", "admin", nil))
	for _, p := range list.Profiles {
		if p.Name == "deploy-web" && p.Version != 2 {
			t.Errorf("list shows version %d, want the latest", p.Version)
		}
	}
	f.must(http.StatusNotFound, "GET", "/v1/admin/exec-profiles/none", "admin", nil)
	if len(f.auditActions(api.ActionExecProfileCreate)) != 2 {
		t.Error("profile creation not audited")
	}
}

type httpRec struct {
	code int
	body string
}

// The node learns only the profile versions pinned by approved, live entries
// on its own servers.
func TestNodeExecProfilesAreScopedToItsServers(t *testing.T) {
	f := newWLFx(t)
	f.must(http.StatusOK, "POST", "/v1/admin/exec-profiles/other/versions", "admin", api.ExecProfileRequest{Argv: []string{"/bin/true"}, MaxRuntime: 30})
	pend := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	get := func() []api.ExecProfileResponse {
		return decode[api.NodeExecProfilesResponse](t, f.must(http.StatusOK, "GET", "/v1/node/exec-profiles", "sa-node", nil)).Profiles
	}
	if len(get()) != 0 {
		t.Fatalf("a pending entry leaked its profile: %+v", get())
	}
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+pend.ID+"/access/"+pend.Access[0].ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(pend.ID), "stg").Digest})
	got := get()
	if len(got) != 1 || got[0].Name != "deploy-web" || got[0].Version != 1 || len(got[0].Warnings) != 0 {
		t.Fatalf("node profiles: %+v", got)
	}
	// An entry on another node's server (stg2) is not shown to this node.
	rq := stgAccess("dev")
	rq.Server, rq.Profile, rq.TTLSeconds = "web-stg-2", "other", 60
	w2 := f.enroll("gh-main", enrollReq("web-deploy", rq))
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+w2.ID+"/access/"+f.accessOf(w2, "dev").ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(w2.ID), "dev").Digest})
	if got := get(); len(got) != 1 || got[0].Name != "deploy-web" {
		t.Fatalf("a profile of someone else's server leaked: %+v", got)
	}
}

// With keycloak.admin_api on, the owner an admin writes (or that a workload
// claimed) must be a real user: checked on create, update and approve.
func TestWorkloadOwnerMustExistWhenDirectoryIsOn(t *testing.T) {
	f := newReauthFixture(t)
	create := api.WorkloadCreateRequest{Name: "wl-ghost", Kind: "ci", Owner: "ghost", Issuer: "github", Subject: "repo:evgcorp/ghost:ref:refs/heads/main"}
	if rec := do(t, f.h, "POST", "/v1/admin/workloads", "admin", create); rec.Code == http.StatusOK {
		t.Fatalf("unknown owner accepted on create: %s", rec.Body)
	}
	// An entry of a workload whose claimed owner is unknown cannot be approved.
	app := f.wlEntry["app"]
	w := f.wl["app"]
	w.Owner = "ghost"
	if _, _, err := f.store.UpdateWorkload(context.Background(), w, f.now); err != nil {
		t.Fatal(err)
	}
	digest := policy.ApprovedDigest(w, app, f.wlProf)
	rec := do(t, f.h, "POST", "/v1/admin/workloads/"+w.ID+"/access/"+app.ID+"/approve", "admin", api.WorkloadApproveRequest{Digest: digest})
	if rec.Code == http.StatusOK {
		t.Fatalf("approved an entry of a workload with an unknown owner: %s", rec.Body)
	}
	if got, _ := f.store.GetWorkload(context.Background(), w.ID); got.Status != registry.WorkloadPending {
		t.Fatalf("status %s", got.Status)
	}
}
