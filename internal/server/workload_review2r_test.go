package server

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Regression tests for the GĐ 2r review findings (M3, M4, L2, L3, L4, L6).

// M3: a token with the SAME sub but another workflow than the one pinned on
// the record neither enrolls into it nor reads it.
func TestWorkloadEnrollAndMeRefuseOtherPinnedClaims(t *testing.T) {
	f := newWLFx(t)
	f.must(http.StatusOK, "POST", "/v1/workload/enroll", "gh-main", enrollReq("web-deploy", stgAccess("stg")))
	f.wlTok.ids["gh-other-wf"] = f.ghToken(wlSubject, "evgcorp/app/.github/workflows/other.yml@refs/heads/main")
	rec := f.do("POST", "/v1/workload/enroll", "gh-other-wf", enrollReq("web-deploy", stgAccess("extra")))
	if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadIdentityMismatch {
		t.Fatalf("enroll with another workflow: %d %s", rec.Code, rec.Body)
	}
	rec = f.do("GET", "/v1/workload/me", "gh-other-wf", nil)
	if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadIdentityMismatch {
		t.Fatalf("me with another workflow: %d %s", rec.Code, rec.Body)
	}
	wl := f.adminWorkload(f.workloadID("web-deploy"))
	if len(wl.Access) != 1 {
		t.Fatalf("the refused enroll left an entry: %+v", wl.Access)
	}
	// The pinned claims of the token that creates an entry are in the audit trail.
	ev := f.auditActions(api.ActionWorkloadAccessCreate)
	if len(ev) != 1 || ev[0].Detail["claims"] == nil {
		t.Fatalf("access.create audit without the token claims: %+v", ev)
	}
}

func (f *wlFx) workloadID(name string) string {
	f.t.Helper()
	list, err := f.store.ListWorkloads(f.t.Context(), registry.WorkloadFilter{})
	if err != nil {
		f.t.Fatal(err)
	}
	for _, w := range list {
		if w.Name == name {
			return w.ID
		}
	}
	f.t.Fatalf("no workload %s", name)
	return ""
}

// M4: every refusal that depends on the inventory looks the same to the
// workload, and repeated refusals are rate limited on their own.
func TestWorkloadEnrollRefusalsAreGenericAndLimited(t *testing.T) {
	f := newWLFx(t)
	cases := map[string]api.WorkloadAccessRequest{
		"no such server":  {Name: "a", Server: "nope-1", Account: "deploy", Profile: "deploy-web"},
		"no account":      {Name: "b", Server: "web-stg-2", Account: "ops", Profile: "deploy-web"},
		"no such group":   {Name: "c", ServerGroup: "nogroup", Account: "deploy", Profile: "deploy-web"},
		"no such profile": {Name: "d", Server: "web-stg-1", Account: "deploy", Profile: "nope"},
		"prod shell":      {Name: "e", Server: "web-prod-1", Account: "deploy"},
	}
	for name, rq := range cases {
		g := newWLFx(t)
		rec := g.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("w", rq))
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeAccessRequestInvalid {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
		for _, leak := range []string{"nope-1", "web-stg-2", "web-prod-1", "nogroup"} {
			if strings.Contains(rec.Body.String(), leak) {
				t.Errorf("%s: the answer names %q: %s", name, leak, rec.Body)
			}
		}
	}
	// A pending workload's own view lists no servers and no classification;
	// an approved entry shows its servers.
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	if a := f.accessOf(wl, "stg"); len(a.Servers) != 0 {
		t.Fatalf("pending entry shows servers to the workload: %+v", a)
	}
	if rec := f.approve("admin", wl.ID, "stg", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	me := decode[api.WorkloadResponse](t, f.must(http.StatusOK, "GET", "/v1/workload/me", "gh-main", nil))
	if a := f.accessOf(me, "stg"); len(a.Servers) != 1 || a.Servers[0].Name != "web-stg-1" {
		t.Fatalf("approved entry hides its server: %+v", a)
	}
	// The failure limit (default 5 per minute per workload).
	lim := newWLFx(t)
	bad := enrollReq("w", cases["no such server"])
	var last *httptest.ResponseRecorder
	for i := 0; i < 8; i++ {
		last = lim.do("POST", "/v1/workload/enroll", "gh-main", bad)
	}
	if last.Code != http.StatusTooManyRequests {
		t.Fatalf("8th failed enroll: %d %s", last.Code, last.Body)
	}
}

// L2: a pinned claim with a bidi or zero-width character is refused, not cleaned.
func TestWorkloadEnrollRefusesInvisibleCharactersInPinnedClaims(t *testing.T) {
	f := newWLFx(t)
	for name, v := range map[string]string{"bidi": "evgcorp/app/.github/workflows/d.yml‮@refs/heads/main", "zero width": "evgcorp/app/.github/workflows/d​.yml@refs/heads/main", "control": "a\x07b"} {
		f.wlTok.ids["gh-evil"] = f.ghToken("repo:evgcorp/evil:ref:refs/heads/main", v)
		rec := f.do("POST", "/v1/workload/enroll", "gh-evil", enrollReq("evil", stgAccess("stg")))
		if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadIdentityMismatch {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	list, _ := f.store.ListWorkloads(f.t.Context(), registry.WorkloadFilter{})
	if len(list) != 0 {
		t.Fatalf("a workload was created: %d", len(list))
	}
}

// L4: a workload that was pending (rebound) when it was suspended cannot be
// resumed to active without an approval.
func TestResumeRefusesWorkloadSuspendedWhilePending(t *testing.T) {
	f := newWLFx(t)
	wl := f.activeWorkload()
	// Rebound: another workflow is pinned, so the workload goes pending.
	req := api.WorkloadCreateRequest{Name: wl.Name, Kind: wl.Kind, Description: wl.Description, Owner: wl.Owner, Issuer: wl.Issuer, Subject: wl.Subject,
		Claims: map[string]string{"job_workflow_ref": "evgcorp/app/.github/workflows/new.yml@refs/heads/main"}}
	f.must(http.StatusOK, "PUT", "/v1/admin/workloads/"+wl.ID, "admin", req)
	if got := f.adminWorkload(wl.ID); got.Status != "pending" {
		t.Fatalf("status after rebind: %s", got.Status)
	}
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/suspend", "admin", nil)
	rec := f.do("POST", "/v1/admin/workloads/"+wl.ID+"/resume", "admin", nil)
	if rec.Code != http.StatusConflict {
		t.Fatalf("resume of a workload suspended while pending: %d %s", rec.Code, rec.Body)
	}
	if got := f.adminWorkload(wl.ID); got.Status != "suspended" {
		t.Fatalf("status: %s", got.Status)
	}
}

// L6: the pending-entries limit holds across requests.
func TestWorkloadEnrollPendingEntryLimit(t *testing.T) {
	f := newWLFx(t)
	for batch := 0; batch < 2; batch++ {
		var reqs []api.WorkloadAccessRequest
		for i := 0; i < maxPendingAccessPerWorkload/2; i++ {
			reqs = append(reqs, stgAccess(fmt.Sprintf("e%d-%d", batch, i)))
		}
		f.must(http.StatusOK, "POST", "/v1/workload/enroll", "gh-main", enrollReq("w", reqs...))
	}
	rec := f.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("w", api.WorkloadAccessRequest{Name: "zz", Server: "web-stg-1", Account: "deploy", Profile: "deploy-web", TTLSeconds: 60}))
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec) != api.ErrCodeWorkloadTooManyPending {
		t.Fatalf("21st pending entry: %d %s", rec.Code, rec.Body)
	}
}

// L3: a user whose username starts with "wl-" gets no certificate (the KeyID
// would read like a workload's).
func TestSignRefusesUsernameWithWorkloadPrefix(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.Tokens.(fakeTokens)["wl"] = &authn.Identity{Subject: "u9", PreferredUsername: "wl-deploy-bot", AuthorizedParty: "sshtrust-client"}
	dev, id := f.enrollActive(t, "wl", registry.KeySoftware)
	rec := f.sign(t, "wl", dev, id, nil)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("sign for wl-deploy-bot: %d %s", rec.Code, rec.Body)
	}
	if !strings.Contains(rec.Body.String(), "wl-") {
		t.Fatalf("message: %s", rec.Body)
	}
}
