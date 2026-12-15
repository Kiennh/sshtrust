package server

import (
	"context"
	"net/http"
	"strconv"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// W5-M2: while the workload or the entry is not approved (pending, suspended,
// entry pending) the answer of sign is the same whether the requested server
// exists and is covered, exists and is outside the entry, or does not exist.
func TestWorkloadSignDoesNotRevealServerNamesBeforeApproval(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg"), stgAccess("second")))
	answer := func(access, srv string) string {
		req, _ := f.signReq(access, srv)
		rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req)
		return strconv.Itoa(rec.Code) + " " + errCode(t, rec)
	}
	check := func(phase, access, want string) {
		t.Helper()
		got := answer(access, "web-stg-1")
		if got != want {
			t.Fatalf("%s: covered server answered %q, want %q", phase, got, want)
		}
		for _, srv := range []string{"web-stg-2", "web-prod-1", "no-such-server"} {
			if a := answer(access, srv); a != got {
				t.Errorf("%s: server %s answered %q but the covered one %q (server name oracle)", phase, srv, a, got)
			}
		}
	}
	check("pending workload", "stg", "403 "+api.ErrCodeWorkloadNotActive)
	if rec := f.approve("admin", wl.ID, "stg", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	check("entry still pending", "second", "403 "+api.ErrCodeWorkloadAccessNotApproved)
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/suspend", "admin", nil)
	check("suspended workload", "stg", "403 "+api.ErrCodeWorkloadNotActive)
}

// failSecondCreate makes the second CreateWorkloadAccessLimited fail, as when
// the per-workload cap is reached by a concurrent enroll.
type failSecondCreate struct {
	*registry.MemoryStore
	calls int
}

func (h *failSecondCreate) CreateWorkloadAccessLimited(ctx context.Context, a *registry.WorkloadAccess, max int) error {
	h.calls++
	if h.calls == 2 {
		return registry.ErrTooManyPending
	}
	return h.MemoryStore.CreateWorkloadAccessLimited(ctx, a, max)
}

// L-a: entries created before a later one failed are audited anyway.
func TestWorkloadEnrollAuditsEntriesCreatedBeforeAFailure(t *testing.T) {
	f := newWLFx(t)
	f.srv.Store = &failSecondCreate{MemoryStore: f.store}
	rec := f.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("web-deploy", stgAccess("one"), stgAccess("two")))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("want 429, got %d %s", rec.Code, rec.Body)
	}
	if n := len(f.auditActions(api.ActionWorkloadAccessCreate)); n != 1 {
		t.Fatalf("%d access.create events, want 1 for the entry that was created", n)
	}
}

// L-b: a sub with bidi/zero-width characters that passes a verifier is still
// refused at enrollment, and nothing is created.
func TestWorkloadEnrollRefusesInvisibleCharactersInSub(t *testing.T) {
	f := newWLFx(t)
	f.wlTok.ids["gh-bidi"] = f.ghToken("repo:evgcorp/app‮:ref:refs/heads/main", wlWorkflowRef)
	rec := f.do("POST", "/v1/workload/enroll", "gh-bidi", enrollReq("bidi-wl"))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if list, _ := f.store.ListWorkloads(context.Background(), registry.WorkloadFilter{}); len(list) != 0 {
		t.Fatalf("created %d workloads", len(list))
	}
}

// W5-M3: a profile with a terminal can be interactive, so a sensitive entry
// (prod) may not use it; a non-sensitive entry still may.
func TestWorkloadEnrollRefusesPTYProfileOnSensitiveEntry(t *testing.T) {
	f := newWLFx(t)
	f.must(http.StatusOK, "POST", "/v1/admin/exec-profiles/deploy-tty/versions", "admin",
		api.ExecProfileRequest{Argv: []string{"/usr/local/bin/deploy"}, MaxRuntime: 60, PTY: true})
	rec := f.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("w-prod",
		api.WorkloadAccessRequest{Name: "p", Server: "web-prod-1", Account: "deploy", Profile: "deploy-tty"}))
	if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeAccessRequestInvalid {
		t.Fatalf("sensitive pty entry: %d %s", rec.Code, rec.Body)
	}
	f2 := newWLFx(t)
	f2.must(http.StatusOK, "POST", "/v1/admin/exec-profiles/deploy-tty/versions", "admin",
		api.ExecProfileRequest{Argv: []string{"/usr/local/bin/deploy"}, MaxRuntime: 60, PTY: true})
	f2.must(http.StatusOK, "POST", "/v1/workload/enroll", "gh-main", enrollReq("w-stg",
		api.WorkloadAccessRequest{Name: "s", Server: "web-stg-1", Account: "deploy", Profile: "deploy-tty"}))
}
