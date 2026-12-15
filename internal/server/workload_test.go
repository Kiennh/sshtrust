package server

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// ---- enroll ----

func TestWorkloadEnrollCreatesPendingAndIssuesNothing(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	if wl.Status != "pending" || wl.Origin != "self" || wl.Issuer != "github" || wl.Subject != wlSubject || wl.PendingAccess != 1 {
		t.Fatalf("workload: %+v", wl)
	}
	if wl.Claims["job_workflow_ref"] != wlWorkflowRef {
		t.Errorf("the workflow was not pinned from the verified token: %v", wl.Claims)
	}
	if wl.SeenClaims["repository"] != "evgcorp/app" || wl.SeenClaims["run_id"] != "4242" {
		t.Errorf("seen claims: %v", wl.SeenClaims)
	}
	a := f.accessOf(wl, "stg")
	if a.Status != "pending" || a.Sensitive || a.RequestedBy != "workload" || a.Digest != "" || len(a.Approvals) != 0 || a.ApprovedDigest != "" {
		t.Fatalf("entry as the workload sees it: %+v", a)
	}
	// Nothing can be signed before an administrator decides.
	req, _ := f.signReq("stg", "web-stg-1")
	rec := f.must(http.StatusForbidden, "POST", "/v1/workload/ssh/sign", "gh-main", req)
	if errCode(t, rec) != api.ErrCodeWorkloadNotActive {
		t.Fatalf("sign of a pending workload: %s", rec.Body)
	}
	// Repeating the same request is idempotent.
	again := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	if again.ID != wl.ID || len(again.Access) != 1 {
		t.Fatalf("repeat: %+v", again)
	}
	// The same name with other content is a conflict.
	diff := stgAccess("stg")
	diff.TTLSeconds = 600
	f.must(http.StatusConflict, "POST", "/v1/workload/enroll", "gh-main", enrollReq("web-deploy", diff))
	// A workload token can read itself, and only itself.
	me := decode[api.WorkloadResponse](t, f.must(http.StatusOK, "GET", "/v1/workload/me", "gh-main", nil))
	if me.ID != wl.ID {
		t.Fatalf("me: %+v", me)
	}
	f.must(http.StatusNotFound, "GET", "/v1/workload/me", "kc-agent", nil)
	if got := f.auditActions(api.ActionWorkloadEnroll); len(got) != 2 {
		t.Fatalf("enroll audit events: %d", len(got))
	}
	if len(f.auditActions(api.ActionCertIssue)) != 0 {
		t.Fatal("a certificate was issued by enrolling")
	}
}

// The CA computes sensitivity from the servers, the account and the patterns;
// whatever the client sends about it is ignored (mục 10: client gửi sensitive:false cho prod).
func TestWorkloadEnrollComputesSensitiveIgnoringTheClient(t *testing.T) {
	f := newWLFx(t)
	body := map[string]any{"name": "web-deploy", "kind": "ci", "requests": []map[string]any{
		{"name": "prod", "server": "web-prod-1", "account": "deploy", "profile": "deploy-web", "ttl_seconds": 300,
			"sensitive": false, "approved": true, "status": "approved", "requested_by": "admin"},
		{"name": "root-stg", "server": "web-stg-1", "account": "ops", "profile": "deploy-web", "sensitive": false}, // pattern *:ops
	}}
	wl := f.enroll("gh-main", body)
	// The workload itself must not learn the classification of a pending entry (M4).
	for _, n := range []string{"prod", "root-stg"} {
		if a := f.accessOf(wl, n); a.Sensitive || len(a.SensitiveReasons) != 0 || len(a.Servers) != 0 {
			t.Fatalf("pending entry %s leaks the inventory to the workload: %+v", n, a)
		}
	}
	wl = f.adminWorkload(wl.ID)
	for _, n := range []string{"prod", "root-stg"} {
		a := f.accessOf(wl, n)
		if !a.Sensitive || a.Status != "pending" || a.RequestedBy != "workload" || a.RequiredApprovals != 1 || len(a.SensitiveReasons) == 0 {
			t.Fatalf("entry %s: %+v", n, a)
		}
	}
	// A sensitive entry that could never be approved is refused up front:
	// a free shell on prod, a group, a tag, a too long TTL.
	for name, rq := range map[string]api.WorkloadAccessRequest{
		"shell": {Name: "p", Server: "web-prod-1", Account: "deploy"},
	} {
		f2 := newWLFx(t)
		rec := f2.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("w", rq))
		// M4: the workload gets the generic code, never the reason.
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeAccessRequestInvalid {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// root on prod with a fixed profile is sensitive but approvable: accepted as pending.
	f6 := newWLFx(t)
	f6.must(http.StatusOK, "POST", "/v1/workload/enroll", "gh-main", enrollReq("w", api.WorkloadAccessRequest{Name: "p", Server: "web-prod-1", Account: "root", Profile: "deploy-web"}))
	// Group and tag targets covering prod are sensitive and refused.
	f3 := newWLFx(t)
	grp := decode[api.ServerGroupResponse](t, f3.must(http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "mixed", ServerIDs: []string{f3.stg2.ID, f3.prod.ID}}))
	rec := f3.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("w", api.WorkloadAccessRequest{Name: "g", ServerGroup: grp.Name, Account: "deploy", Profile: "deploy-web"}))
	if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeAccessRequestInvalid {
		t.Fatalf("sensitive group entry: %d %s", rec.Code, rec.Body)
	}
	// A sensitive entry needs the workflow pinned: a token without it cannot ask.
	f4 := newWLFx(t)
	f4.wlTok.ids["gh-nopin"] = f4.ghToken("repo:evgcorp/other:ref:refs/heads/main", "")
	delete(f4.wlTok.ids["gh-nopin"].Claims, "job_workflow_ref")
	rec = f4.do("POST", "/v1/workload/enroll", "gh-nopin", enrollReq("w2", api.WorkloadAccessRequest{Name: "p", Server: "web-prod-1", Account: "deploy", Profile: "deploy-web"}))
	if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeAccessRequestInvalid {
		t.Fatalf("sensitive entry without a workflow pin: %d %s", rec.Code, rec.Body)
	}
	// A shell profile (no argv) does not satisfy "fixed profile" either.
	f5 := newWLFx(t)
	f5.must(http.StatusOK, "POST", "/v1/admin/exec-profiles/shellish/versions", "admin", api.ExecProfileRequest{MaxRuntime: 60, PTY: true})
	rec = f5.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("w", api.WorkloadAccessRequest{Name: "p", Server: "web-prod-1", Account: "deploy", Profile: "shellish"}))
	if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeAccessRequestInvalid {
		t.Fatalf("sensitive entry with a shell profile: %d %s", rec.Code, rec.Body)
	}
}

func TestWorkloadEnrollSanitizesWhatTheWorkloadSays(t *testing.T) {
	f := newWLFx(t)
	f.wlTok.ids["gh-evil"] = f.ghToken("repo:evgcorp/evil:ref:refs/heads/main", wlWorkflowRef)
	f.wlTok.ids["gh-evil"].Claims["ref"] = "refs/heads/x‮\ngnirts\x00<script>"
	f.wlTok.ids["gh-evil"].Claims["actor"] = strings.Repeat("a", 5000)
	rq := stgAccess("stg")
	rq.Reason = "please‮ approve\r\n<img src=x onerror=alert(1)>" + strings.Repeat("z", 2000)
	body := enrollReq("evil-wl", rq)
	body.Description = "**bold** [link](http://x) ‮dcba\x07" + strings.Repeat("d", 4000)
	wl := f.enroll("gh-evil", body)
	for _, v := range []string{wl.Description, wl.SeenClaims["ref"], wl.SeenClaims["actor"], f.accessOf(wl, "stg").Reason} {
		if strings.ContainsAny(v, "‮\n\r\x00\x07") {
			t.Errorf("unsafe characters survived: %q", v)
		}
	}
	if n := len([]rune(wl.Description)); n != 1000 {
		t.Errorf("description %d runes", n)
	}
	if n := len([]rune(f.accessOf(wl, "stg").Reason)); n != 500 {
		t.Errorf("reason %d runes", n)
	}
	if n := len([]rune(wl.SeenClaims["actor"])); n != policyMaxSeen {
		t.Errorf("seen claim %d runes", n)
	}
	if !strings.Contains(wl.SeenClaims["ref"], "<script>") {
		t.Errorf("markup is kept (shown escaped, never interpreted): %q", wl.SeenClaims["ref"])
	}
	// The audit trail holds only the cleaned values.
	for _, e := range f.auditActions(api.ActionWorkloadEnroll) {
		if s := fmt.Sprint(e.Detail); strings.ContainsAny(s, "‮\x00\x07") {
			t.Errorf("audit detail not sanitized: %q", s)
		}
	}
	// Identifiers are not cleaned, they are refused.
	for _, bad := range []api.WorkloadEnrollRequest{
		{Name: "Bad Name", Kind: "ci"}, {Name: "ok", Kind: "root"}, {Name: "ok", Kind: "ci", Owner: "Mallory<script>"},
	} {
		f.must(http.StatusBadRequest, "POST", "/v1/workload/enroll", "kc-agent", bad)
	}
}

const policyMaxSeen = 200

func TestWorkloadTokenRefusalsCreateNothing(t *testing.T) {
	f := newWLFx(t)
	f.wlTok.errs["claim"] = fmt.Errorf("%w: repository_owner", authn.ErrClaimRequired)
	f.wlTok.errs["subject"] = fmt.Errorf("%w: github pull_request", authn.ErrSubjectForbidden)
	f.wlTok.errs["old"] = authn.ErrTokenTooOld
	f.wlTok.errs["down"] = authn.ErrIssuerUnavailable
	f.wlTok.errs["human"] = authn.ErrNotServiceAccount
	for tok, want := range map[string]struct {
		status int
		code   string
	}{
		"":        {http.StatusUnauthorized, api.ErrCodeTokenMissing},
		"unknown": {http.StatusUnauthorized, api.ErrCodeTokenInvalid},
		"claim":   {http.StatusForbidden, api.ErrCodeWorkloadClaimRequired},
		"subject": {http.StatusForbidden, api.ErrCodeWorkloadSubjectForbidden},
		"old":     {http.StatusUnauthorized, api.ErrCodeWorkloadTokenTooOld},
		"down":    {http.StatusServiceUnavailable, api.ErrCodeWorkloadIssuerUnavailable},
		"human":   {http.StatusForbidden, api.ErrCodeWorkloadClientReserved},
	} {
		for _, route := range []struct{ m, p string }{{"POST", "/v1/workload/enroll"}, {"GET", "/v1/workload/me"}, {"POST", "/v1/workload/ssh/sign"}} {
			var body any
			if route.m == "POST" {
				body = enrollReq("web-deploy", stgAccess("stg"))
			}
			rec := f.do(route.m, route.p, tok, body)
			if rec.Code != want.status || errCode(t, rec) != want.code {
				t.Errorf("%s as %q: %d %s (want %d %s)", route.p, tok, rec.Code, rec.Body, want.status, want.code)
			}
		}
	}
	if rec := f.do("POST", "/v1/workload/enroll", "claim", nil); !strings.Contains(rec.Body.String(), "repository_owner") {
		t.Errorf("the missing claim's name should be reported: %s", rec.Body)
	}
	if list, _ := f.store.ListWorkloads(context.Background(), registry.WorkloadFilter{}); len(list) != 0 {
		t.Fatalf("a refused token created %d workloads", len(list))
	}
	// A pull_request subject that does pass a verifier is still refused when registered.
	rec := f.do("POST", "/v1/workload/enroll", "gh-pr", enrollReq("pr-wl"))
	if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadSubjectForbidden {
		t.Fatalf("pull_request subject: %d %s", rec.Code, rec.Body)
	}
}

// A Keycloak workload must not be a node, host, admin or user client (K2).
func TestWorkloadKeycloakClientsThatAreReservedAreRefused(t *testing.T) {
	f := newWLFx(t)
	f.wlTok.ids["kc-host"] = f.kcToken("sshtrust-node-host", "sa-host")
	f.wlTok.ids["kc-cli"] = f.kcToken("sshtrust-client", "sa-cli")
	for _, tok := range []string{"kc-node", "kc-admin", "kc-host", "kc-cli"} {
		for _, route := range []struct{ m, p string }{{"POST", "/v1/workload/enroll"}, {"GET", "/v1/workload/me"}, {"POST", "/v1/workload/ssh/sign"}} {
			rec := f.do(route.m, route.p, tok, enrollReq("x-wl"))
			if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadClientReserved {
				t.Errorf("%s as %s: %d %s", route.p, tok, rec.Code, rec.Body)
			}
		}
	}
	if list, _ := f.store.ListWorkloads(context.Background(), registry.WorkloadFilter{}); len(list) != 0 {
		t.Fatalf("created %d workloads", len(list))
	}
	// A plain agent client enrolls, and is pinned to its client.
	wl := f.enroll("kc-agent", enrollReq("agent-one", stgAccess("stg")))
	if wl.Claims["azp"] != "agent-1" {
		t.Errorf("claims: %v", wl.Claims)
	}
	// If its client later becomes a node client, it can no longer sign or be approved.
	f.activeKeycloakAgentThenBecomeNode(wl)
}

func (f *wlFx) activeKeycloakAgentThenBecomeNode(wl api.WorkloadResponse) {
	t := f.t
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+f.accessOf(wl, "stg").ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(wl.ID), "stg").Digest})
	req, _ := f.signReq("stg", "web-stg-1")
	f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "kc-agent", req)
	// The server web-stg-2 is given the node client "agent-1".
	cur, _ := f.store.GetServer(context.Background(), f.stg2.ID)
	upd := *cur
	upd.NodeClient = "agent-1"
	if _, err := f.store.UpdateServer(context.Background(), &upd, f.now, func(_, _ *registry.Server) []string { return nil }); err != nil {
		t.Fatal(err)
	}
	req, _ = f.signReq("stg", "web-stg-1")
	rec := f.do("POST", "/v1/workload/ssh/sign", "kc-agent", req)
	if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadClientReserved {
		t.Fatalf("sign after the client became a node client: %d %s", rec.Code, rec.Body)
	}
}

func TestWorkloadMaxPendingAndPerWorkloadCap(t *testing.T) {
	f := newWLFx(t)
	f.srv.Workload.MaxPending = 1
	f.enroll("gh-main", enrollReq("web-deploy"))
	f.wlTok.ids["gh-b"] = f.ghToken("repo:evgcorp/b:ref:refs/heads/main", wlWorkflowRef)
	rec := f.do("POST", "/v1/workload/enroll", "gh-b", enrollReq("b-deploy"))
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec) != api.ErrCodeWorkloadTooManyPending {
		t.Fatalf("beyond max_pending: %d %s", rec.Code, rec.Body)
	}
	// An agent cannot bury administrators in requests either.
	f2 := newWLFx(t)
	for i := 0; i < 2; i++ {
		var rqs []api.WorkloadAccessRequest
		for j := 0; j < 10; j++ {
			rqs = append(rqs, stgAccess(fmt.Sprintf("e%d-%d", i, j)))
			rqs[j].TTLSeconds = 60 + 10*(i*10+j)
		}
		f2.must(http.StatusOK, "POST", "/v1/workload/enroll", "gh-main", enrollReq("web-deploy", rqs...))
	}
	extra := stgAccess("one-more")
	extra.TTLSeconds = 700
	rec = f2.do("POST", "/v1/workload/enroll", "gh-main", enrollReq("web-deploy", extra))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("21st pending entry: %d %s", rec.Code, rec.Body)
	}
}

// ---- approval ----

func TestWorkloadApprovalActivatesAndSignIssuesTheRestrictedCertificate(t *testing.T) {
	f := newWLFx(t)
	rq := stgAccess("stg")
	rq.SourceCIDRs = []string{"10.1.2.3/8", "192.0.2.0/24"}
	wl := f.enroll("gh-main", enrollReq("web-deploy", rq))
	// Without the recent login nothing happens (and nothing is decided).
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = f.now.Add(-time.Hour).Unix()
	a := f.accessOf(f.adminWorkload(wl.ID), "stg")
	rec := f.do("POST", "/v1/admin/workloads/"+wl.ID+"/access/"+a.ID+"/approve", "admin", api.WorkloadApproveRequest{Digest: a.Digest})
	if rec.Code != http.StatusUnauthorized || errCode(t, rec) != api.ErrCodeReauthRequired {
		t.Fatalf("approve with a stale login: %d %s", rec.Code, rec.Body)
	}
	f.relogin("admin")
	// A stale or wrong digest is refused, nothing recorded.
	rec = f.do("POST", "/v1/admin/workloads/"+wl.ID+"/access/"+a.ID+"/approve", "admin", api.WorkloadApproveRequest{Digest: strings.Repeat("0", 64)})
	if rec.Code != http.StatusConflict || errCode(t, rec) != api.ErrCodeApprovalDigestMismatch {
		t.Fatalf("wrong digest: %d %s", rec.Code, rec.Body)
	}
	rec = f.approve("admin", wl.ID, "stg", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	res := decode[api.WorkloadApproveResponse](t, rec)
	if !res.Approved || !res.WorkloadActivated || res.Votes != 1 || res.Required != 1 || res.SelfApproved || res.Access.Status != "approved" ||
		len(res.Access.Approvals) != 1 || res.Access.Approvals[0].AdminName != "admin" || res.Access.ApprovedDigest != a.Digest {
		t.Fatalf("approval: %+v", res)
	}
	got := f.adminWorkload(wl.ID)
	if got.Status != "active" || got.ReviewDue == nil || got.ReviewDue.Before(f.now.Add(89*24*time.Hour)) {
		t.Fatalf("workload after approval: %+v", got)
	}
	// The same administrator cannot vote twice on the same content.
	rec = f.do("POST", "/v1/admin/workloads/"+wl.ID+"/access/"+a.ID+"/approve", "admin", api.WorkloadApproveRequest{Digest: a.Digest})
	if rec.Code != http.StatusConflict {
		t.Fatalf("second approval of a decided entry: %d %s", rec.Code, rec.Body)
	}

	// The workload signs.
	req, key := f.signReq("stg", "web-stg-1")
	rec = f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req)
	resp := decode[api.WorkloadSignResponse](t, rec)
	cert := parseCert(t, resp.Certificate)
	fp := api.WorkloadKeyFP16(key.PublicKey())
	if cert.KeyId != "wl-web-deploy@"+fp || !slices.Equal(cert.ValidPrincipals, []string{"web-stg-1:deploy"}) ||
		!slices.Equal(resp.Principals, cert.ValidPrincipals) || cert.CertType != ssh.UserCert {
		t.Fatalf("certificate: key id %q principals %v", cert.KeyId, cert.ValidPrincipals)
	}
	if cert.CriticalOptions["force-command"] != "/usr/local/bin/sshtrust-node exec deploy-web@1" || cert.CriticalOptions["source-address"] != "10.0.0.0/8,192.0.2.0/24" {
		t.Fatalf("critical options: %v", cert.CriticalOptions)
	}
	if len(cert.Extensions) != 0 {
		t.Fatalf("extensions %v: a non-pty profile has none (no agent, port or X11 forwarding, no user rc)", cert.Extensions)
	}
	if ttl := time.Duration(cert.ValidBefore-cert.ValidAfter) * time.Second; ttl > 6*time.Minute {
		t.Fatalf("ttl %s", ttl)
	}
	// The cert is on record for the KRL, owned by the workload.
	rc, err := f.store.GetCert(context.Background(), cert.Serial)
	if err != nil || rc.OwnerSub != registry.WorkloadOwnerSub(wl.ID) || rc.DeviceID != fp || rc.KeyID != cert.KeyId {
		t.Fatalf("issued cert record: %+v %v", rc, err)
	}
	// The audit event traces the cert to the entry, the approved digest and the run.
	ev := f.auditActions(api.ActionCertIssue)
	if len(ev) != 1 || ev[0].Detail["via"] != "workload" || ev[0].Detail["access"] != "stg" || ev[0].Detail["approved_digest"] != a.Digest ||
		ev[0].Serial == nil || *ev[0].Serial != cert.Serial || fmt.Sprint(ev[0].Detail["claims"]) == "" || ev[0].UserSub != registry.WorkloadOwnerSub(wl.ID) {
		t.Fatalf("cert.issue audit: %+v", ev)
	}
	if claims, _ := ev[0].Detail["claims"].(map[string]string); claims["run_id"] != "4242" || claims["repository"] != "evgcorp/app" {
		t.Errorf("verified claims of the run missing from the audit: %v", ev[0].Detail["claims"])
	}
	// me reflects the state, without digests or votes.
	me := decode[api.WorkloadResponse](t, f.must(http.StatusOK, "GET", "/v1/workload/me", "gh-main", nil))
	if me.Status != "active" || me.Access[0].Status != "approved" || me.Access[0].Digest != "" || len(me.Access[0].Approvals) != 0 {
		t.Fatalf("me: %+v", me)
	}
	if len(me.Access[0].Servers) != 1 || me.Access[0].Servers[0].Name != "web-stg-1" {
		t.Fatalf("servers: %+v", me.Access[0].Servers)
	}
}

func TestWorkloadApprovalNoteRules(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", api.WorkloadAccessRequest{Name: "prod", Server: "web-prod-1", Account: "deploy", Profile: "deploy-web"}))
	for _, note := range []string{"", "short", "          ", "ok‮ ok ok ok ok ok", "ok ok ok\x00 ok ok", "  \t  x  \t "} {
		rec := f.approve("admin", wl.ID, "prod", note, nil)
		if rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeApprovalNoteRequired {
			t.Errorf("note %q: %d %s", note, rec.Code, rec.Body)
		}
	}
	if got := f.accessOf(f.adminWorkload(wl.ID), "prod"); got.Status != "pending" || len(got.Approvals) != 0 {
		t.Fatalf("a refused note recorded something: %+v", got)
	}
	rec := f.approve("admin", wl.ID, "prod", "  checked the workflow and the profile  ", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("good note: %d %s", rec.Code, rec.Body)
	}
	got := f.accessOf(f.adminWorkload(wl.ID), "prod")
	if got.Status != "approved" || got.Approvals[0].Note != "checked the workflow and the profile" || got.Approvals[0].AdminName != "admin" {
		t.Fatalf("vote: %+v", got)
	}
	// Non-sensitive entries need no note.
	f2 := newWLFx(t)
	w2 := f2.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	f2.must(http.StatusOK, "POST", "/v1/admin/workloads/"+w2.ID+"/access/"+w2.Access[0].ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f2.accessOf(f2.adminWorkload(w2.ID), "stg").Digest})
}

func TestWorkloadSensitiveApprovalsTwoIgnoresSelfApproval(t *testing.T) {
	f := newWLFx(t)
	f.srv.Workload.SensitiveApprovals = 2
	wl := f.enroll("gh-main", enrollReq("web-deploy", api.WorkloadAccessRequest{Name: "prod", Server: "web-prod-1", Account: "deploy", Profile: "deploy-web"}))
	note := "reviewed the workflow and the command"
	// "owner" is an admin whose username is the claimed owner of the workload: a self approval.
	res := decode[api.WorkloadApproveResponse](t, f.approve("owner", wl.ID, "prod", note, nil))
	if !res.SelfApproved || res.Votes != 0 || res.Required != 2 || res.Approved {
		t.Fatalf("self approval counted: %+v", res)
	}
	res = decode[api.WorkloadApproveResponse](t, f.approve("admin", wl.ID, "prod", note, nil))
	if res.SelfApproved || res.Votes != 1 || res.Approved {
		t.Fatalf("first real vote: %+v", res)
	}
	if rec := f.approve("admin", wl.ID, "prod", note, nil); rec.Code != http.StatusConflict || errCode(t, rec) != api.ErrCodeApprovalAlreadyVoted {
		t.Fatalf("same administrator twice: %d %s", rec.Code, rec.Body)
	}
	res = decode[api.WorkloadApproveResponse](t, f.approve("admin2", wl.ID, "prod", note, nil))
	if !res.Approved || res.Votes != 2 || !res.WorkloadActivated {
		t.Fatalf("second real vote: %+v", res)
	}
	if got := f.adminWorkload(wl.ID); len(f.accessOf(got, "prod").Approvals) != 3 {
		t.Fatalf("votes: %+v", f.accessOf(got, "prod").Approvals)
	}
}

func TestWorkloadApprovalOnlyNarrows(t *testing.T) {
	f := newWLFx(t)
	grp := decode[api.ServerGroupResponse](t, f.must(http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "web", ServerIDs: []string{f.stg.ID, f.stg2.ID}}))
	wl := f.enroll("gh-main", enrollReq("web-deploy",
		api.WorkloadAccessRequest{Name: "grp", ServerGroup: grp.Name, Account: "deploy", TTLSeconds: 300, SourceCIDRs: []string{"10.0.0.0/8"}}))
	ttl := func(v int) *int { return &v }
	widen := []api.WorkloadNarrowing{
		{TTLSeconds: ttl(600)},                        // longer
		{SourceCIDRs: []string{"0.0.0.0/1"}},          // wider than 10.0.0.0/8
		{SourceCIDRs: []string{"192.0.2.0/24"}},       // elsewhere
		{Server: "web-prod-1"},                        // not covered by the group
		{Profile: "deploy-web", ProfileVersion: 7},    // missing profile version
		{TTLSeconds: ttl(5)},                          // below the minimum
		{TTLSeconds: ttl(100), Server: "no-such-srv"}, // unknown server
	}
	for i, n := range widen {
		rec := f.approve("admin", wl.ID, "grp", "", &n)
		if rec.Code == http.StatusOK {
			t.Fatalf("widening %d accepted: %+v", i, n)
		}
		if i != 4 && i != 6 && (rec.Code != http.StatusBadRequest || errCode(t, rec) != api.ErrCodeApprovalNarrowingRefused) {
			t.Errorf("widening %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	if got := f.accessOf(f.adminWorkload(wl.ID), "grp"); got.Status != "pending" || got.TTLSeconds != 300 || len(got.Approvals) != 0 {
		t.Fatalf("a refused narrowing changed the entry: %+v", got)
	}
	// A real narrowing: lower TTL, one covered server, an expiry, a smaller CIDR, a profile.
	exp := f.now.Add(2 * time.Hour)
	rec := f.approve("admin", wl.ID, "grp", "", &api.WorkloadNarrowing{TTLSeconds: ttl(120), Server: "web-stg-2", ExpiresAt: &exp,
		SourceCIDRs: []string{"10.2.0.0/16"}, Profile: "deploy-web"})
	if rec.Code != http.StatusOK {
		t.Fatalf("narrowing: %d %s", rec.Code, rec.Body)
	}
	got := decode[api.WorkloadApproveResponse](t, rec).Access
	if got.TargetType != "server" || got.TTLSeconds != 120 || got.ExpiresAt == nil || !slices.Equal(got.SourceCIDRs, []string{"10.2.0.0/16"}) ||
		got.Profile != "deploy-web" || got.ProfileVersion != 1 || len(got.Servers) != 1 || got.Servers[0].Name != "web-stg-2" || got.Status != "approved" {
		t.Fatalf("narrowed entry: %+v", got)
	}
	// The vote carries the digest of the narrowed content, not the one first seen.
	if got.Approvals[0].Digest != got.ApprovedDigest || got.ApprovedDigest == "" {
		t.Fatalf("digests: %+v", got)
	}
}

// Admin A looks at the entry, admin B changes it (narrowing), then A approves
// what A saw: the digest no longer matches.
func TestWorkloadApprovalOfStaleContentIsRefused(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", func() api.WorkloadAccessRequest {
		r := stgAccess("stg")
		r.SourceCIDRs = []string{"10.0.0.0/8"}
		return r
	}()))
	seen := f.accessOf(f.adminWorkload(wl.ID), "stg").Digest
	// Another administrator changes the workload's CIDRs (re-opening nothing: the entry is pending).
	cur := f.adminWorkload(wl.ID)
	f.must(http.StatusOK, "PUT", "/v1/admin/workloads/"+wl.ID, "admin2", api.WorkloadCreateRequest{Name: cur.Name, Kind: cur.Kind, Owner: cur.Owner,
		Issuer: cur.Issuer, Subject: cur.Subject, Claims: cur.Claims, SourceCIDRs: []string{"10.5.0.0/16"}})
	rec := f.do("POST", "/v1/admin/workloads/"+wl.ID+"/access/"+wl.Access[0].ID+"/approve", "admin", api.WorkloadApproveRequest{Digest: seen})
	if rec.Code != http.StatusConflict || errCode(t, rec) != api.ErrCodeApprovalDigestMismatch {
		t.Fatalf("approval of stale content: %d %s", rec.Code, rec.Body)
	}
	if got := f.adminWorkload(wl.ID); got.Status != "pending" {
		t.Fatalf("status %s", got.Status)
	}
}

func TestWorkloadRejectIsFinalAndNeedsNoRecentLogin(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg"), func() api.WorkloadAccessRequest {
		r := stgAccess("other")
		r.TTLSeconds = 120
		return r
	}()))
	a := f.accessOf(wl, "stg")
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = 1 // a very old login
	rec := f.do("POST", "/v1/admin/workloads/"+wl.ID+"/access/"+a.ID+"/reject", "admin", api.WorkloadRejectRequest{Note: "not this one"})
	if rec.Code != http.StatusOK {
		t.Fatalf("reject: %d %s", rec.Code, rec.Body)
	}
	f.relogin("admin")
	if got := f.accessOf(f.adminWorkload(wl.ID), "stg"); got.Status != "rejected" || got.Approvals[0].Decision != "reject" {
		t.Fatalf("after reject: %+v", got)
	}
	// A rejected entry cannot be approved afterwards, and a control character in the note is refused.
	rec = f.do("POST", "/v1/admin/workloads/"+wl.ID+"/access/"+a.ID+"/approve", "admin", api.WorkloadApproveRequest{Digest: strings.Repeat("a", 64)})
	if rec.Code != http.StatusConflict || errCode(t, rec) != api.ErrCodeWorkloadStatusConflict {
		t.Fatalf("approve after reject: %d %s", rec.Code, rec.Body)
	}
	b := f.accessOf(wl, "other")
	f.must(http.StatusBadRequest, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+b.ID+"/reject", "admin", api.WorkloadRejectRequest{Note: "bad\x00note"})
	// The workload cannot decide anything about itself.
	f.must(http.StatusUnauthorized, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+b.ID+"/approve", "gh-main", api.WorkloadApproveRequest{Digest: "x"})
	if got := f.accessOf(f.adminWorkload(wl.ID), "other"); got.Status != "pending" {
		t.Fatalf("status %s", got.Status)
	}
}

// ---- sign refusals ----

func TestWorkloadSignRefusals(t *testing.T) {
	f := newWLFx(t)
	wl := f.activeWorkload()
	good, key := f.signReq("stg", "web-stg-1")
	// every refusal leaves no certificate behind
	count := func() int {
		c, _ := f.store.ListCerts(context.Background(), registry.CertFilter{Limit: 50})
		return len(c)
	}
	expect := func(name string, status int, code string, req api.WorkloadSignRequest, tok string) {
		t.Helper()
		before := count()
		rec := f.do("POST", "/v1/workload/ssh/sign", tok, req)
		if rec.Code != status || (code != "" && errCode(t, rec) != code) {
			t.Errorf("%s: %d %s (want %d %s)", name, rec.Code, rec.Body, status, code)
		}
		if count() != before {
			t.Errorf("%s: a certificate was recorded", name)
		}
	}
	// proof: another key, another access/servers than signed, stale
	other := signer(t)
	forged := good
	forged.Proof, _ = api.Prove(other, api.WorkloadSignMessage(good.Timestamp, "stg", []string{"web-stg-1"}, key.PublicKey()))
	expect("proof by another key", http.StatusForbidden, api.ErrCodeProofInvalid, forged, "gh-main")
	swapped := good
	swapped.Access = "stg2"
	expect("access changed after signing", http.StatusForbidden, api.ErrCodeProofInvalid, swapped, "gh-main")
	moreServers := f.signReqWith(key, "stg", "web-stg-1")
	moreServers.Servers = []string{"web-stg-1", "web-stg-2"}
	expect("servers changed after signing", http.StatusForbidden, api.ErrCodeProofInvalid, moreServers, "gh-main")
	otherKey := good
	otherKey.SSHPublicKey = string(ssh.MarshalAuthorizedKey(other.PublicKey()))
	expect("proof for a different key", http.StatusForbidden, api.ErrCodeProofInvalid, otherKey, "gh-main")
	stale := f.signReqWith(key, "stg", "web-stg-1")
	stale.Timestamp -= int64((10 * time.Minute) / time.Second)
	stale.Proof, _ = api.Prove(key, api.WorkloadSignMessage(stale.Timestamp, "stg", []string{"web-stg-1"}, key.PublicKey()))
	expect("old timestamp", http.StatusForbidden, api.ErrCodeProofClockSkew, stale, "gh-main")
	// shape
	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edSigner, _ := ssh.NewSignerFromKey(edPriv)
	ed := f.signReqWith(edSigner, "stg", "web-stg-1")
	expect("ed25519 key", http.StatusBadRequest, "invalid_public_key", ed, "gh-main")
	empty := f.signReqWith(key, "stg")
	expect("no servers", http.StatusBadRequest, "", empty, "gh-main")
	dup := f.signReqWith(key, "stg", "web-stg-1", "web-stg-1")
	expect("duplicate servers", http.StatusBadRequest, "", dup, "gh-main")
	// entry and server rules
	noEntry := f.signReqWith(key, "nope", "web-stg-1")
	expect("unknown entry", http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, noEntry, "gh-main")
	for _, srv := range []string{"web-stg-2", "web-prod-1", "no-such-server"} {
		expect("server "+srv, http.StatusForbidden, api.ErrCodeWorkloadServerNotCovered, f.signReqWith(key, "stg", srv), "gh-main")
	}
	expect("two servers, one outside", http.StatusForbidden, api.ErrCodeWorkloadServerNotCovered, f.signReqWith(key, "stg", "web-stg-1", "web-stg-2"), "gh-main")
	// identity: a token of another workload cannot use this entry
	f.wlTok.ids["gh-b"] = f.ghToken("repo:evgcorp/b:ref:refs/heads/main", wlWorkflowRef)
	expect("unregistered workload", http.StatusNotFound, api.ErrCodeWorkloadNotFound, good, "gh-b")
	f.enroll("gh-b", enrollReq("b-deploy"))
	expect("another workload's entry", http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, good, "gh-b")
	// the right subject but another workflow (the pinned claim differs)
	f.wlTok.ids["gh-wf"] = f.ghToken(wlSubject, "evgcorp/app/.github/workflows/evil.yml@refs/heads/main")
	expect("pinned workflow differs", http.StatusForbidden, api.ErrCodeWorkloadIdentityMismatch, good, "gh-wf")
	// state: suspended, then revoked entry
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/suspend", "admin", nil)
	expect("suspended", http.StatusForbidden, api.ErrCodeWorkloadNotActive, good, "gh-main")
	// the proof was fine: every refusal above was for the stated reason, and denials are audited
	if len(f.auditActions(api.ActionCertDeny)) == 0 {
		t.Error("denials were not audited")
	}
	for _, e := range f.auditActions(api.ActionCertDeny) {
		if e.Detail["via"] != "workload" || e.Result != registry.ResultDenied {
			t.Errorf("denial event: %+v", e)
		}
	}
}

// A non-sensitive entry never yields a principal that is sensitive now: a
// server that turned prod drops out, and the dropping is audited.
func TestWorkloadSignDropsPrincipalOfServerThatTurnedProd(t *testing.T) {
	f := newWLFx(t)
	grp := decode[api.ServerGroupResponse](t, f.must(http.StatusCreated, "POST", "/v1/admin/server-groups", "admin",
		api.ServerGroupRequest{Name: "web", ServerIDs: []string{f.stg.ID, f.stg2.ID}}))
	wl := f.enroll("gh-main", enrollReq("web-deploy", api.WorkloadAccessRequest{Name: "grp", ServerGroup: grp.Name, Account: "deploy"}))
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+wl.Access[0].ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(wl.ID), "grp").Digest})
	req, _ := f.signReq("grp", "web-stg-1", "web-stg-2")
	resp := decode[api.WorkloadSignResponse](t, f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req))
	if !slices.Equal(resp.Principals, []string{"web-stg-1:deploy", "web-stg-2:deploy"}) {
		t.Fatalf("principals %v", resp.Principals)
	}
	// stg2 turns prod.
	cur, _ := f.store.GetServer(context.Background(), f.stg2.ID)
	upd := *cur
	upd.Env = registry.EnvProd
	if _, err := f.store.UpdateServer(context.Background(), &upd, f.now, func(_, _ *registry.Server) []string { return nil }); err != nil {
		t.Fatal(err)
	}
	req, _ = f.signReq("grp", "web-stg-1", "web-stg-2")
	resp = decode[api.WorkloadSignResponse](t, f.must(http.StatusOK, "POST", "/v1/workload/ssh/sign", "gh-main", req))
	if !slices.Equal(resp.Principals, []string{"web-stg-1:deploy"}) {
		t.Fatalf("a prod principal reached a non-sensitive entry: %v", resp.Principals)
	}
	ev := f.auditActions(api.ActionCertIssue)
	if d, _ := ev[0].Detail["dropped_sensitive_servers"].([]string); !slices.Equal(d, []string{"web-stg-2"}) {
		t.Errorf("the dropped server is not audited: %v", ev[0].Detail)
	}
	// Alone it is refused.
	req, _ = f.signReq("grp", "web-stg-2")
	rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req)
	if rec.Code != http.StatusForbidden || errCode(t, rec) != api.ErrCodeWorkloadServerNotCovered {
		t.Fatalf("only the prod server: %d %s", rec.Code, rec.Body)
	}
}

// ---- race and audit failure ----

// recordHook runs after RecordCert, to play a concurrent change.
type recordHook struct {
	*registry.MemoryStore
	after func()
	// failAudit: AppendAudit of these actions fails.
	failAudit string
}

func (h *recordHook) RecordCert(ctx context.Context, c *registry.IssuedCert) error {
	if err := h.MemoryStore.RecordCert(ctx, c); err != nil {
		return err
	}
	if h.after != nil {
		h.after()
	}
	return nil
}

func (h *recordHook) AppendAudit(ctx context.Context, e *registry.AuditEvent) (bool, error) {
	if h.failAudit != "" && e.Action == h.failAudit {
		return false, fmt.Errorf("audit store down")
	}
	return h.MemoryStore.AppendAudit(ctx, e)
}

func TestWorkloadSignRevokesCertWhenAccessChangesDuringIssuance(t *testing.T) {
	for name, change := range map[string]func(f *wlFx, wl api.WorkloadResponse){
		"suspend": func(f *wlFx, wl api.WorkloadResponse) {
			_, _ = f.store.TransitionWorkloadStatus(context.Background(), wl.ID, registry.WorkloadActive, registry.WorkloadSuspended, f.now)
		},
		"entry revoked": func(f *wlFx, wl api.WorkloadResponse) {
			_, _ = f.store.RevokeWorkloadAccess(context.Background(), wl.Access[0].ID, f.now)
		},
		"workload deleted": func(f *wlFx, wl api.WorkloadResponse) {
			_, _, _ = f.store.DeleteWorkload(context.Background(), wl.ID, f.now)
		},
		"server env changed to prod": func(f *wlFx, wl api.WorkloadResponse) {
			cur, _ := f.store.GetServer(context.Background(), f.stg.ID)
			upd := *cur
			upd.Env = registry.EnvProd
			_, _ = f.store.UpdateServer(context.Background(), &upd, f.now, func(_, _ *registry.Server) []string { return nil })
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newWLFx(t)
			wl := f.activeWorkload()
			hook := &recordHook{MemoryStore: f.store}
			f.srv.Store = hook
			hook.after = func() { change(f, wl) }
			req, _ := f.signReq("stg", "web-stg-1")
			rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req)
			if rec.Code != http.StatusConflict || errCode(t, rec) != api.ErrCodeAccessChanged {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), "ssh-") || strings.Contains(rec.Body.String(), "certificate") && strings.Contains(rec.Body.String(), "AAAA") {
				t.Fatalf("a certificate is in the refusal: %s", rec.Body)
			}
			certs, _ := f.store.ListCerts(context.Background(), registry.CertFilter{Limit: 10})
			if len(certs) != 1 || !slices.Contains(f.revokedSerials(), certs[0].Serial) {
				t.Fatalf("the cert recorded before the change must be revoked: %v revoked %v", certs, f.revokedSerials())
			}
			if len(f.auditActions(api.ActionCertIssue)) != 0 {
				t.Fatal("cert.issue audited for a cert that was not handed out")
			}
		})
	}
}

func TestWorkloadSignFailsClosedWhenTheAuditEventCannotBeStored(t *testing.T) {
	f := newWLFx(t)
	f.activeWorkload()
	hook := &recordHook{MemoryStore: f.store, failAudit: api.ActionCertIssue}
	f.srv.Store = hook
	req, _ := f.signReq("stg", "web-stg-1")
	rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req)
	if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), "ssh-") {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	certs, _ := f.store.ListCerts(context.Background(), registry.CertFilter{Limit: 10})
	if len(certs) != 1 || !slices.Contains(f.revokedSerials(), certs[0].Serial) {
		t.Fatalf("the unaudited cert must be revoked: %v revoked %v", certs, f.revokedSerials())
	}
}

// ---- expiry, review, sweep ----

func TestWorkloadReviewDueAndExpiryClosesAccessAndOnlyAnApprovalReopens(t *testing.T) {
	f := newWLFx(t)
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg"), func() api.WorkloadAccessRequest {
		r := stgAccess("jit")
		r.TTLSeconds = 120
		r.ExpiresInSeconds = 2 * 3600
		return r
	}()))
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+f.accessOf(wl, "stg").ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(wl.ID), "stg").Digest})
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+wl.ID+"/access/"+f.accessOf(wl, "jit").ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(wl.ID), "jit").Digest})
	signs := func(access string) *http_ {
		req, _ := f.signReq(access, "web-stg-1")
		rec := f.do("POST", "/v1/workload/ssh/sign", "gh-main", req)
		return &http_{rec.Code, rec.Body.String()}
	}
	if r := signs("jit"); r.code != http.StatusOK {
		t.Fatalf("jit entry before its expiry: %+v", r)
	}
	// 3 hours later: the JIT entry is past expires_at, refused even before any sweep.
	f.now = f.now.Add(3 * time.Hour)
	if r := signs("jit"); r.code != http.StatusForbidden || !strings.Contains(r.body, api.ErrCodeWorkloadAccessNotApproved) {
		t.Fatalf("expired entry: %+v", r)
	}
	if r := signs("stg"); r.code != http.StatusOK {
		t.Fatalf("the other entry: %+v", r)
	}
	if err := f.srv.SweepWorkloads(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.accessOf(f.adminWorkload(wl.ID), "jit"); got.Status != "revoked" {
		t.Fatalf("expired entry status %s", got.Status)
	}
	if len(f.auditActions(api.ActionWorkloadAccessExpire)) != 1 {
		t.Fatal("expiry not audited")
	}
	// Re-enrolling does not reopen it: the entry stays closed, a new name is pending.
	f.must(http.StatusConflict, "POST", "/v1/workload/enroll", "gh-main", enrollReq("web-deploy", func() api.WorkloadAccessRequest {
		r := stgAccess("jit")
		r.TTLSeconds = 120
		r.ExpiresInSeconds = 2 * 3600
		return r
	}()))
	// 91 days after enrollment the review is overdue: no signing (before the sweep too).
	f.now = f.now.Add(91 * 24 * time.Hour)
	if r := signs("stg"); r.code != http.StatusForbidden || !strings.Contains(r.body, api.ErrCodeWorkloadNotActive) {
		t.Fatalf("overdue review: %+v", r)
	}
	if err := f.srv.SweepWorkloads(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := f.adminWorkload(wl.ID); got.Status != "pending" {
		t.Fatalf("after the sweep: %s", got.Status)
	}
	// Enrolling again (the workload asking) does not reopen anything.
	again := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	if again.Status != "pending" {
		t.Fatalf("enroll reopened the workload: %s", again.Status)
	}
	if r := signs("stg"); r.code != http.StatusForbidden {
		t.Fatalf("pending workload signed: %+v", r)
	}
	// An administrator's approval of a new entry reopens it (and renews review_due).
	nrq := stgAccess("fresh")
	nrq.TTLSeconds = 90
	f.enroll("gh-main", enrollReq("web-deploy", nrq))
	f.relogin("admin")
	if rec := f.approve("admin", wl.ID, "fresh", "", nil); rec.Code != http.StatusOK {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	if got := f.adminWorkload(wl.ID); got.Status != "active" || got.ReviewDue == nil || !got.ReviewDue.After(f.now) {
		t.Fatalf("after the approval: %+v", got)
	}
	if r := signs("fresh"); r.code != http.StatusOK {
		t.Fatalf("after the approval: %+v", r)
	}
	// The sweep never opens anything: with nothing due it changes nothing.
	before := f.adminWorkload(wl.ID)
	_ = f.srv.SweepWorkloads(context.Background())
	if after := f.adminWorkload(wl.ID); after.Status != before.Status {
		t.Fatal("sweep changed an active workload")
	}
}

type http_ struct {
	code int
	body string
}

func TestWorkloadPendingTTLSweepDeletesOnlyNeverApproved(t *testing.T) {
	f := newWLFx(t)
	stale := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	f.wlTok.ids["gh-b"] = f.ghToken("repo:evgcorp/b:ref:refs/heads/main", wlWorkflowRef)
	kept := f.enroll("gh-b", enrollReq("b-deploy", stgAccess("stg")))
	f.must(http.StatusOK, "POST", "/v1/admin/workloads/"+kept.ID+"/access/"+kept.Access[0].ID+"/approve", "admin",
		api.WorkloadApproveRequest{Digest: f.accessOf(f.adminWorkload(kept.ID), "stg").Digest})
	f.now = f.now.Add(8 * 24 * time.Hour)
	if err := f.srv.SweepWorkloads(context.Background()); err != nil {
		t.Fatal(err)
	}
	f.must(http.StatusNotFound, "GET", "/v1/admin/workloads/"+stale.ID, "admin", nil)
	f.must(http.StatusOK, "GET", "/v1/admin/workloads/"+kept.ID, "admin", nil)
	if len(f.auditActions(api.ActionWorkloadDelete)) != 1 {
		t.Fatal("stale deletion not audited")
	}
}

// ---- rate limits ----

func TestWorkloadRateLimits(t *testing.T) {
	f := newWLFx(t)
	f.srv.Limits = Limits{WorkloadPerMinute: 3, WorkloadEnrollPerIssuerPerMinute: 4}
	f.srv.lim = nil
	f.h = f.srv.Handler()
	for i := 0; i < 3; i++ {
		f.must(http.StatusNotFound, "GET", "/v1/workload/me", "gh-main", nil)
	}
	rec := f.do("GET", "/v1/workload/me", "gh-main", nil)
	if rec.Code != http.StatusTooManyRequests || errCode(t, rec) != api.ErrCodeTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("per workload: %d %s", rec.Code, rec.Body)
	}
	// Another workload has its own budget.
	f.must(http.StatusNotFound, "GET", "/v1/workload/me", "kc-agent", nil)
	// Per issuer on enroll: four enrolls of github workloads in a minute, the fifth is refused,
	// even though each workload is within its own limit.
	f2 := newWLFx(t)
	f2.srv.Limits = Limits{WorkloadPerMinute: 100, WorkloadEnrollPerIssuerPerMinute: 4}
	f2.srv.lim = nil
	f2.h = f2.srv.Handler()
	for i := 0; i < 5; i++ {
		tok := fmt.Sprintf("gh-%d", i)
		f2.wlTok.ids[tok] = f2.ghToken(fmt.Sprintf("repo:evgcorp/r%d:ref:refs/heads/main", i), wlWorkflowRef)
		rec := f2.do("POST", "/v1/workload/enroll", tok, enrollReq(fmt.Sprintf("wl-%d", i)))
		want := http.StatusOK
		if i == 4 {
			want = http.StatusTooManyRequests
		}
		if rec.Code != want {
			t.Fatalf("enroll %d: %d %s", i, rec.Code, rec.Body)
		}
	}
	// A different issuer is not affected.
	f2.must(http.StatusOK, "POST", "/v1/workload/enroll", "kc-agent", enrollReq("agent-one"))
	// After a minute the budget is back.
	f2.now = f2.now.Add(61 * time.Second)
	f2.must(http.StatusOK, "POST", "/v1/workload/enroll", "gh-4", enrollReq("wl-4"))
}

func TestWorkloadDisabledAnswers404EverywhereButNotToNonAdmins(t *testing.T) {
	f := newWLFx(t)
	f.srv.Workload.Enabled = false
	for _, r := range []struct{ m, p, tok string }{
		{"GET", "/v1/workload/me", "gh-main"}, {"POST", "/v1/workload/enroll", "gh-main"}, {"POST", "/v1/workload/ssh/sign", ""},
		{"GET", "/v1/admin/workloads", "admin"}, {"GET", "/v1/admin/exec-profiles", "admin"}, {"GET", "/v1/node/exec-profiles", "sa-node"},
	} {
		rec := f.do(r.m, r.p, r.tok, nil)
		if rec.Code != http.StatusNotFound || errCode(t, rec) != api.ErrCodeWorkloadDisabled {
			t.Errorf("%s %s: %d %s", r.m, r.p, rec.Code, rec.Body)
		}
	}
	// A non-admin learns nothing of the feature from the admin routes.
	if rec := f.do("GET", "/v1/admin/workloads", "user", nil); rec.Code != http.StatusForbidden {
		t.Errorf("non-admin: %d", rec.Code)
	}
	if got := decode[api.FeaturesResponse](t, f.must(http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.WorkloadAccess {
		t.Error("features says workload_access while disabled")
	}
	f.srv.Workload.Enabled = true
	f.srv.Workload.SensitiveApprovals = 3
	if got := decode[api.FeaturesResponse](t, f.must(http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); !got.WorkloadAccess || got.WorkloadSensitiveApprovals != 3 {
		t.Errorf("features: %+v", got)
	}
	// Enabled without a verifier fails closed.
	f.srv.WorkloadTokens = nil
	f.must(http.StatusNotFound, "GET", "/v1/workload/me", "gh-main", nil)
}
