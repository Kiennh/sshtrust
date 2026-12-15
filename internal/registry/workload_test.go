package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"
)

// testDigest stands in for policy.ApprovedDigest: any deterministic function
// of the content the store hands to the callback.
func testDigest(w *Workload, a *WorkloadAccess, p *ExecProfile) string {
	h := sha256.New()
	fmt.Fprint(h, w.ID, "|", w.Issuer, "|", w.Subject, "|", a.Target(), a.ServerID, a.GroupID, a.Tag, "|", a.Account, "|",
		a.Profile, "@", a.ProfileVersion, "|", a.TTLSecs, "|", a.SourceCIDRs, "|", a.Sensitive, "|", a.ExpiresAt)
	if p != nil {
		fmt.Fprint(h, "|", p.Argv, p.MaxRuntime, p.PTY)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func audited(action string) func(*ApprovalResult) (*AuditEvent, error) {
	return func(res *ApprovalResult) (*AuditEvent, error) {
		return &AuditEvent{At: t0, Source: SourceCA, Action: action, TargetType: "workload_access", TargetID: res.Access.ID,
			Result: ResultOK, Detail: map[string]any{"votes": res.Votes}}, nil
	}
}

type wlFixture struct {
	s      Store
	server *Server
	w      *Workload
	prof   *ExecProfile
	acc    *WorkloadAccess
}

// newWLFixture creates a dev server with account "deploy", a profile and a
// pending workload with one pending, non-sensitive entry.
func newWLFixture(t *testing.T, s Store, n int) *wlFixture {
	t.Helper()
	ctx := context.Background()
	sv := &Server{ID: hexID(n), Name: fmt.Sprintf("wl-srv-%d", n), Hostname: fmt.Sprintf("wl-srv-%d", n), Port: 22, Env: EnvDev,
		Accounts: []string{"deploy", "root"}, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	pr := &ExecProfile{Name: fmt.Sprintf("deploy-%d", n), Description: "d", Argv: []string{"/bin/deploy", "{service}"},
		Params: map[string]ExecParam{"service": {Enum: []string{"web", "api"}}}, MaxRuntime: 600, CreatedBy: "kien"}
	if err := s.CreateExecProfileVersion(ctx, pr); err != nil || pr.Version != 1 {
		t.Fatalf("profile: v%d %v", pr.Version, err)
	}
	w := &Workload{ID: hexID(n + 1000), Name: fmt.Sprintf("wl-%d", n), Kind: WorkloadCI, Description: "d", Owner: "kien",
		Issuer: "github", Subject: fmt.Sprintf("repo:evgcorp/app-%d:ref:refs/heads/main", n),
		Claims:     map[string]string{"job_workflow_ref": "evgcorp/app/.github/workflows/d.yml@refs/heads/main"},
		SeenClaims: map[string]string{"repository": "evgcorp/app"}, SourceCIDRs: []string{"10.0.0.0/8"},
		Status: WorkloadPending, Origin: OriginSelf, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateWorkload(ctx, w); err != nil {
		t.Fatal(err)
	}
	a := &WorkloadAccess{ID: hexID(n + 2000), WorkloadID: w.ID, Name: "stg", TargetType: TargetServer, ServerID: sv.ID,
		Account: "deploy", Profile: pr.Name, ProfileVersion: 1, TTLSecs: 300, Status: AccessPending, Reason: "why",
		RequestedBy: "workload", CreatedAt: t0}
	if err := s.CreateWorkloadAccess(ctx, a); err != nil {
		t.Fatal(err)
	}
	return &wlFixture{s: s, server: sv, w: w, prof: pr, acc: a}
}

func (f *wlFixture) approve(t *testing.T, sub string, mod func(*ApproveRequest)) (*ApprovalResult, error) {
	t.Helper()
	cur, err := f.s.GetWorkloadAccess(context.Background(), f.acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	w, _ := f.s.GetWorkload(context.Background(), f.w.ID)
	var p *ExecProfile
	if cur.Profile != "" {
		p, _ = f.s.GetExecProfile(context.Background(), cur.Profile, cur.ProfileVersion)
	}
	req := &ApproveRequest{AccessID: f.acc.ID, AdminSub: "sub-" + sub, AdminName: sub, Note: "looked at it carefully",
		SeenDigest: testDigest(w, cur, p), SensitiveRequired: 1, SensitiveMinNote: 10, Digest: testDigest,
		ReviewDue: t0.Add(90 * 24 * time.Hour), Now: t0.Add(time.Minute), Audit: audited("workload.access.approve")}
	if mod != nil {
		mod(req)
	}
	return f.s.ApproveWorkloadAccess(context.Background(), req)
}

func workloadCert(t *testing.T, s Store, serial uint64, w *Workload, until time.Time, principals ...string) {
	t.Helper()
	if err := s.RecordCert(context.Background(), &IssuedCert{Serial: serial, KeyID: "wl-" + w.Name + "@abcdef0123456789",
		OwnerSub: WorkloadOwnerSub(w.ID), DeviceID: "abcdef0123456789", Principals: principals, ValidAfter: t0, ValidUntil: until, CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
}

func TestStoreWorkloadCreateAndIdentity(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 1)
			got, err := s.GetWorkload(ctx, f.w.ID)
			if err != nil || got.Claims["job_workflow_ref"] == "" || got.SeenClaims["repository"] != "evgcorp/app" ||
				!slices.Equal(got.SourceCIDRs, []string{"10.0.0.0/8"}) || got.Status != WorkloadPending {
				t.Fatalf("get: %+v %v", got, err)
			}
			if by, err := s.GetWorkloadByIdentity(ctx, "github", f.w.Subject); err != nil || by.ID != f.w.ID {
				t.Fatalf("by identity: %+v %v", by, err)
			}
			if _, err := s.GetWorkloadByIdentity(ctx, "gitlab", f.w.Subject); !errors.Is(err, ErrNotFound) {
				t.Fatalf("other issuer must not match: %v", err)
			}
			dupName := *f.w
			dupName.ID, dupName.Subject = hexID(1999), "other"
			if err := s.CreateWorkload(ctx, &dupName); !errors.Is(err, ErrExists) {
				t.Fatalf("dup name: %v", err)
			}
			dupIdent := *f.w
			dupIdent.ID, dupIdent.Name = hexID(1998), "other-name"
			if err := s.CreateWorkload(ctx, &dupIdent); !errors.Is(err, ErrExists) {
				t.Fatalf("dup (issuer, subject): %v", err)
			}
			for _, bad := range []func(*Workload){
				func(w *Workload) { w.Name = "Bad Name" },
				func(w *Workload) { w.Kind = "human" },
				func(w *Workload) { w.Status = "approved" },
				func(w *Workload) { w.Subject = "" },
				func(w *Workload) { w.SourceCIDRs = []string{"10.0.0.1/8"} }, // host bits set
				func(w *Workload) { w.SourceCIDRs = []string{"not-a-cidr"} },
			} {
				w := *f.w
				w.ID, w.Name, w.Subject = hexID(1997), "ok-name", "ok-sub"
				bad(&w)
				if err := s.CreateWorkload(ctx, &w); !errors.Is(err, ErrInvalidWorkload) {
					t.Fatalf("invalid workload accepted (%+v): %v", w, err)
				}
			}
		})
	}
}

func TestStoreWorkloadPendingLimitAndStale(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			mk := func(n int, created time.Time) *Workload {
				return &Workload{ID: hexID(3000 + n), Name: fmt.Sprintf("lim-%d", n), Kind: WorkloadAgent, Issuer: "agents",
					Subject: fmt.Sprintf("sa-%d", n), Status: WorkloadPending, Origin: OriginSelf, CreatedAt: created, UpdatedAt: created}
			}
			old := mk(0, t0.Add(-8*24*time.Hour))
			if err := s.CreateWorkloadLimited(ctx, old, 2); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateWorkloadLimited(ctx, mk(1, t0), 2); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateWorkloadLimited(ctx, mk(2, t0), 2); !errors.Is(err, ErrTooManyPending) {
				t.Fatalf("third pending: %v", err)
			}
			// An active workload is not limited and not counted.
			act := mk(3, t0)
			act.Status = WorkloadActive
			if err := s.CreateWorkloadLimited(ctx, act, 2); err != nil {
				t.Fatalf("active workload: %v", err)
			}
			if n, err := s.DeleteStalePendingWorkloads(ctx, t0.Add(-7*24*time.Hour)); err != nil || n != 1 {
				t.Fatalf("stale: %d %v", n, err)
			}
			if _, err := s.GetWorkload(ctx, old.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("stale workload survived: %v", err)
			}
			if got, _ := s.ListWorkloads(ctx, WorkloadFilter{Status: WorkloadPending}); len(got) != 1 {
				t.Fatalf("pending list: %d", len(got))
			}
			if got, _ := s.ListWorkloads(ctx, WorkloadFilter{Kind: WorkloadAgent, Limit: 1}); len(got) != 1 {
				t.Fatalf("limit: %d", len(got))
			}
		})
	}
}

func TestStoreExecProfileImmutableAndInUse(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 10)
			v2 := &ExecProfile{Name: f.prof.Name, Argv: []string{"/bin/deploy2"}, MaxRuntime: 60, CreatedBy: "kien"}
			if err := s.CreateExecProfileVersion(ctx, v2); err != nil || v2.Version != 2 {
				t.Fatalf("next version: %d %v", v2.Version, err)
			}
			// Immutable: the same (name, version) cannot be stored again.
			again := *f.prof
			again.Argv = []string{"/bin/evil"}
			if err := s.CreateExecProfile(ctx, &again); !errors.Is(err, ErrExists) {
				t.Fatalf("rewrite of v1: %v", err)
			}
			got, err := s.GetExecProfile(ctx, f.prof.Name, 1)
			if err != nil || !slices.Equal(got.Argv, []string{"/bin/deploy", "{service}"}) || got.Params["service"].Enum[1] != "api" {
				t.Fatalf("v1 changed: %+v %v", got, err)
			}
			if sh := (&ExecProfile{Name: "shell", MaxRuntime: 10, CreatedBy: "x"}); true {
				if err := s.CreateExecProfileVersion(ctx, sh); err != nil {
					t.Fatal(err)
				}
				if g, _ := s.GetExecProfile(ctx, "shell", 1); g.Argv != nil {
					t.Fatalf("shell profile has argv %v", g.Argv)
				}
			}
			if err := s.CreateExecProfile(ctx, &ExecProfile{Name: "bad", Version: 1, MaxRuntime: 0, CreatedBy: "x"}); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("invalid profile: %v", err)
			}
			if err := s.CreateExecProfile(ctx, &ExecProfile{Name: "bad", Version: 1, MaxRuntime: 5, CreatedBy: "x",
				Params: map[string]ExecParam{"p": {Enum: []string{"a"}, Regex: "x"}}}); !errors.Is(err, ErrInvalidProfile) {
				t.Fatalf("two constraints on one parameter: %v", err)
			}
			if err := s.DeleteExecProfile(ctx, f.prof.Name, 1); !errors.Is(err, ErrProfileInUse) {
				t.Fatalf("delete referenced profile: %v", err)
			}
			if err := s.DeleteExecProfile(ctx, f.prof.Name, 2); err != nil {
				t.Fatalf("delete unreferenced v2: %v", err)
			}
			if err := s.DeleteExecProfile(ctx, f.prof.Name, 2); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second delete: %v", err)
			}
			if _, _, err := s.DeleteWorkloadAccess(ctx, f.acc.ID, t0); err != nil {
				t.Fatal(err)
			}
			if err := s.DeleteExecProfile(ctx, f.prof.Name, 1); err != nil {
				t.Fatalf("delete after the entry is gone: %v", err)
			}
			if list, _ := s.ListExecProfiles(ctx); len(list) != 1 || list[0].Name != "shell" {
				t.Fatalf("list: %+v", list)
			}
		})
	}
}

func TestStoreWorkloadAccessCreateRules(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 20)
			mk := func(mod func(*WorkloadAccess)) error {
				a := *f.acc
				a.ID, a.Name = hexID(2900), "other"
				mod(&a)
				return s.CreateWorkloadAccess(ctx, &a)
			}
			if err := mk(func(a *WorkloadAccess) { a.Name = f.acc.Name }); !errors.Is(err, ErrExists) {
				t.Fatalf("dup (workload, name): %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.WorkloadID = hexID(9) }); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing workload: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.ServerID = hexID(9) }); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing server: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.Account = "ghost" }); !errors.Is(err, ErrNotFound) {
				t.Fatalf("account not on server: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.ProfileVersion = 9 }); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing profile version: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.Status = AccessApproved; a.ApprovedDigest = "x" }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("born approved: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.TTLSecs = 3600 }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("ttl: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.Sensitive = true; a.Profile, a.ProfileVersion = "", 0 }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("sensitive entry without profile: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) {
				a.Sensitive, a.TargetType, a.ServerID, a.Tag = true, TargetTag, "", "prod"
			}); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("sensitive entry on a tag: %v", err)
			}
			if err := mk(func(a *WorkloadAccess) { a.Profile, a.ProfileVersion = "", 0 }); err != nil {
				t.Fatalf("non-sensitive shell entry: %v", err)
			}
		})
	}
}

func TestStoreWorkloadApproveSingleVoteActivates(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 30)
			res, err := f.approve(t, "lan", nil)
			if err != nil || !res.Approved || !res.Activated || res.Votes != 1 || res.Required != 1 {
				t.Fatalf("approve: %+v %v", res, err)
			}
			a, _ := s.GetWorkloadAccess(ctx, f.acc.ID)
			w, _ := s.GetWorkload(ctx, f.w.ID)
			if a.Status != AccessApproved || a.ApprovedDigest != res.Digest || w.Status != WorkloadActive || w.ReviewDue == nil {
				t.Fatalf("state: %+v %+v", a, w)
			}
			votes, _ := s.ListWorkloadApprovals(ctx, f.acc.ID)
			if len(votes) != 1 || votes[0].AdminName != "lan" || votes[0].AdminSub != "sub-lan" || votes[0].SelfApproved || votes[0].Digest != res.Digest {
				t.Fatalf("votes: %+v", votes)
			}
			if ev, _ := s.QueryAudit(ctx, AuditFilter{Actions: []string{"workload.access.approve"}, Limit: 5}); len(ev) != 1 {
				t.Fatalf("audit events: %d", len(ev))
			}
			// Approved is final for a second approval.
			if _, err := f.approve(t, "minh", nil); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("approve of an approved entry: %v", err)
			}
		})
	}
}

func TestStoreWorkloadApproveRefusals(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 40)
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) { r.SeenDigest = "stale" }); !errors.Is(err, ErrDigestMismatch) {
				t.Fatalf("stale digest: %v", err)
			}
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) { r.AccessID = hexID(1) }); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown entry: %v", err)
			}
			if _, err := f.approve(t, "", func(r *ApproveRequest) { r.AdminSub, r.AdminName = "", "" }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("anonymous approver: %v", err)
			}
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) { r.Audit = nil }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("approval without audit: %v", err)
			}
			boom := errors.New("audit down")
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) {
				r.Audit = func(*ApprovalResult) (*AuditEvent, error) { return nil, boom }
			}); !errors.Is(err, boom) {
				t.Fatalf("audit failure: %v", err)
			}
			// Nothing changed after any refusal above.
			a, _ := s.GetWorkloadAccess(ctx, f.acc.ID)
			w, _ := s.GetWorkload(ctx, f.w.ID)
			if v, _ := s.ListWorkloadApprovals(ctx, f.acc.ID); a.Status != AccessPending || a.ApprovedDigest != "" || w.Status != WorkloadPending || len(v) != 0 {
				t.Fatalf("a refusal left state behind: %+v %+v %+v", a, w, v)
			}
			if ev, _ := s.QueryAudit(ctx, AuditFilter{Limit: 5}); len(ev) != 0 {
				t.Fatalf("audit written by a refused approval: %d", len(ev))
			}
			// An empty audit event is also a refusal.
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) {
				r.Audit = func(*ApprovalResult) (*AuditEvent, error) { return nil, nil }
			}); err == nil {
				t.Fatal("approval without audit event succeeded")
			}
			if a, _ := s.GetWorkloadAccess(ctx, f.acc.ID); a.Status != AccessPending {
				t.Fatalf("status %s", a.Status)
			}
		})
	}
}

func TestStoreWorkloadRejectBlocks(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 50)
			rej := func(sub string) (*ApprovalResult, error) {
				return s.RejectWorkloadAccess(ctx, &RejectRequest{AccessID: f.acc.ID, AdminSub: "sub-" + sub, AdminName: sub,
					Note: "no", SeenDigest: "x", Now: t0, Audit: audited("workload.access.reject")})
			}
			res, err := rej("lan")
			if err != nil || !res.Rejected || res.Access.Status != AccessRejected {
				t.Fatalf("reject: %+v %v", res, err)
			}
			if _, err := f.approve(t, "minh", nil); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("approve after reject: %v", err)
			}
			if _, err := rej("minh"); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("second reject: %v", err)
			}
			w, _ := s.GetWorkload(ctx, f.w.ID)
			if w.Status != WorkloadPending {
				t.Fatalf("rejecting an entry changed the workload: %s", w.Status)
			}
			if v, _ := s.ListWorkloadApprovals(ctx, f.acc.ID); len(v) != 1 || v[0].Decision != DecisionReject {
				t.Fatalf("votes: %+v", v)
			}
			// A rejected workload cannot be activated by a new entry's approval.
			if _, err := s.TransitionWorkloadStatus(ctx, f.w.ID, WorkloadPending, WorkloadRejected, t0); err != nil {
				t.Fatal(err)
			}
			a2 := *f.acc
			a2.ID, a2.Name = hexID(2950), "second"
			if err := s.CreateWorkloadAccess(ctx, &a2); err != nil {
				t.Fatal(err)
			}
			f.acc = &a2
			if _, err := f.approve(t, "lan", nil); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("approval on a rejected workload: %v", err)
			}
		})
	}
}

func TestStoreWorkloadSensitiveApprovals(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 60)
			if _, _, err := s.DeleteWorkloadAccess(ctx, f.acc.ID, t0); err != nil {
				t.Fatal(err)
			}
			sens := *f.acc
			sens.ID, sens.Name, sens.Sensitive = hexID(2960), "prod", true
			if err := s.CreateWorkloadAccess(ctx, &sens); err != nil {
				t.Fatal(err)
			}
			f.acc = &sens

			// Required 1: a note is mandatory, a self approval counts.
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) { r.Note = "ok" }); !errors.Is(err, ErrNoteTooShort) {
				t.Fatalf("short note: %v", err)
			}
			res, err := f.approve(t, "kien", nil) // kien owns the workload
			if err != nil || !res.Approved || !res.Vote.SelfApproved {
				t.Fatalf("self approval with required=1: %+v %v", res, err)
			}

			// Required 2: self approvals never count; two distinct admins do.
			sens2 := sens
			sens2.ID, sens2.Name = hexID(2961), "prod-2"
			if err := s.CreateWorkloadAccess(ctx, &sens2); err != nil {
				t.Fatal(err)
			}
			f.acc = &sens2
			two := func(r *ApproveRequest) { r.SensitiveRequired = 2 }
			res, err = f.approve(t, "kien", two)
			if err != nil || res.Approved || res.Votes != 0 || res.Required != 2 {
				t.Fatalf("self approval with required=2 counted: %+v %v", res, err)
			}
			if _, err := f.approve(t, "kien", two); !errors.Is(err, ErrAlreadyVoted) {
				t.Fatalf("same admin twice: %v", err)
			}
			res, err = f.approve(t, "lan", two)
			if err != nil || res.Approved || res.Votes != 1 {
				t.Fatalf("first real vote: %+v %v", res, err)
			}
			res, err = f.approve(t, "minh", two)
			if err != nil || !res.Approved || res.Votes != 2 {
				t.Fatalf("second real vote: %+v %v", res, err)
			}
			if got, _ := s.GetWorkloadAccess(ctx, sens2.ID); got.Status != AccessApproved {
				t.Fatalf("status %s", got.Status)
			}
		})
	}
}

func TestStoreWorkloadNarrowingInvalidatesOldVotes(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 70)
			sens := *f.acc
			sens.ID, sens.Name, sens.Sensitive = hexID(2970), "prod", true
			if err := s.CreateWorkloadAccess(ctx, &sens); err != nil {
				t.Fatal(err)
			}
			f.acc = &sens
			two := func(r *ApproveRequest) { r.SensitiveRequired = 2 }
			if res, err := f.approve(t, "lan", two); err != nil || res.Approved {
				t.Fatalf("first vote: %+v %v", res, err)
			}
			// minh narrows the TTL: his vote is for the narrowed content, lan's
			// vote was for the wider one and no longer counts.
			narrowed, err := s.GetWorkloadAccess(ctx, sens.ID)
			if err != nil {
				t.Fatal(err)
			}
			narrowed.TTLSecs = 120
			w, _ := s.GetWorkload(ctx, f.w.ID)
			seen := testDigest(w, narrowed, f.prof)
			res, err := f.approve(t, "minh", func(r *ApproveRequest) {
				two(r)
				r.SeenDigest = seen
				r.Narrow = func(cur *WorkloadAccess) (*WorkloadAccess, error) { cur.TTLSecs = 120; return cur, nil }
			})
			if err != nil || res.Approved || res.Votes != 1 || res.Access.TTLSecs != 120 {
				t.Fatalf("narrowing vote: %+v %v", res, err)
			}
			if got, _ := s.GetWorkloadAccess(ctx, sens.ID); got.TTLSecs != 120 || got.Status != AccessPending {
				t.Fatalf("stored: %+v", got)
			}
			// lan approves the narrowed content: now two votes carry the digest.
			res, err = f.approve(t, "lan", two)
			if err != nil || !res.Approved || res.Votes != 2 {
				t.Fatalf("re-vote on the narrowed content: %+v %v", res, err)
			}

			// A narrowing the callback refuses, or one that is not valid, changes nothing.
			g := *f.acc
			g.ID, g.Name, g.Sensitive = hexID(2971), "stg2", false
			if err := s.CreateWorkloadAccess(ctx, &g); err != nil {
				t.Fatal(err)
			}
			f.acc = &g
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) {
				r.Narrow = func(*WorkloadAccess) (*WorkloadAccess, error) { return nil, errors.New("widening") }
			}); !errors.Is(err, ErrNarrowing) {
				t.Fatalf("refused narrowing: %v", err)
			}
			if _, err := f.approve(t, "lan", func(r *ApproveRequest) {
				r.Narrow = func(cur *WorkloadAccess) (*WorkloadAccess, error) { cur.TTLSecs = 5; return cur, nil }
			}); !errors.Is(err, ErrNarrowing) {
				t.Fatalf("narrowing to an invalid TTL: %v", err)
			}
			if got, _ := s.GetWorkloadAccess(ctx, g.ID); got.TTLSecs != 300 || got.Status != AccessPending {
				t.Fatalf("a refused narrowing changed the entry: %+v", got)
			}
		})
	}
}

func TestStoreWorkloadConcurrentApprovals(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 80)
			sens := *f.acc
			sens.ID, sens.Name, sens.Sensitive = hexID(2980), "prod", true
			if err := s.CreateWorkloadAccess(ctx, &sens); err != nil {
				t.Fatal(err)
			}
			f.acc = &sens
			w, _ := s.GetWorkload(ctx, f.w.ID)
			cur, _ := s.GetWorkloadAccess(ctx, sens.ID)
			seen := testDigest(w, cur, f.prof)

			const admins, required = 8, 3
			var wg sync.WaitGroup
			var mu sync.Mutex
			approved := 0
			for i := 0; i < admins; i++ {
				wg.Add(1)
				go func() {
					defer wg.Done()
					res, err := s.ApproveWorkloadAccess(ctx, &ApproveRequest{AccessID: sens.ID, AdminSub: fmt.Sprintf("sub-a%d", i),
						AdminName: fmt.Sprintf("a%d", i), Note: "reviewed in detail", SeenDigest: seen, SensitiveRequired: required,
						SensitiveMinNote: 10, Digest: testDigest, ReviewDue: t0.Add(time.Hour), Now: t0, Audit: audited("workload.access.approve")})
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err == nil && res.Approved:
						approved++
					case err == nil:
					case errors.Is(err, ErrWrongStatus): // lost the race after approval
					default:
						t.Errorf("admin %d: %v", i, err)
					}
				}()
			}
			wg.Wait()
			if approved != 1 {
				t.Fatalf("%d approvals reported the transition, want exactly 1", approved)
			}
			got, _ := s.GetWorkloadAccess(ctx, sens.ID)
			votes, _ := s.ListWorkloadApprovals(ctx, sens.ID)
			if got.Status != AccessApproved || len(votes) < required {
				t.Fatalf("status %s with %d votes", got.Status, len(votes))
			}
			// One audit event per committed vote, none for the refused ones.
			if ev, _ := s.QueryAudit(ctx, AuditFilter{Actions: []string{"workload.access.approve"}, Limit: 50}); len(ev) != len(votes) {
				t.Fatalf("%d audit events for %d votes", len(ev), len(votes))
			}
		})
	}
}

func TestStoreWorkloadRevocation(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 90)
			if _, err := f.approve(t, "lan", nil); err != nil {
				t.Fatal(err)
			}
			live := t0.Add(10 * time.Minute)
			principal := f.server.Name + ":deploy"
			other := newWLFixture(t, s, 91) // another workload: its certs must not be touched
			workloadCert(t, s, 9001, f.w, live, principal)
			workloadCert(t, s, 9002, f.w, t0.Add(-time.Minute), principal) // expired: not "newly" revoked
			workloadCert(t, s, 9003, other.w, live, principal)

			// Suspend revokes only this workload's live certs.
			n, err := s.TransitionWorkloadStatus(ctx, f.w.ID, WorkloadActive, WorkloadSuspended, t0)
			if err != nil || n != 1 {
				t.Fatalf("suspend: %d %v", n, err)
			}
			if got, _ := s.RevokedSerials(ctx, t0); !slices.Equal(got, []uint64{9001}) {
				t.Fatalf("revoked after suspend: %v", got)
			}
			if _, err := s.TransitionWorkloadStatus(ctx, f.w.ID, WorkloadActive, WorkloadSuspended, t0); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("suspend twice: %v", err)
			}
			if n, err := s.TransitionWorkloadStatus(ctx, f.w.ID, WorkloadSuspended, WorkloadActive, t0); err != nil || n != 0 {
				t.Fatalf("resume: %d %v", n, err)
			}

			// Revoking an entry revokes certs too.
			workloadCert(t, s, 9004, f.w, live, principal)
			if n, err := s.RevokeWorkloadAccess(ctx, f.acc.ID, t0); err != nil || n != 1 {
				t.Fatalf("revoke access: %d %v", n, err)
			}
			if a, _ := s.GetWorkloadAccess(ctx, f.acc.ID); a.Status != AccessRevoked {
				t.Fatalf("status %s", a.Status)
			}
			if _, err := s.RevokeWorkloadAccess(ctx, f.acc.ID, t0); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("revoke twice: %v", err)
			}
			if _, err := f.approve(t, "minh", nil); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("approve a revoked entry: %v", err)
			}

			// Re-binding the identity returns the workload to pending and revokes.
			workloadCert(t, s, 9005, f.w, live, principal)
			upd := *f.w
			upd.Subject = "repo:evgcorp/other:ref:refs/heads/main"
			rebound, n, err := s.UpdateWorkload(ctx, &upd, t0)
			if err != nil || !rebound || n != 1 {
				t.Fatalf("rebind: %v %d %v", rebound, n, err)
			}
			if w, _ := s.GetWorkload(ctx, f.w.ID); w.Status != WorkloadPending || w.Subject != upd.Subject {
				t.Fatalf("after rebind: %+v", w)
			}
			// Editing only the description keeps the status and revokes nothing.
			desc := upd
			desc.Description = "new text"
			if rebound, n, err := s.UpdateWorkload(ctx, &desc, t0); err != nil || rebound || n != 0 {
				t.Fatalf("description edit: %v %d %v", rebound, n, err)
			}
			// Taking another workload's identity is refused.
			clash := upd
			clash.Subject = other.w.Subject
			if _, _, err := s.UpdateWorkload(ctx, &clash, t0); !errors.Is(err, ErrExists) {
				t.Fatalf("identity clash: %v", err)
			}

			// Deleting the workload revokes and cascades.
			workloadCert(t, s, 9006, f.w, live, principal)
			dw, n, err := s.DeleteWorkload(ctx, f.w.ID, t0)
			if err != nil || dw.ID != f.w.ID || n != 1 {
				t.Fatalf("delete workload: %+v %d %v", dw, n, err)
			}
			if _, err := s.GetWorkloadAccess(ctx, f.acc.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("entry survived its workload: %v", err)
			}
			if v, _ := s.ListWorkloadApprovals(ctx, f.acc.ID); len(v) != 0 {
				t.Fatalf("votes survived: %+v", v)
			}
			got, _ := s.RevokedSerials(ctx, t0)
			slices.Sort(got)
			if !slices.Equal(got, []uint64{9001, 9004, 9005, 9006}) { // never 9003 (other workload)
				t.Fatalf("revoked: %v", got)
			}

			// DeleteWorkloadAccess revokes and removes.
			workloadCert(t, s, 9007, other.w, live, principal)
			if _, n, err := s.DeleteWorkloadAccess(ctx, other.acc.ID, t0); err != nil || n != 2 { // 9003 and 9007
				t.Fatalf("delete access: %d %v", n, err)
			}
		})
	}
}

func TestStoreWorkloadAccessFollowsServers(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 100)
			grp := &ServerGroup{ID: hexID(1100), Name: "wl-grp", CreatedBy: "x", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServerGroup(ctx, grp); err != nil {
				t.Fatal(err)
			}
			ga := *f.acc
			ga.ID, ga.Name, ga.TargetType, ga.ServerID, ga.GroupID = hexID(2990), "grp", TargetServerGroup, "", grp.ID
			ga.Profile, ga.ProfileVersion = "", 0
			ta := ga
			ta.ID, ta.Name, ta.TargetType, ta.GroupID, ta.Tag = hexID(2991), "tag", TargetTag, "", "staging"
			for _, a := range []*WorkloadAccess{&ga, &ta} {
				if err := s.CreateWorkloadAccess(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			workloadCert(t, s, 9100, f.w, t0.Add(time.Hour), f.server.Name+":deploy")

			// Removing the account deletes the entry on that server and revokes by principal.
			upd := *f.server
			upd.Accounts = []string{"root"}
			upd.UpdatedAt = t0
			plan := func(before, after *Server) []string { return nil }
			if _, err := s.UpdateServer(ctx, &upd, t0, plan); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetWorkloadAccess(ctx, f.acc.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("entry survived the removal of its account: %v", err)
			}
			if got, _ := s.RevokedSerials(ctx, t0); !slices.Equal(got, []uint64{9100}) {
				t.Fatalf("cert of the removed account: %v", got)
			}
			// Deleting the group deletes group entries; the tag entry stays.
			if _, _, err := s.DeleteServerGroup(ctx, grp.ID, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetWorkloadAccess(ctx, ga.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("group entry survived the group: %v", err)
			}
			if _, err := s.GetWorkloadAccess(ctx, ta.ID); err != nil {
				t.Fatalf("tag entry vanished: %v", err)
			}

			// Deleting a server deletes its entries.
			g := newWLFixture(t, s, 101)
			if _, _, err := s.DeleteServer(ctx, g.server.ID, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetWorkloadAccess(ctx, g.acc.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("entry survived its server: %v", err)
			}
			if _, err := s.GetWorkload(ctx, g.w.ID); err != nil {
				t.Fatalf("workload deleted with a server: %v", err)
			}
		})
	}
}
