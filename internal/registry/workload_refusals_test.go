package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// Refusal and edge-case tables for workload access (docs/vi/dev/plans/agent-clients.md,
// section 10). They run on the memory store and, when SSHTRUST_TEST_PG_DSN is
// set, on PostgreSQL through stores(). Fixtures use n in 400..499 so their IDs
// do not clash with newWLFixture callers in workload_test.go.

// mkEntry builds a dev server, a profile and a pending workload with one
// pending entry, like newWLFixture, but lets the caller set the workload and
// entry fields first (CreatedBy, Owner, RequestedBy, ...).
func mkEntry(t *testing.T, s Store, n int, mw func(*Workload), ma func(*WorkloadAccess)) *wlFixture {
	t.Helper()
	ctx := context.Background()
	sv := &Server{ID: hexID(n), Name: fmt.Sprintf("rf-srv-%d", n), Hostname: fmt.Sprintf("rf-srv-%d", n), Port: 22, Env: EnvDev,
		Accounts: []string{"deploy", "root"}, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	pr := &ExecProfile{Name: fmt.Sprintf("rf-prof-%d", n), Argv: []string{"/bin/deploy", "{service}"},
		Params: map[string]ExecParam{"service": {Enum: []string{"web", "api"}}}, MaxRuntime: 600, CreatedBy: "kien"}
	if err := s.CreateExecProfileVersion(ctx, pr); err != nil || pr.Version != 1 {
		t.Fatalf("profile: v%d %v", pr.Version, err)
	}
	w := &Workload{ID: hexID(n + 1000), Name: fmt.Sprintf("rf-%d", n), Kind: WorkloadCI, Owner: "kien", CreatedBy: "kien",
		Issuer: "github", Subject: fmt.Sprintf("repo:evgcorp/rf-%d:ref:refs/heads/main", n),
		Claims: map[string]string{"job_workflow_ref": "evgcorp/rf/.github/workflows/d.yml@refs/heads/main"},
		Status: WorkloadPending, Origin: OriginSelf, CreatedAt: t0, UpdatedAt: t0}
	if mw != nil {
		mw(w)
	}
	if err := s.CreateWorkload(ctx, w); err != nil {
		t.Fatal(err)
	}
	a := &WorkloadAccess{ID: hexID(n + 2000), WorkloadID: w.ID, Name: "stg", TargetType: TargetServer, ServerID: sv.ID,
		Account: "deploy", Profile: pr.Name, ProfileVersion: 1, TTLSecs: 300, Status: AccessPending, Reason: "why",
		RequestedBy: "workload", CreatedAt: t0}
	if ma != nil {
		ma(a)
	}
	if err := s.CreateWorkloadAccess(ctx, a); err != nil {
		t.Fatal(err)
	}
	return &wlFixture{s: s, server: sv, w: w, prof: pr, acc: a}
}

// voteOn approves f.acc as admin with the digest the admin saw now.
func (f *wlFixture) voteOn(t *testing.T, admin, note string, required int) (*ApprovalResult, error) {
	t.Helper()
	return f.approve(t, admin, func(r *ApproveRequest) {
		r.Note, r.SensitiveRequired = note, required
	})
}

// Self approval counts every identity that created, owns or requested the work
// (the owner is a claim of the workload, so it is compared, not trusted). A
// self approval is flagged, and with two or more required it does not count.
func TestStoreWorkloadSelfApprovalIdentities(t *testing.T) {
	cases := []struct {
		name, admin string
		createdBy   string
		owner       string
		requestedBy string
		self        bool
	}{
		{name: "creator", admin: "lan", createdBy: "lan", owner: "kien", requestedBy: "workload", self: true},
		{name: "owner", admin: "lan", createdBy: "minh", owner: "lan", requestedBy: "workload", self: true},
		{name: "requester", admin: "lan", createdBy: "minh", owner: "kien", requestedBy: "lan", self: true},
		{name: "stranger", admin: "lan", createdBy: "minh", owner: "kien", requestedBy: "workload", self: false},
	}
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			for i, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					n := 400 + i*3
					f := mkEntry(t, s, n, func(w *Workload) { w.CreatedBy, w.Owner = c.createdBy, c.owner },
						func(a *WorkloadAccess) { a.RequestedBy = c.requestedBy })
					// Non-sensitive, one approval: approved, flagged when self.
					res, err := f.voteOn(t, c.admin, "", 1)
					if err != nil || res == nil || !res.Approved || res.Vote.SelfApproved != c.self {
						t.Fatalf("single approval (want self=%v): %+v %v", c.self, res, err)
					}
					// Sensitive with two required: a self vote never counts.
					sf := mkEntry(t, s, n+1, func(w *Workload) { w.CreatedBy, w.Owner = c.createdBy, c.owner },
						func(a *WorkloadAccess) { a.RequestedBy, a.Sensitive = c.requestedBy, true })
					res, err = sf.voteOn(t, c.admin, "reviewed in detail", 2)
					if err != nil {
						t.Fatal(err)
					}
					wantVotes := 1
					if c.self {
						wantVotes = 0
					}
					if res.Approved || res.Votes != wantVotes || res.Vote.SelfApproved != c.self {
						t.Fatalf("sensitive x2: votes=%d approved=%v self=%v, want votes=%d", res.Votes, res.Approved, res.Vote.SelfApproved, wantVotes)
					}
				})
			}
		})
	}
}

// Note length of sensitive entries as the store enforces it: at least
// SensitiveMinNote runes after the caller trims it (the meaningful-character
// rule lives in policy.ValidApprovalNote), at most 500 runes in total.
func TestStoreWorkloadApprovalNoteRules(t *testing.T) {
	cases := []struct {
		name string
		note string
		err  error // nil = accepted
	}{
		{"9 runes", "abcdefghi", ErrNoteTooShort},
		{"10 runes", "abcdefghij", nil},
		{"10 digits", "0123456789", nil},
		{"500 runes", strings.Repeat("a", 500), nil},
		{"501 runes", strings.Repeat("a", 501), ErrInvalidAccess},
	}
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			for i, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					f := mkEntry(t, s, 420+i, nil, func(a *WorkloadAccess) { a.Sensitive = true })
					_, err := f.voteOn(t, "lan", c.note, 1)
					if c.err == nil && err != nil {
						t.Fatalf("refused: %v", err)
					}
					if c.err != nil && !errors.Is(err, c.err) {
						t.Fatalf("error %v, want %v", err, c.err)
					}
					if c.err != nil {
						if a, _ := s.GetWorkloadAccess(context.Background(), f.acc.ID); a.Status != AccessPending {
							t.Fatalf("refused note still approved the entry: %s", a.Status)
						}
					}
				})
			}
			// A non-sensitive entry needs no note at all.
			f := mkEntry(t, s, 440, nil, nil)
			if res, err := f.voteOn(t, "lan", "", 1); err != nil || !res.Approved {
				t.Fatalf("non-sensitive without note: %+v %v", res, err)
			}
		})
	}
}

// Rejection is final: a rejected or revoked entry cannot be approved or
// rejected again, and an approved entry cannot be rejected afterwards.
func TestStoreWorkloadRejectFinality(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			ok := mkEntry(t, s, 441, nil, nil)
			if _, err := ok.voteOn(t, "lan", "", 1); err != nil {
				t.Fatal(err)
			}
			rej := func(f *wlFixture, admin string) error {
				_, err := s.RejectWorkloadAccess(ctx, &RejectRequest{AccessID: f.acc.ID, AdminSub: "sub-" + admin, AdminName: admin,
					Note: "no", SeenDigest: "x", Now: t0, Audit: audited("workload.access.reject")})
				return err
			}
			if err := rej(ok, "minh"); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("reject of an approved entry: %v", err)
			}
			if a, _ := s.GetWorkloadAccess(ctx, ok.acc.ID); a.Status != AccessApproved {
				t.Fatalf("status %s after refused reject", a.Status)
			}

			rev := mkEntry(t, s, 442, nil, nil)
			if _, err := rev.voteOn(t, "lan", "", 1); err != nil {
				t.Fatal(err)
			}
			if _, err := s.RevokeWorkloadAccess(ctx, rev.acc.ID, t0); err != nil {
				t.Fatal(err)
			}
			if err := rej(rev, "minh"); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("reject of a revoked entry: %v", err)
			}
			if _, err := rev.voteOn(t, "minh", "", 1); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("approve of a revoked entry: %v", err)
			}
		})
	}
}

// A pending workload left past pending_ttl is deleted with its entries; an
// approval that arrives afterwards finds nothing and changes nothing.
func TestStoreWorkloadApprovalAfterPendingTTL(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 443, nil, nil)
			seen := testDigest(f.w, f.acc, f.prof)
			if n, err := s.DeleteStalePendingWorkloads(ctx, t0.Add(time.Hour)); err != nil || n != 1 {
				t.Fatalf("stale sweep: %d %v", n, err)
			}
			_, err := s.ApproveWorkloadAccess(ctx, &ApproveRequest{AccessID: f.acc.ID, AdminSub: "sub-lan", AdminName: "lan",
				Note: "looked at it carefully", SeenDigest: seen, SensitiveRequired: 1, SensitiveMinNote: 10, Digest: testDigest,
				ReviewDue: t0.Add(90 * 24 * time.Hour), Now: t0.Add(2 * time.Hour), Audit: audited("workload.access.approve")})
			if !errors.Is(err, ErrNotFound) {
				t.Fatalf("approval after pending_ttl: %v", err)
			}
			if _, err := s.GetWorkloadAccess(ctx, f.acc.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("entry survived its workload: %v", err)
			}
		})
	}
}

// Approving an entry never resumes a suspended workload, and a workload that
// is already active keeps its review date (review is per workload).
func TestStoreWorkloadApprovalDoesNotResumeWorkload(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 444, nil, nil)
			first, err := f.voteOn(t, "lan", "", 1)
			if err != nil || !first.Activated || first.Workload.ReviewDue == nil {
				t.Fatalf("first approval: %+v %v", first, err)
			}
			review := *first.Workload.ReviewDue

			// Second entry on the active workload: no activation, review kept.
			second := *f.acc
			second.ID, second.Name, second.CreatedAt = hexID(2544), "second", t0.Add(time.Minute)
			if err := s.CreateWorkloadAccess(ctx, &second); err != nil {
				t.Fatal(err)
			}
			f.acc = &second
			res, err := f.approve(t, "minh", func(r *ApproveRequest) { r.Now = t0.Add(2 * time.Minute) })
			if err != nil || !res.Approved || res.Activated {
				t.Fatalf("second approval on an active workload: %+v %v", res, err)
			}
			if w, _ := s.GetWorkload(ctx, f.w.ID); w.ReviewDue == nil || !w.ReviewDue.Equal(review) {
				t.Fatalf("review date changed by a second entry: %v, was %v", w.ReviewDue, review)
			}

			// Suspended workload: a new entry's approval leaves it suspended.
			if _, err := s.TransitionWorkloadStatus(ctx, f.w.ID, WorkloadActive, WorkloadSuspended, t0); err != nil {
				t.Fatal(err)
			}
			third := second
			third.ID, third.Name = hexID(2545), "third"
			if err := s.CreateWorkloadAccess(ctx, &third); err != nil {
				t.Fatal(err)
			}
			f.acc = &third
			res, err = f.approve(t, "minh", nil)
			if err != nil || !res.Approved || res.Activated {
				t.Fatalf("approval on a suspended workload: %+v %v", res, err)
			}
			if w, _ := s.GetWorkload(ctx, f.w.ID); w.Status != WorkloadSuspended {
				t.Fatalf("approval resumed a suspended workload: %s", w.Status)
			}
		})
	}
}

// The post-issuance re-check reads the state a concurrent suspension or entry
// revocation left behind; a cert recorded in that window can then be revoked.
func TestStoreWorkloadRecheckSeesConcurrentChange(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 445, nil, nil)
			if _, err := f.voteOn(t, "lan", "", 1); err != nil {
				t.Fatal(err)
			}
			// The decision happened while active; then the workload is suspended
			// before the cert is recorded, so the sweep found nothing to revoke.
			if n, err := s.TransitionWorkloadStatus(ctx, f.w.ID, WorkloadActive, WorkloadSuspended, t0); err != nil || n != 0 {
				t.Fatalf("suspend: %d %v", n, err)
			}
			live := time.Now().Add(10 * time.Minute) // RevokeCertsForOwner compares with the wall clock on PostgreSQL
			workloadCert(t, s, 9445, f.w, live, f.server.Name+":deploy")
			if got, _ := s.RevokedSerials(ctx, t0); len(got) != 0 {
				t.Fatalf("sweep revoked before the cert existed: %v", got)
			}
			// The recheck sees the suspension; the handler then revokes the owner's certs.
			cur, err := s.GetWorkloadForRecheck(ctx, f.w.ID)
			if err != nil || cur.Status != WorkloadSuspended {
				t.Fatalf("recheck: %+v %v", cur, err)
			}
			if err := s.RevokeCertsForOwner(ctx, WorkloadOwnerSub(f.w.ID)); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.RevokedSerials(ctx, t0); len(got) != 1 || got[0] != 9445 {
				t.Fatalf("revoked after recheck: %v", got)
			}

			// Same for the entry: revoked between decision and recheck.
			g := mkEntry(t, s, 446, nil, nil)
			if _, err := g.voteOn(t, "lan", "", 1); err != nil {
				t.Fatal(err)
			}
			if _, err := s.RevokeWorkloadAccess(ctx, g.acc.ID, t0); err != nil {
				t.Fatal(err)
			}
			cur2, err := s.GetWorkloadAccessForRecheck(ctx, g.acc.ID)
			if err != nil || cur2.Status != AccessRevoked {
				t.Fatalf("entry recheck: %+v %v", cur2, err)
			}
			if _, err := s.GetWorkloadForRecheck(ctx, hexID(9999)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("recheck of unknown workload: %v", err)
			}
			if _, err := s.GetWorkloadAccessForRecheck(ctx, hexID(9999)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("recheck of unknown entry: %v", err)
			}
		})
	}
}

func TestStoreWorkloadTouchAndListAccess(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 447, nil, nil)
			seen := t0.Add(5 * time.Minute)
			if err := s.TouchWorkload(ctx, f.w.ID, seen); err != nil {
				t.Fatal(err)
			}
			if w, _ := s.GetWorkload(ctx, f.w.ID); w.LastSeenAt == nil || !w.LastSeenAt.Equal(seen) {
				t.Fatalf("last_seen_at: %v", w.LastSeenAt)
			}
			if err := s.TouchWorkload(ctx, hexID(9998), seen); err != nil {
				t.Fatalf("touch of a gone workload must not fail: %v", err)
			}

			// Entries of one workload, ordered by (created_at, id), filterable by status.
			b := *f.acc
			b.ID, b.Name, b.CreatedAt = hexID(2547), "later", t0.Add(time.Hour)
			if err := s.CreateWorkloadAccess(ctx, &b); err != nil {
				t.Fatal(err)
			}
			all, err := s.ListWorkloadAccess(ctx, WorkloadAccessFilter{WorkloadID: f.w.ID})
			if err != nil || len(all) != 2 || all[0].ID != f.acc.ID || all[1].ID != b.ID {
				t.Fatalf("list by workload: %d %v", len(all), err)
			}
			if _, err := s.RejectWorkloadAccess(ctx, &RejectRequest{AccessID: f.acc.ID, AdminSub: "sub-lan", AdminName: "lan",
				Note: "no", SeenDigest: "x", Now: t0, Audit: audited("workload.access.reject")}); err != nil {
				t.Fatal(err)
			}
			pend, _ := s.ListWorkloadAccess(ctx, WorkloadAccessFilter{Status: AccessPending})
			rej, _ := s.ListWorkloadAccess(ctx, WorkloadAccessFilter{Status: AccessRejected})
			if len(pend) != 1 || pend[0].ID != b.ID || len(rej) != 1 || rej[0].ID != f.acc.ID {
				t.Fatalf("by status: pending=%d rejected=%d", len(pend), len(rej))
			}
		})
	}
}

// ValidWorkloadName is the one name rule shared by workloads, entries and profiles.
func TestValidWorkloadNameBoundaries(t *testing.T) {
	cases := map[string]bool{
		"a":                     true,
		"web-deploy-1":          true,
		"0":                     true,
		strings.Repeat("a", 41): true,
		strings.Repeat("a", 42): false,
		"":                      false,
		"-a":                    false,
		"A":                     false,
		"a_b":                   false,
		"a b":                   false,
		"a/b":                   false,
		"ünï":                   false,
	}
	for name, want := range cases {
		if got := ValidWorkloadName(name); got != want {
			t.Errorf("ValidWorkloadName(%q) = %v, want %v", name, got, want)
		}
	}
}

// Field limits of workloads and entries (mirror the CHECK constraints): a
// value at the limit is stored, one past it is refused.
func TestStoreWorkloadFieldLimits(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 448, nil, nil)
			idx := 0
			newWorkload := func(mod func(*Workload)) error {
				idx++
				w := *f.w
				w.ID, w.Name, w.Subject = hexID(2600+idx), fmt.Sprintf("lim-%d", idx), fmt.Sprintf("lim-sub-%d", idx)
				mod(&w)
				return s.CreateWorkload(ctx, &w)
			}
			if err := newWorkload(func(w *Workload) { w.Description = strings.Repeat("é", 1000) }); err != nil {
				t.Fatalf("description at 1000 runes: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.Description = strings.Repeat("é", 1001) }); !errors.Is(err, ErrInvalidWorkload) {
				t.Fatalf("description 1001 runes: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.Owner = strings.Repeat("o", 200) }); err != nil {
				t.Fatalf("owner at 200: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.Owner = strings.Repeat("o", 201) }); !errors.Is(err, ErrInvalidWorkload) {
				t.Fatalf("owner 201: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.Subject = strings.Repeat("s", 513) }); !errors.Is(err, ErrInvalidWorkload) {
				t.Fatalf("subject 513: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.SourceCIDRs = cidrs(33) }); !errors.Is(err, ErrInvalidWorkload) {
				t.Fatalf("33 source CIDRs: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.SourceCIDRs = cidrs(32) }); err != nil {
				t.Fatalf("32 source CIDRs: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.Kind = "service" }); !errors.Is(err, ErrInvalidWorkload) {
				t.Fatalf("unknown kind: %v", err)
			}
			if err := newWorkload(func(w *Workload) { w.Origin = "import" }); !errors.Is(err, ErrInvalidWorkload) {
				t.Fatalf("unknown origin: %v", err)
			}

			// Entries: TTL bounds 60..900 seconds, reason at most 500 runes.
			accIdx := 0
			newAccess := func(mod func(*WorkloadAccess)) error {
				accIdx++
				a := *f.acc
				a.ID, a.Name = hexID(2700+accIdx), fmt.Sprintf("lim-acc-%d", accIdx)
				mod(&a)
				return s.CreateWorkloadAccess(ctx, &a)
			}
			for ttl, ok := range map[int]bool{59: false, 60: true, 900: true, 901: false} {
				err := newAccess(func(a *WorkloadAccess) { a.TTLSecs = ttl })
				if ok != (err == nil) {
					t.Errorf("ttl %d: accepted=%v err=%v", ttl, err == nil, err)
				}
			}
			if err := newAccess(func(a *WorkloadAccess) { a.Reason = strings.Repeat("r", 500) }); err != nil {
				t.Fatalf("reason at 500: %v", err)
			}
			if err := newAccess(func(a *WorkloadAccess) { a.Reason = strings.Repeat("r", 501) }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("reason 501: %v", err)
			}
			if err := newAccess(func(a *WorkloadAccess) { a.RequestedBy = "" }); !errors.Is(err, ErrInvalidAccess) {
				t.Fatalf("entry without a requester: %v", err)
			}
		})
	}
}

// cidrs returns n distinct /32 prefixes.
func cidrs(n int) []string {
	out := make([]string, 0, n)
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf("10.0.%d.%d/32", i/250, i%250+1))
	}
	return out
}

// A sensitive entry must name one server explicitly with a fixed profile: the
// store refuses a tag or group target, and a shell (no profile), at creation.
func TestStoreWorkloadSensitiveNeedsExplicitServer(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 449, nil, nil)
			grp := &ServerGroup{ID: hexID(1449), Name: "rf-grp-449", CreatedBy: "x", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServerGroup(ctx, grp); err != nil {
				t.Fatal(err)
			}
			for i, mod := range []func(a *WorkloadAccess){
				func(a *WorkloadAccess) { a.TargetType, a.ServerID, a.Tag = TargetTag, "", "prod" },
				func(a *WorkloadAccess) { a.TargetType, a.ServerID, a.GroupID = TargetServerGroup, "", grp.ID },
				func(a *WorkloadAccess) { a.Profile, a.ProfileVersion = "", 0 },
			} {
				a := *f.acc
				a.ID, a.Name, a.Sensitive = hexID(2800+i), fmt.Sprintf("sens-%d", i), true
				mod(&a)
				if err := s.CreateWorkloadAccess(ctx, &a); !errors.Is(err, ErrInvalidAccess) {
					t.Fatalf("sensitive variant %d accepted: %v", i, err)
				}
			}
			// The explicit server with the profile is accepted.
			ok := *f.acc
			ok.ID, ok.Name, ok.Sensitive = hexID(2803), "sens-ok", true
			if err := s.CreateWorkloadAccess(ctx, &ok); err != nil {
				t.Fatalf("explicit sensitive entry: %v", err)
			}
		})
	}
}
