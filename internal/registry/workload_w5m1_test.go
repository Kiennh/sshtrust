package registry

import (
	"context"
	"errors"
	"testing"
	"time"
)

// W5-M1: votes cast before a demotion (lapsed review, CIDR change, rebind)
// never count toward the next approval; the original approvers can vote again.
func TestDemotionInvalidatesOldVotes(t *testing.T) {
	sens := func(a *WorkloadAccess) { a.Sensitive = true }
	later := t0.Add(100 * 24 * time.Hour)
	atLater := func(r *ApproveRequest) {
		r.SensitiveRequired, r.Now, r.ReviewDue = 2, later, later.Add(90*24*time.Hour)
	}
	two := func(r *ApproveRequest) { r.SensitiveRequired = 2 }
	approveTwo := func(t *testing.T, f *wlFixture) {
		t.Helper()
		if _, err := f.approve(t, "lan", two); err != nil {
			t.Fatal(err)
		}
		if res, err := f.approve(t, "minh", two); err != nil || !res.Approved {
			t.Fatalf("A+B: %+v %v", res, err)
		}
	}
	for name, s := range stores(t) {
		t.Run(name+"/lapsed-review-sweep", func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 600, nil, sens)
			approveTwo(t, f)
			if rv, err := s.ReviewOverdueWorkloads(ctx, later); err != nil || len(rv) != 1 {
				t.Fatalf("sweep: %v %v", rv, err)
			}
			// Only B approves again: A's old vote must not count.
			res, err := f.approve(t, "minh", atLater)
			if err != nil || res.Approved || res.Votes != 1 {
				t.Fatalf("B alone reopened it: %+v %v", res, err)
			}
			res, err = f.approve(t, "lan", atLater) // the first approver is not ErrAlreadyVoted
			if err != nil || !res.Approved || res.Votes != 2 {
				t.Fatalf("A again: %+v %v", res, err)
			}
		})
		t.Run(name+"/lapsed-review-renewed-by-other-entry", func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 610, nil, sens)
			approveTwo(t, f)
			second := *f.acc
			second.ID, second.Name, second.CreatedAt = hexID(2611), "second", t0.Add(time.Minute)
			if err := s.CreateWorkloadAccess(ctx, &second); err != nil {
				t.Fatal(err)
			}
			first := f.acc
			f.acc = &second
			if _, err := f.approve(t, "lan", atLater); err != nil {
				t.Fatal(err)
			}
			if res, err := f.approve(t, "minh", atLater); err != nil || !res.Approved || !res.Renewed {
				t.Fatalf("second entry: %+v %v", res, err)
			}
			f.acc = first
			res, err := f.approve(t, "minh", atLater)
			if err != nil || res.Approved || res.Votes != 1 {
				t.Fatalf("B alone reopened the demoted entry: %+v %v", res, err)
			}
		})
		t.Run(name+"/cidr-change-and-back", func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 620, nil, sens)
			if _, err := f.approve(t, "lan", two); err != nil {
				t.Fatal(err)
			}
			w, _ := s.GetWorkload(ctx, f.w.ID)
			orig := w.SourceCIDRs
			w.SourceCIDRs = []string{"10.9.0.0/16"}
			if _, _, err := s.UpdateWorkload(ctx, w, t0); err != nil {
				t.Fatal(err)
			}
			w.SourceCIDRs = orig
			if _, _, err := s.UpdateWorkload(ctx, w, t0); err != nil {
				t.Fatal(err)
			}
			res, err := f.approve(t, "minh", two)
			if err != nil || res.Approved || res.Votes != 1 {
				t.Fatalf("stale vote of A counted after CIDR round trip: %+v %v", res, err)
			}
			if _, err := f.approve(t, "lan", two); errors.Is(err, ErrAlreadyVoted) || err != nil {
				t.Fatalf("A cannot vote again: %v", err)
			}
		})
		t.Run(name+"/rebind-and-back", func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 630, nil, sens)
			approveTwo(t, f)
			w, _ := s.GetWorkload(ctx, f.w.ID)
			orig := w.Subject
			w.Subject = "repo:evgcorp/other:ref:refs/heads/main"
			if _, _, err := s.UpdateWorkload(ctx, w, t0); err != nil {
				t.Fatal(err)
			}
			w.Subject = orig
			if _, _, err := s.UpdateWorkload(ctx, w, t0); err != nil {
				t.Fatal(err)
			}
			res, err := f.approve(t, "minh", two)
			if err != nil || res.Approved || res.Votes != 1 {
				t.Fatalf("old votes revived by rebind round trip: %+v %v", res, err)
			}
		})
	}
}
