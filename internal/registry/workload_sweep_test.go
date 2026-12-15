package registry

import (
	"context"
	"testing"
	"time"
)

// ReviewOverdueWorkloads sends an overdue active workload back to pending and
// revokes its certs; the pending sweep never deletes it (it was active once).
func TestReviewOverdueWorkloadsGoesPendingAndKeepsHistory(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 480, nil, nil)
			if _, err := f.voteOn(t, "lan", "", 1); err != nil { // active, review due t0+90d
				t.Fatal(err)
			}
			workloadCert(t, s, 9301, f.w, t0.Add(100*24*time.Hour), f.server.Name+":deploy")
			if rv, err := s.ReviewOverdueWorkloads(ctx, t0.Add(89*24*time.Hour)); err != nil || len(rv) != 0 {
				t.Fatalf("not yet due: %v %v", rv, err)
			}
			due := t0.Add(91 * 24 * time.Hour)
			rv, err := s.ReviewOverdueWorkloads(ctx, due)
			if err != nil || len(rv) != 1 || rv[0].Workload.ID != f.w.ID || rv[0].Workload.Status != WorkloadPending || rv[0].RevokedCerts != 1 {
				t.Fatalf("review: %+v %v", rv, err)
			}
			if rv, _ := s.ReviewOverdueWorkloads(ctx, due); len(rv) != 0 {
				t.Fatalf("second sweep repeated the transition: %v", rv)
			}
			if n, err := s.DeleteStalePendingWorkloads(ctx, due.Add(24*time.Hour)); err != nil || n != 0 {
				t.Fatalf("a workload that was active must not be dropped as stale: %d %v", n, err)
			}
			got, _ := s.GetWorkload(ctx, f.w.ID)
			if got.Status != WorkloadPending {
				t.Fatalf("status %s", got.Status)
			}
		})
	}
}

func TestExpireWorkloadAccessClosesExpiredEntries(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 490, nil, nil)
			soon := t0.Add(2 * time.Hour)
			second := *f.acc
			second.ID, second.Name, second.ExpiresAt, second.CreatedAt = hexID(2590), "jit", &soon, t0.Add(time.Minute)
			if err := s.CreateWorkloadAccess(ctx, &second); err != nil {
				t.Fatal(err)
			}
			if got, err := s.ExpireWorkloadAccess(ctx, t0.Add(time.Hour)); err != nil || len(got) != 0 {
				t.Fatalf("early: %v %v", got, err)
			}
			got, err := s.ExpireWorkloadAccess(ctx, soon)
			if err != nil || len(got) != 1 || got[0].ID != second.ID || got[0].Status != AccessRevoked {
				t.Fatalf("expire: %+v %v", got, err)
			}
			if again, _ := s.ExpireWorkloadAccess(ctx, soon.Add(time.Hour)); len(again) != 0 {
				t.Fatalf("second sweep: %v", again)
			}
			if e, _ := s.GetWorkloadAccess(ctx, f.acc.ID); e.Status != AccessPending {
				t.Fatalf("entry without expiry changed: %s", e.Status)
			}
		})
	}
}

// A change of identity or source CIDRs changes the digest of everything the
// workload was approved for: approved entries go back to pending (and certs are
// revoked) so they can be reviewed again; a description edit changes nothing.
func TestUpdateWorkloadReopensApprovedEntries(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 500, nil, nil)
			if _, err := f.voteOn(t, "lan", "", 1); err != nil {
				t.Fatal(err)
			}
			workloadCert(t, s, 9401, f.w, time.Now().Add(time.Hour), f.server.Name+":deploy")
			w, _ := s.GetWorkload(ctx, f.w.ID)
			desc := *w
			desc.Description = "edited"
			if _, n, err := s.UpdateWorkload(ctx, &desc, t0); err != nil || n != 0 {
				t.Fatalf("description: %d %v", n, err)
			}
			if a, _ := s.GetWorkloadAccess(ctx, f.acc.ID); a.Status != AccessApproved || a.ApprovedDigest == "" {
				t.Fatalf("a description edit reopened the entry: %+v", a)
			}
			cidr := desc
			cidr.SourceCIDRs = []string{"10.1.0.0/16"}
			rebound, n, err := s.UpdateWorkload(ctx, &cidr, time.Now())
			if err != nil || rebound || n != 1 {
				t.Fatalf("cidr change: rebound=%v revoked=%d %v", rebound, n, err)
			}
			a, _ := s.GetWorkloadAccess(ctx, f.acc.ID)
			if a.Status != AccessPending || a.ApprovedDigest != "" {
				t.Fatalf("entry not reopened: %+v", a)
			}
			if got, _ := s.GetWorkload(ctx, f.w.ID); got.Status != WorkloadActive {
				t.Fatalf("a CIDR change must not deactivate the workload: %s", got.Status)
			}
		})
	}
}
