package registry

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Regression tests for defects found while writing the workload refusal tests
// (fixed: approval renews an overdue review_due, approval refuses an entry
// that is already expired).

// An active workload whose review_due has passed cannot sign
// (DecideWorkload refuses), and an administrator's approval of a new entry
// reopens it by renewing review_due (docs 4.2 and 4.4: "chỉ admin duyệt lại
// (phiếu mới, digest mới) mới mở lại"). ApproveWorkloadAccess used to set
// review_due only when it activated a PENDING workload.
func TestApprovalReopensOverdueReview(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 460, nil, nil)
			if _, err := f.voteOn(t, "lan", "", 1); err != nil { // activates, review due in 90 days
				t.Fatal(err)
			}
			second := *f.acc
			second.ID, second.Name, second.CreatedAt = hexID(2560), "second", t0.Add(time.Minute)
			if err := s.CreateWorkloadAccess(ctx, &second); err != nil {
				t.Fatal(err)
			}
			// 100 days later the review is overdue; minh approves a new entry.
			later := t0.Add(100 * 24 * time.Hour)
			w, _ := s.GetWorkload(ctx, f.w.ID)
			seen := testDigest(w, &second, f.prof)
			res, err := s.ApproveWorkloadAccess(ctx, &ApproveRequest{AccessID: second.ID, AdminSub: "sub-minh", AdminName: "minh",
				Note: "looked at it carefully", SeenDigest: seen, SensitiveRequired: 1, SensitiveMinNote: 10, Digest: testDigest,
				ReviewDue: later.Add(90 * 24 * time.Hour), Now: later, Audit: audited("workload.access.approve")})
			if err != nil || !res.Approved {
				t.Fatalf("approval: %+v %v", res, err)
			}
			got, _ := s.GetWorkload(ctx, f.w.ID)
			if got.ReviewDue == nil || !got.ReviewDue.After(later) {
				t.Fatalf("review_due still %v after an approval at %v: the workload can never sign again", got.ReviewDue, later)
			}
		})
	}
}

// An approval refuses an entry whose expires_at has passed at approval time,
// including one that was narrowed to an expiry already in the past.
func TestApproveRefusesExpiredEntry(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := mkEntry(t, s, 470, nil, nil)
			past := t0.Add(-time.Hour)
			w, _ := s.GetWorkload(ctx, f.w.ID)
			narrowed := *f.acc
			narrowed.ExpiresAt = &past
			_, err := s.ApproveWorkloadAccess(ctx, &ApproveRequest{AccessID: f.acc.ID, AdminSub: "sub-minh", AdminName: "minh",
				Note: "looked at it carefully", SeenDigest: testDigest(w, &narrowed, f.prof), SensitiveRequired: 1, SensitiveMinNote: 10,
				Digest: testDigest, Narrow: func(*WorkloadAccess) (*WorkloadAccess, error) { return &narrowed, nil },
				ReviewDue: t0.Add(90 * 24 * time.Hour), Now: t0, Audit: audited("workload.access.approve")})
			if !errors.Is(err, ErrAccessExpired) {
				t.Fatalf("err = %v, want ErrAccessExpired", err)
			}
			got, _ := s.GetWorkloadAccess(ctx, f.acc.ID)
			if got.Status != AccessPending || got.ExpiresAt != nil {
				t.Fatalf("entry changed by a refused approval: %+v", got)
			}
		})
	}
}
