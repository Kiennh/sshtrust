package server

import (
	"context"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Workload housekeeping (docs 4.1 step 3, 4.4). Everything here only CLOSES
// things; nothing renews or opens access, and no administrator decision is
// ever taken on their behalf:
//   - workloads pending for pending_ttl and never approved are deleted;
//   - an active workload past review_due goes back to pending (its certs are
//     revoked); only an administrator's approval reopens it;
//   - entries past expires_at are closed (revoked).
//
// Signing never depends on the sweep: policy.DecideWorkload already refuses an
// overdue workload or an expired entry, so a late sweep only delays the audit
// trail and the cleanup. Every replica may run it: each step is conditional.

// auditSystem stores an event raised by the CA itself (no request).
func (s *Server) auditSystem(ctx context.Context, e registry.AuditEvent) {
	e.Source, e.At, e.Result = registry.SourceCA, s.Now(), registry.ResultOK
	e.ActorUsername = "ca"
	e.Detail = capDetail(e.Detail)
	if _, err := s.Store.AppendAudit(ctx, &e); err != nil {
		s.Log.Error("audit write failed", "action", e.Action, "target", e.TargetID, "err", err)
		return
	}
	s.Log.Info("audit", auditAttrs(&e)...)
}

// SweepWorkloads runs the housekeeping once.
func (s *Server) SweepWorkloads(ctx context.Context) error {
	s.defaults()
	if !s.workloadOn() {
		return nil
	}
	now := s.Now()
	reviews, err := s.Store.ReviewOverdueWorkloads(ctx, now)
	for _, rv := range reviews {
		s.auditSystem(ctx, registry.AuditEvent{Action: api.ActionWorkloadUpdate, TargetType: "workload", TargetID: rv.Workload.ID,
			Detail: map[string]any{"name": rv.Workload.Name, "reason": "review_due", "status": registry.WorkloadPending, "revoked_certs": rv.RevokedCerts}})
	}
	if err != nil {
		return err
	}
	expired, err := s.Store.ExpireWorkloadAccess(ctx, now)
	for _, a := range expired {
		wl, gerr := s.Store.GetWorkload(ctx, a.WorkloadID)
		if gerr != nil {
			continue
		}
		s.auditSystem(ctx, registry.AuditEvent{Action: api.ActionWorkloadAccessExpire, TargetType: "workload_access", TargetID: a.ID,
			Detail: s.accessAuditDetail(wl, a, map[string]any{"reason": "expires_at"})})
	}
	if err != nil {
		return err
	}
	n, err := s.Store.DeleteStalePendingWorkloads(ctx, now.Add(-s.Workload.PendingTTL))
	if n > 0 {
		s.auditSystem(ctx, registry.AuditEvent{Action: api.ActionWorkloadDelete, TargetType: "workload",
			Detail: map[string]any{"reason": "pending_ttl", "deleted": n}})
	}
	return err
}

// RunWorkloadSweep runs SweepWorkloads every interval until ctx ends.
func (s *Server) RunWorkloadSweep(ctx context.Context, interval time.Duration) {
	s.defaults()
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := s.SweepWorkloads(ctx); err != nil && ctx.Err() == nil {
			s.Log.Error("workload sweep failed", "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
