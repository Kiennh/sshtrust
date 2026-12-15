package registry

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"
	"unicode/utf8"
)

type profileKey struct {
	name    string
	version int
}

// dropWorkloadAccessLocked deletes (with their votes) the access entries for
// which drop returns true: the in-memory counterpart of the ON DELETE CASCADE
// of workload_access (server, account and group removal). Live certs need no
// extra work: server and account removal revoke them by principal. Caller
// holds m.mu for writing.
func (m *MemoryStore) dropWorkloadAccessLocked(drop func(a *WorkloadAccess) bool) {
	for id, a := range m.waccess {
		if drop(a) {
			delete(m.waccess, id)
			delete(m.wvotes, id)
		}
	}
}

// revokeWorkloadCertsLocked revokes the live certs of workload id and returns
// how many were newly revoked. Caller holds m.mu for writing.
func (m *MemoryStore) revokeWorkloadCertsLocked(id string, now time.Time) int64 {
	var n int64
	for _, c := range m.certs {
		if c.OwnerSub == WorkloadOwnerSub(id) && !m.certRevokedLocked(c) && c.ValidUntil.After(now) {
			c.Revoked = true
			n++
		}
	}
	return n
}

// revokeWorkloadCoveredLocked revokes the live certs of the workload of entry a
// that carry '<s>:<a.Account>' (nothing if s lacks the account): server s is
// leaving the entry's group or tag. It records the principal in *principals
// when non-nil. Caller holds m.mu for writing.
func (m *MemoryStore) revokeWorkloadCoveredLocked(a *WorkloadAccess, s *Server, now time.Time, principals *[]string) int64 {
	if !s.HasAccount(a.Account) {
		return 0
	}
	p := serverPrincipal(s.Name, a.Account)
	if principals != nil {
		*principals = addPrincipal(*principals, p)
	}
	var n int64
	for _, c := range m.certs {
		if c.OwnerSub == WorkloadOwnerSub(a.WorkloadID) && !m.certRevokedLocked(c) && c.ValidUntil.After(now) && slices.Contains(c.Principals, p) {
			c.Revoked = true
			n++
		}
	}
	return n
}

func (m *MemoryStore) workloadIdentityTakenLocked(issuer, subject, exceptID string) bool {
	for _, o := range m.workloads {
		if o.ID != exceptID && o.Issuer == issuer && o.Subject == subject {
			return true
		}
	}
	return false
}

func (m *MemoryStore) workloadNameTakenLocked(name string) bool {
	for _, o := range m.workloads {
		if o.Name == name {
			return true
		}
	}
	return false
}

func (m *MemoryStore) createWorkloadLocked(w *Workload, maxPending int) error {
	if !validWorkload(w) {
		return ErrInvalidWorkload
	}
	if _, ok := m.workloads[w.ID]; ok || m.workloadNameTakenLocked(w.Name) || m.workloadIdentityTakenLocked(w.Issuer, w.Subject, "") {
		return ErrExists
	}
	if w.Status == WorkloadPending && maxPending > 0 {
		n := 0
		for _, o := range m.workloads {
			if o.Status == WorkloadPending {
				n++
			}
		}
		if n >= maxPending {
			return ErrTooManyPending
		}
	}
	cp := cloneWorkload(w)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	if cp.UpdatedAt.IsZero() {
		cp.UpdatedAt = cp.CreatedAt
	}
	m.workloads[w.ID] = cp
	return nil
}

func (m *MemoryStore) CreateWorkload(_ context.Context, w *Workload) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createWorkloadLocked(w, 0)
}

func (m *MemoryStore) CreateWorkloadLimited(_ context.Context, w *Workload, maxPending int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.createWorkloadLocked(w, maxPending)
}

func (m *MemoryStore) GetWorkload(_ context.Context, id string) (*Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	w, ok := m.workloads[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneWorkload(w), nil
}

func (m *MemoryStore) GetWorkloadByIdentity(_ context.Context, issuer, subject string) (*Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, w := range m.workloads {
		if w.Issuer == issuer && w.Subject == subject {
			return cloneWorkload(w), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) GetWorkloadForRecheck(ctx context.Context, id string) (*Workload, error) {
	return m.GetWorkload(ctx, id)
}

func (m *MemoryStore) ListWorkloads(_ context.Context, f WorkloadFilter) ([]*Workload, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Workload
	for _, w := range m.workloads {
		if (f.Status != "" && w.Status != f.Status) || (f.Kind != "" && w.Kind != f.Kind) || (f.Owner != "" && w.Owner != f.Owner) {
			continue
		}
		out = append(out, cloneWorkload(w))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *MemoryStore) UpdateWorkload(_ context.Context, w *Workload, now time.Time) (bool, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.workloads[w.ID]
	if !ok {
		return false, 0, ErrNotFound
	}
	next := cloneWorkload(cur)
	next.Description, next.Owner, next.SourceCIDRs = w.Description, w.Owner, slices.Clone(w.SourceCIDRs)
	next.Issuer, next.Subject, next.Claims = w.Issuer, w.Subject, cloneWorkload(w).Claims
	if !validWorkload(next) {
		return false, 0, ErrInvalidWorkload
	}
	if m.workloadIdentityTakenLocked(next.Issuer, next.Subject, next.ID) {
		return false, 0, ErrExists
	}
	rebound := cur.Issuer != next.Issuer || cur.Subject != next.Subject || !mapsEqual(cur.Claims, next.Claims)
	var revoked int64
	if rebound {
		next.Status = WorkloadPending
	}
	if rebound || !sameStringSet(cur.SourceCIDRs, next.SourceCIDRs) {
		revoked = m.revokeWorkloadCertsLocked(cur.ID, now)
		// Votes of pending and approved entries were cast on the old terms:
		// none may count again if the terms come back (W5-M1).
		for _, a := range m.waccess {
			if a.WorkloadID == cur.ID && (a.Status == AccessApproved || a.Status == AccessPending) {
				a.Status, a.ApprovedDigest = AccessPending, ""
				delete(m.wvotes, a.ID)
			}
		}
	}
	next.UpdatedAt = now
	m.workloads[cur.ID] = next
	return rebound, revoked, nil
}

func mapsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func (m *MemoryStore) TransitionWorkloadStatus(_ context.Context, id string, from, to WorkloadStatus, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workloads[id]
	if !ok {
		return 0, ErrNotFound
	}
	if w.Status != from {
		return 0, ErrWrongStatus
	}
	w.Status, w.UpdatedAt = to, now
	if from == WorkloadPending && to == WorkloadSuspended {
		w.ReviewDue = nil // L4: see the PostgreSQL implementation
	}
	if to == WorkloadActive {
		return 0, nil
	}
	return m.revokeWorkloadCertsLocked(id, now), nil
}

func (m *MemoryStore) TouchWorkload(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if w, ok := m.workloads[id]; ok {
		w.LastSeenAt = &at
	}
	return nil
}

func (m *MemoryStore) DeleteWorkload(_ context.Context, id string, now time.Time) (*Workload, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.workloads[id]
	if !ok {
		return nil, 0, ErrNotFound
	}
	revoked := m.revokeWorkloadCertsLocked(id, now)
	m.dropWorkloadAccessLocked(func(a *WorkloadAccess) bool { return a.WorkloadID == id })
	delete(m.workloads, id)
	return w, revoked, nil
}

func (m *MemoryStore) DeleteStalePendingWorkloads(_ context.Context, cutoff time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for id, w := range m.workloads {
		if w.Status == WorkloadPending && w.ReviewDue == nil && w.CreatedAt.Before(cutoff) {
			m.dropWorkloadAccessLocked(func(a *WorkloadAccess) bool { return a.WorkloadID == id })
			delete(m.workloads, id)
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) ReviewOverdueWorkloads(_ context.Context, now time.Time) ([]*WorkloadReview, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*WorkloadReview
	for _, w := range m.workloads {
		if reviewOverdue(w, now) && w.ReviewDue != nil {
			w.Status, w.UpdatedAt = WorkloadPending, now
			m.demoteApprovedLocked(w.ID, "")
			out = append(out, &WorkloadReview{Workload: cloneWorkload(w), RevokedCerts: m.revokeWorkloadCertsLocked(w.ID, now)})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Workload.ID < out[j].Workload.ID })
	return out, nil
}

// demoteApprovedLocked returns the approved entries of a workload (except
// keep) to pending and clears their digest (M1).
func (m *MemoryStore) demoteApprovedLocked(workloadID, keep string) {
	for _, a := range m.waccess {
		if a.WorkloadID == workloadID && a.ID != keep && a.Status == AccessApproved {
			a.Status, a.ApprovedDigest = AccessPending, ""
			delete(m.wvotes, a.ID) // stale votes must not count towards the next approval (W5-M1)
		}
	}
}

func (m *MemoryStore) ExpireWorkloadAccess(_ context.Context, now time.Time) ([]*WorkloadAccess, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []*WorkloadAccess
	for _, a := range m.waccess {
		if (a.Status == AccessPending || a.Status == AccessApproved) && a.ExpiresAt != nil && !a.ExpiresAt.After(now) {
			a.Status = AccessRevoked
			out = append(out, cloneAccess(a))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ---- exec profiles ----

func (m *MemoryStore) CreateExecProfile(_ context.Context, p *ExecProfile) error {
	if !validProfile(p) {
		return ErrInvalidProfile
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	k := profileKey{p.Name, p.Version}
	if _, ok := m.profiles[k]; ok {
		return ErrExists
	}
	cp := cloneProfile(p)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	m.profiles[k] = cp
	return nil
}

func (m *MemoryStore) CreateExecProfileVersion(_ context.Context, p *ExecProfile) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	next := 1
	for k := range m.profiles {
		if k.name == p.Name && k.version >= next {
			next = k.version + 1
		}
	}
	cp := cloneProfile(p)
	cp.Version = next
	if !validProfile(cp) {
		return ErrInvalidProfile
	}
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	m.profiles[profileKey{p.Name, next}] = cp
	p.Version = next
	return nil
}

func (m *MemoryStore) GetExecProfile(_ context.Context, name string, version int) (*ExecProfile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	p, ok := m.profiles[profileKey{name, version}]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneProfile(p), nil
}

func (m *MemoryStore) ListExecProfiles(_ context.Context) ([]*ExecProfile, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*ExecProfile, 0, len(m.profiles))
	for _, p := range m.profiles {
		out = append(out, cloneProfile(p))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Version < out[j].Version
	})
	return out, nil
}

func (m *MemoryStore) DeleteExecProfile(_ context.Context, name string, version int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k := profileKey{name, version}
	if _, ok := m.profiles[k]; !ok {
		return ErrNotFound
	}
	for _, a := range m.waccess {
		if a.Profile == name && a.ProfileVersion == version {
			return ErrProfileInUse
		}
	}
	delete(m.profiles, k)
	return nil
}

// ---- access entries ----

func (m *MemoryStore) CreateWorkloadAccess(ctx context.Context, a *WorkloadAccess) error {
	return m.CreateWorkloadAccessLimited(ctx, a, 0)
}

func (m *MemoryStore) CreateWorkloadAccessLimited(_ context.Context, a *WorkloadAccess, maxPending int) error {
	if !validAccess(a) || a.Status != AccessPending || a.ApprovedDigest != "" {
		return ErrInvalidAccess
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.workloads[a.WorkloadID]; !ok {
		return ErrNotFound
	}
	switch a.Target() {
	case TargetServer:
		if s, ok := m.servers[a.ServerID]; !ok || !s.HasAccount(a.Account) {
			return ErrNotFound
		}
	case TargetServerGroup:
		if _, ok := m.groups[a.GroupID]; !ok {
			return ErrNotFound
		}
	}
	if a.Profile != "" {
		if _, ok := m.profiles[profileKey{a.Profile, a.ProfileVersion}]; !ok {
			return ErrNotFound
		}
	}
	if _, ok := m.waccess[a.ID]; ok {
		return ErrExists
	}
	for _, o := range m.waccess {
		if o.WorkloadID == a.WorkloadID && o.Name == a.Name {
			return ErrExists
		}
	}
	if maxPending > 0 {
		n := 0
		for _, o := range m.waccess {
			if o.WorkloadID == a.WorkloadID && o.Status == AccessPending {
				n++
			}
		}
		if n >= maxPending {
			return ErrTooManyPending
		}
	}
	cp := cloneAccess(a)
	if cp.CreatedAt.IsZero() {
		cp.CreatedAt = time.Now()
	}
	m.waccess[a.ID] = cp
	return nil
}

func (m *MemoryStore) GetWorkloadAccess(_ context.Context, id string) (*WorkloadAccess, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	a, ok := m.waccess[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneAccess(a), nil
}

func (m *MemoryStore) GetWorkloadAccessForRecheck(ctx context.Context, id string) (*WorkloadAccess, error) {
	return m.GetWorkloadAccess(ctx, id)
}

func (m *MemoryStore) ListWorkloadAccess(_ context.Context, f WorkloadAccessFilter) ([]*WorkloadAccess, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*WorkloadAccess
	for _, a := range m.waccess {
		if (f.WorkloadID != "" && a.WorkloadID != f.WorkloadID) || (f.Status != "" && a.Status != f.Status) {
			continue
		}
		out = append(out, cloneAccess(a))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out, nil
}

func (m *MemoryStore) ListWorkloadApprovals(_ context.Context, accessID string) ([]*WorkloadApproval, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.votesLocked(accessID), nil
}

func (m *MemoryStore) votesLocked(accessID string) []*WorkloadApproval {
	out := make([]*WorkloadApproval, 0, len(m.wvotes[accessID]))
	for _, v := range m.wvotes[accessID] {
		cp := *v
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].AdminSub < out[j].AdminSub
	})
	return out
}

func (m *MemoryStore) profileOfLocked(a *WorkloadAccess) (*ExecProfile, error) {
	if a.Profile == "" {
		return nil, nil
	}
	p, ok := m.profiles[profileKey{a.Profile, a.ProfileVersion}]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneProfile(p), nil
}

func (m *MemoryStore) ApproveWorkloadAccess(_ context.Context, req *ApproveRequest) (*ApprovalResult, error) {
	if err := checkApproveArgs(req); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stored, ok := m.waccess[req.AccessID]
	if !ok {
		return nil, ErrNotFound
	}
	w, ok := m.workloads[stored.WorkloadID]
	if !ok {
		return nil, ErrNotFound
	}
	if stored.Status != AccessPending || w.Status == WorkloadRejected {
		return nil, ErrWrongStatus
	}
	// Work on copies; commit only after every check, including the audit.
	a := cloneAccess(stored)
	if req.Narrow != nil {
		n, err := req.Narrow(cloneAccess(a))
		if err != nil {
			return nil, errors.Join(ErrNarrowing, err)
		}
		if err := checkNarrowed(a, n); err != nil {
			return nil, err
		}
		applyNarrowing(a, n)
	}
	if a.ExpiresAt != nil && !a.ExpiresAt.After(req.Now) {
		return nil, ErrAccessExpired
	}
	prof, err := m.profileOfLocked(a)
	if err != nil {
		return nil, err
	}
	digest := req.Digest(cloneWorkload(w), cloneAccess(a), prof)
	if digest == "" || digest != req.SeenDigest {
		return nil, ErrDigestMismatch
	}
	required := requiredApprovals(a, req.SensitiveRequired)
	if a.Sensitive && utf8.RuneCountInString(req.Note) < req.SensitiveMinNote {
		return nil, ErrNoteTooShort
	}
	if prev, ok := m.wvotes[a.ID][req.AdminSub]; ok && prev.Decision == DecisionApprove && prev.Digest == digest {
		return nil, ErrAlreadyVoted
	}
	vote := &WorkloadApproval{AccessID: a.ID, AdminSub: req.AdminSub, AdminName: req.AdminName, Decision: DecisionApprove,
		Note: req.Note, Digest: digest, SelfApproved: selfApproval(req.AdminName, w, a), CreatedAt: req.Now}
	votes := 1
	if !countsToward(vote, digest, required) {
		votes = 0
	}
	for sub, v := range m.wvotes[a.ID] {
		if sub != req.AdminSub && countsToward(v, digest, required) {
			votes++
		}
	}
	res := &ApprovalResult{Access: a, Workload: cloneWorkload(w), Vote: vote, Votes: votes, Required: required, Digest: digest}
	if votes >= required {
		a.Status, a.ApprovedDigest = AccessApproved, digest
		res.Approved = true
		if w.Status == WorkloadPending {
			res.Workload.Status, res.Workload.UpdatedAt = WorkloadActive, req.Now
			rd := req.ReviewDue
			res.Workload.ReviewDue = &rd
			res.Activated = true
		} else if reviewOverdue(w, req.Now) {
			m.demoteApprovedLocked(w.ID, a.ID)
			res.Workload.UpdatedAt = req.Now
			rd := req.ReviewDue
			res.Workload.ReviewDue = &rd
			res.Renewed = true
		}
	}
	e, err := req.Audit(res)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, errors.New("registry: workload approve: no audit event")
	}
	if !m.appendAuditLocked(e) {
		return nil, errors.New("registry: workload approve: audit event not stored (duplicate idempotency key)")
	}
	m.waccess[a.ID] = cloneAccess(a)
	if m.wvotes[a.ID] == nil {
		m.wvotes[a.ID] = map[string]*WorkloadApproval{}
	}
	vcp := *vote
	m.wvotes[a.ID][req.AdminSub] = &vcp
	if res.Activated || res.Renewed {
		m.workloads[w.ID] = cloneWorkload(res.Workload)
	}
	return res, nil
}

func (m *MemoryStore) RejectWorkloadAccess(_ context.Context, req *RejectRequest) (*ApprovalResult, error) {
	if err := checkRejectArgs(req); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	stored, ok := m.waccess[req.AccessID]
	if !ok {
		return nil, ErrNotFound
	}
	w, ok := m.workloads[stored.WorkloadID]
	if !ok {
		return nil, ErrNotFound
	}
	if stored.Status != AccessPending {
		return nil, ErrWrongStatus
	}
	a := cloneAccess(stored)
	digest := req.SeenDigest
	if req.Digest != nil {
		prof, err := m.profileOfLocked(a)
		if err != nil {
			return nil, err
		}
		digest = req.Digest(cloneWorkload(w), cloneAccess(a), prof)
	}
	a.Status = AccessRejected
	vote := &WorkloadApproval{AccessID: a.ID, AdminSub: req.AdminSub, AdminName: req.AdminName, Decision: DecisionReject,
		Note: req.Note, Digest: digest, SelfApproved: selfApproval(req.AdminName, w, a), CreatedAt: req.Now}
	res := &ApprovalResult{Access: a, Workload: cloneWorkload(w), Vote: vote, Rejected: true, Digest: digest}
	e, err := req.Audit(res)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, errors.New("registry: workload reject: no audit event")
	}
	if !m.appendAuditLocked(e) {
		return nil, errors.New("registry: workload reject: audit event not stored (duplicate idempotency key)")
	}
	m.waccess[a.ID] = cloneAccess(a)
	if m.wvotes[a.ID] == nil {
		m.wvotes[a.ID] = map[string]*WorkloadApproval{}
	}
	vcp := *vote
	m.wvotes[a.ID][req.AdminSub] = &vcp
	return res, nil
}

func (m *MemoryStore) RevokeWorkloadAccess(_ context.Context, id string, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.waccess[id]
	if !ok {
		return 0, ErrNotFound
	}
	if a.Status != AccessPending && a.Status != AccessApproved {
		return 0, ErrWrongStatus
	}
	a.Status = AccessRevoked
	return m.revokeWorkloadCertsLocked(a.WorkloadID, now), nil
}

func (m *MemoryStore) DeleteWorkloadAccess(_ context.Context, id string, now time.Time) (*WorkloadAccess, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.waccess[id]
	if !ok {
		return nil, 0, ErrNotFound
	}
	revoked := m.revokeWorkloadCertsLocked(a.WorkloadID, now)
	delete(m.waccess, id)
	delete(m.wvotes, id)
	return a, revoked, nil
}
