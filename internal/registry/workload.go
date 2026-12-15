package registry

import (
	"context"
	"errors"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"time"
	"unicode/utf8"
)

// Workload access (docs/vi/dev/plans/agent-clients.md): SSH for CI runners and
// AI agents. Three tables hold the state: workloads (an identity proven by a
// token), exec_profiles (immutable, versioned commands) and workload_access
// (what a workload may do), plus workload_approvals (who approved it).
//
// The store never decides policy. It enforces the structural rules that must
// hold even for a buggy caller: one vote per administrator, a conditional
// pending -> approved transition inside the vote's transaction, immutable
// profiles, and revocation of live certificates in the same transaction as
// every change that takes access away.

// WorkloadCertOwnerPrefix is the prefix of issued_certs.owner_sub of a
// workload's certificates: "workload:<workload id>".
const WorkloadCertOwnerPrefix = "workload:"

// WorkloadOwnerSub returns issued_certs.owner_sub for workload id.
func WorkloadOwnerSub(id string) string { return WorkloadCertOwnerPrefix + id }

type WorkloadKind string

const (
	WorkloadCI    WorkloadKind = "ci"
	WorkloadAgent WorkloadKind = "agent"
)

type WorkloadStatus string

const (
	WorkloadPending   WorkloadStatus = "pending"
	WorkloadActive    WorkloadStatus = "active"
	WorkloadSuspended WorkloadStatus = "suspended"
	WorkloadRejected  WorkloadStatus = "rejected"
)

type WorkloadOrigin string

const (
	OriginSelf  WorkloadOrigin = "self"  // enrolled by the workload itself
	OriginAdmin WorkloadOrigin = "admin" // registered in advance by an administrator
)

// WorkloadNamePattern is the format of workload, access entry and exec
// profile names.
const WorkloadNamePattern = `^[a-z0-9][a-z0-9-]{0,40}$`

var workloadNameRe = regexp.MustCompile(WorkloadNamePattern)

// ValidWorkloadName reports whether name is a well-formed workload / access /
// profile name.
func ValidWorkloadName(name string) bool { return workloadNameRe.MatchString(name) }

// Workload is an identity allowed to ask for SSH certificates once approved.
// Name, Description, Owner come from the workload (untrusted claims); Issuer,
// Subject and SeenClaims come from a token the CA verified.
type Workload struct {
	ID          string
	Name        string
	Kind        WorkloadKind
	Description string
	Owner       string // claimed preferred_username of the person responsible
	Issuer      string // issuer name in workload.issuers
	Subject     string // verified `sub`, matched exactly
	// Claims: extra pinned claims, matched exactly (strings only).
	Claims map[string]string
	// SeenClaims: sanitized snapshot of verified claims at enrollment.
	SeenClaims  map[string]string
	SourceCIDRs []string
	Status      WorkloadStatus
	Origin      WorkloadOrigin
	CreatedBy   string // admin username (origin admin) or ""
	ReviewDue   *time.Time
	LastSeenAt  *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type AccessStatus string

const (
	AccessPending  AccessStatus = "pending"
	AccessApproved AccessStatus = "approved"
	AccessRejected AccessStatus = "rejected"
	AccessRevoked  AccessStatus = "revoked"
)

// WorkloadAccess is one entry of what a workload may do: servers (target),
// account, profile, TTL and source addresses.
type WorkloadAccess struct {
	ID         string
	WorkloadID string
	Name       string
	TargetType TargetType // server | server_group | tag
	ServerID   string
	GroupID    string
	Tag        string
	Account    string
	// Profile / ProfileVersion: "" / 0 = free shell (never sensitive).
	Profile        string
	ProfileVersion int
	TTLSecs        int
	SourceCIDRs    []string
	Sensitive      bool // computed by the CA from servers/account/profile
	ExpiresAt      *time.Time
	Reason         string // claimed, untrusted
	Status         AccessStatus
	ApprovedDigest string
	RequestedBy    string // "workload" or an admin username
	CreatedAt      time.Time
}

// Target returns the target type, TargetServer for "".
func (a *WorkloadAccess) Target() TargetType {
	if a.TargetType == "" {
		return TargetServer
	}
	return a.TargetType
}

// Covers reports whether s is within the entry's target (account ignored).
func (a *WorkloadAccess) Covers(s *Server) bool {
	g := Grant{TargetType: a.Target(), ServerID: a.ServerID, GroupID: a.GroupID, Tag: a.Tag}
	return g.Covers(s)
}

// ActiveAt reports whether the entry has not expired at now.
func (a *WorkloadAccess) ActiveAt(now time.Time) bool {
	return a.ExpiresAt == nil || a.ExpiresAt.After(now)
}

// ExecProfile is an immutable command definition: a changed profile is a new
// version. Argv nil = interactive shell.
type ExecProfile struct {
	Name        string
	Version     int
	Description string
	Argv        []string
	// Params: parameter name -> constraint, as JSON ({"enum":[...]} or
	// {"regex":"..."}); interpreted by sshtrust-node and by policy.
	Params     map[string]ExecParam
	PTY        bool
	MaxRuntime int // seconds, 1..3600
	CreatedBy  string
	CreatedAt  time.Time
}

// ExecParam constrains one profile parameter: exactly one of Enum / Regex.
type ExecParam struct {
	Enum  []string `json:"enum,omitempty"`
	Regex string   `json:"regex,omitempty"`
}

// WorkloadApproval is one administrator's decision on an access entry.
type WorkloadApproval struct {
	AccessID  string
	AdminSub  string
	AdminName string
	Decision  string // "approve" | "reject"
	Note      string
	Digest    string // content the administrator saw
	// SelfApproved: the administrator created the workload, is its owner or
	// requested the entry. Such a vote does not count when two or more
	// approvals are required.
	SelfApproved bool
	CreatedAt    time.Time
}

const (
	DecisionApprove = "approve"
	DecisionReject  = "reject"
)

var (
	// ErrInvalidWorkload / ErrInvalidAccess / ErrInvalidProfile: a field is out
	// of range (mirrors the CHECK constraints).
	ErrInvalidWorkload = errors.New("registry: invalid workload")
	ErrInvalidAccess   = errors.New("registry: invalid workload access")
	ErrInvalidProfile  = errors.New("registry: invalid exec profile")
	// ErrProfileInUse: an access entry still points at the profile version.
	ErrProfileInUse = errors.New("registry: exec profile is referenced by an access entry")
	// ErrDigestMismatch: the digest the administrator saw is not that of the
	// current content (it changed, or was narrowed, in the meantime).
	ErrDigestMismatch = errors.New("registry: approval digest does not match the current content")
	// ErrAlreadyVoted: this administrator already approved this exact content.
	ErrAlreadyVoted = errors.New("registry: administrator already approved this entry")
	// ErrNoteTooShort: a sensitive entry needs an explanatory note.
	ErrNoteTooShort = errors.New("registry: approval note too short")
	// ErrNarrowing: the Narrow callback of ApproveWorkloadAccess refused.
	ErrNarrowing = errors.New("registry: narrowing refused")
	// ErrAccessExpired: the entry's expires_at has already passed at approval
	// time (after any narrowing); an expired entry is never approved.
	ErrAccessExpired = errors.New("registry: access entry already expired")
)

// WorkloadFilter selects workloads; zero fields match everything.
type WorkloadFilter struct {
	Status WorkloadStatus
	Kind   WorkloadKind
	Owner  string
	Limit  int // <= 0: no cap
}

// WorkloadAccessFilter selects access entries; zero fields match everything.
type WorkloadAccessFilter struct {
	WorkloadID string
	Status     AccessStatus
}

// DigestFunc computes the approved_digest (policy.ApprovedDigest) of the
// current content: p is nil when a has no profile.
type DigestFunc func(w *Workload, a *WorkloadAccess, p *ExecProfile) string

// ApproveRequest is one administrator's approval of a pending access entry.
type ApproveRequest struct {
	AccessID  string
	AdminSub  string
	AdminName string
	Note      string
	// SeenDigest: the digest of the content the administrator looked at (after
	// the narrowing they ask for, if any). It must equal the digest of the
	// content committed with this vote, else ErrDigestMismatch and nothing
	// changes.
	SeenDigest string
	// SensitiveRequired: approvals needed for a sensitive entry
	// (workload.sensitive_approvals, >= 1); other entries need exactly one.
	SensitiveRequired int
	// SensitiveMinNote: minimum note length (characters) for a sensitive entry.
	SensitiveMinNote int
	Digest           DigestFunc
	// Narrow, when set, returns the narrowed content of the entry as it is
	// read under lock; an error aborts with ErrNarrowing (wrapped). Only
	// target, account, profile, TTL, CIDRs and ExpiresAt of the result are
	// stored; identity, name, status, sensitive and requester never change.
	Narrow func(cur *WorkloadAccess) (*WorkloadAccess, error)
	// ReviewDue is stored on the workload when this approval activates it, or
	// when it approves an entry of an active workload whose review_due is
	// unset or has passed at Now.
	ReviewDue time.Time
	Now       time.Time
	// Audit builds the workload.access.approve event stored in the same
	// transaction; an error or a failed write aborts the approval.
	Audit func(res *ApprovalResult) (*AuditEvent, error)
}

// RejectRequest is one administrator's rejection; any administrator's
// rejection closes a pending entry.
type RejectRequest struct {
	AccessID   string
	AdminSub   string
	AdminName  string
	Note       string
	SeenDigest string
	Digest     DigestFunc // optional; when set the vote stores its current digest instead of SeenDigest
	Now        time.Time
	Audit      func(res *ApprovalResult) (*AuditEvent, error)
}

// ApprovalResult describes the committed state after a vote.
type ApprovalResult struct {
	Access   *WorkloadAccess
	Workload *Workload
	Vote     *WorkloadApproval
	// Votes: approvals counted for the current content; Required: needed.
	Votes, Required int
	// Approved: this vote moved the entry pending -> approved.
	Approved bool
	// Activated: this vote moved the workload pending -> active.
	Activated bool
	// Renewed: this vote approved an entry of an active workload whose
	// review_due had passed and renewed review_due (the only way back in:
	// nothing renews it by itself, plan 4.2/4.4).
	Renewed bool
	// Rejected: this vote moved the entry pending -> rejected.
	Rejected bool
	Digest   string
}

// WorkloadReview is a workload ReviewOverdueWorkloads sent back to pending.
type WorkloadReview struct {
	Workload     *Workload
	RevokedCerts int64
}

// WorkloadStore holds workloads, exec profiles and access entries.
// Mutations that take access away revoke the workload's live certificates
// (issued_certs.owner_sub = WorkloadOwnerSub(id)) in the same transaction.
type WorkloadStore interface {
	// CreateWorkload stores w: ErrExists if the name or (issuer, subject) is
	// taken, ErrInvalidWorkload for out-of-range fields.
	CreateWorkload(ctx context.Context, w *Workload) error
	// CreateWorkloadLimited is CreateWorkload that refuses a pending w with
	// ErrTooManyPending when maxPending (> 0) pending workloads exist
	// (count and insert are atomic across replicas).
	CreateWorkloadLimited(ctx context.Context, w *Workload, maxPending int) error
	GetWorkload(ctx context.Context, id string) (*Workload, error)
	// GetWorkloadByIdentity finds a workload by (issuer, subject).
	GetWorkloadByIdentity(ctx context.Context, issuer, subject string) (*Workload, error)
	// GetWorkloadForRecheck is GetWorkload for the post-issuance re-check of
	// the sign endpoint: on PostgreSQL SELECT ... FOR SHARE, so a concurrent
	// suspend/update is seen (or its revocation sweep sees the new cert).
	GetWorkloadForRecheck(ctx context.Context, id string) (*Workload, error)
	// ListWorkloads returns workloads newest first.
	ListWorkloads(ctx context.Context, f WorkloadFilter) ([]*Workload, error)
	// UpdateWorkload replaces Description, Owner, SourceCIDRs, Issuer, Subject
	// and Claims of w.ID. When Issuer, Subject or Claims change the workload
	// goes back to pending (the new identity needs a new approval); reports
	// that. When they or SourceCIDRs change, everything an approval covered
	// changed (the digest includes them): the live certs are revoked and the
	// approved entries go back to pending with approved_digest cleared (old
	// votes carry the old digest and no longer count), so an administrator
	// reviews them again instead of leaving them approved but unusable. The
	// revoked count is returned. ErrExists if the new (issuer, subject) is
	// taken.
	UpdateWorkload(ctx context.Context, w *Workload, now time.Time) (rebound bool, revoked int64, err error)
	// TransitionWorkloadStatus atomically moves the workload from -> to:
	// ErrNotFound, or ErrWrongStatus (nothing changed) when it is not in
	// from. Moving to anything but active revokes its live certs; moving to
	// pending or active clears nothing else, except that pending -> suspended
	// clears review_due (a resume must not skip the approval). Returns the
	// revoked count.
	TransitionWorkloadStatus(ctx context.Context, id string, from, to WorkloadStatus, now time.Time) (int64, error)
	// TouchWorkload sets last_seen_at (no error when it is gone).
	TouchWorkload(ctx context.Context, id string, at time.Time) error
	// DeleteWorkload deletes the workload with its access entries and votes
	// and revokes its live certs, atomically.
	DeleteWorkload(ctx context.Context, id string, now time.Time) (*Workload, int64, error)
	// DeleteStalePendingWorkloads deletes workloads still pending that were
	// created before cutoff and were never active (review_due unset: a
	// workload sent back to pending for review keeps its history and is for an
	// administrator to decide); returns how many.
	DeleteStalePendingWorkloads(ctx context.Context, cutoff time.Time) (int64, error)
	// ReviewOverdueWorkloads moves every active workload whose review_due is
	// not after now back to pending and revokes its live certs, atomically per
	// workload (docs 4.4: nothing renews review_due by itself; only an
	// administrator's approval reopens the workload). Returns the workloads
	// as they are now.
	ReviewOverdueWorkloads(ctx context.Context, now time.Time) ([]*WorkloadReview, error)
	// ExpireWorkloadAccess moves pending and approved entries whose expires_at
	// is not after now to revoked and returns them (as they are now). Certs need no
	// revocation: their TTL never exceeds the entry's expiry.
	ExpireWorkloadAccess(ctx context.Context, now time.Time) ([]*WorkloadAccess, error)

	// CreateExecProfile stores an immutable profile at p.Version: ErrExists
	// if that (name, version) exists, ErrInvalidProfile.
	CreateExecProfile(ctx context.Context, p *ExecProfile) error
	// CreateExecProfileVersion stores p as the next version of p.Name
	// (1 for a new name) and sets p.Version.
	CreateExecProfileVersion(ctx context.Context, p *ExecProfile) error
	GetExecProfile(ctx context.Context, name string, version int) (*ExecProfile, error)
	// ListExecProfiles returns every version ordered by name, version.
	ListExecProfiles(ctx context.Context) ([]*ExecProfile, error)
	// DeleteExecProfile: ErrProfileInUse while an access entry points at it.
	DeleteExecProfile(ctx context.Context, name string, version int) error

	// CreateWorkloadAccess stores a pending entry: ErrNotFound if the
	// workload, server, group or profile version is missing, ErrExists on a
	// duplicate (workload, name), ErrInvalidAccess. Status must be pending
	// and ApprovedDigest empty.
	CreateWorkloadAccess(ctx context.Context, a *WorkloadAccess) error
	// CreateWorkloadAccessLimited is CreateWorkloadAccess that also refuses
	// with ErrTooManyPending when the workload already has maxPending (> 0)
	// pending entries; the count and the insert are atomic (L6).
	CreateWorkloadAccessLimited(ctx context.Context, a *WorkloadAccess, maxPending int) error
	GetWorkloadAccess(ctx context.Context, id string) (*WorkloadAccess, error)
	// GetWorkloadAccessForRecheck: see GetWorkloadForRecheck.
	GetWorkloadAccessForRecheck(ctx context.Context, id string) (*WorkloadAccess, error)
	// ListWorkloadAccess returns entries ordered by (created_at, id).
	ListWorkloadAccess(ctx context.Context, f WorkloadAccessFilter) ([]*WorkloadAccess, error)
	// ListWorkloadApprovals returns the votes on an entry, oldest first.
	ListWorkloadApprovals(ctx context.Context, accessID string) ([]*WorkloadApproval, error)
	// ApproveWorkloadAccess records one approval in a transaction and, when
	// enough approvals carry the digest of the current content, moves the
	// entry pending -> approved (conditional on the status) and, if the
	// workload is pending, activates it. Concurrent approvals neither exceed
	// nor lose a vote. Refusals (nothing changed): ErrNotFound, ErrWrongStatus
	// (entry not pending, or workload rejected), ErrDigestMismatch,
	// ErrAlreadyVoted, ErrNoteTooShort, ErrNarrowing.
	ApproveWorkloadAccess(ctx context.Context, req *ApproveRequest) (*ApprovalResult, error)
	// RejectWorkloadAccess moves a pending entry to rejected (any
	// administrator's rejection closes it). ErrNotFound, ErrWrongStatus.
	RejectWorkloadAccess(ctx context.Context, req *RejectRequest) (*ApprovalResult, error)
	// RevokeWorkloadAccess moves a pending or approved entry to revoked and
	// revokes the workload's live certs (they do not name the entry), in one
	// transaction. ErrNotFound; ErrWrongStatus for rejected/revoked entries.
	RevokeWorkloadAccess(ctx context.Context, id string, now time.Time) (int64, error)
	// DeleteWorkloadAccess deletes the entry and its votes and revokes the
	// workload's live certs, atomically.
	DeleteWorkloadAccess(ctx context.Context, id string, now time.Time) (*WorkloadAccess, int64, error)
}

// ---- validation shared by the stores (mirrors the CHECK constraints) ----

const maxCIDRs = 32

// sameStringSet reports whether a and b hold the same strings, order aside.
func sameStringSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	slices.Sort(x)
	slices.Sort(y)
	return slices.Equal(slices.Compact(x), slices.Compact(y))
}

func validCIDRs(cidrs []string) bool {
	if len(cidrs) > maxCIDRs {
		return false
	}
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil || p != p.Masked() {
			return false
		}
	}
	return true
}

func validClaimMap(m map[string]string) bool {
	if len(m) > 32 {
		return false
	}
	for k, v := range m {
		if k == "" || len(k) > 100 || len(v) > 1000 {
			return false
		}
	}
	return true
}

func validWorkload(w *Workload) bool {
	return grantIDRe.MatchString(w.ID) && workloadNameRe.MatchString(w.Name) &&
		(w.Kind == WorkloadCI || w.Kind == WorkloadAgent) &&
		utf8.RuneCountInString(w.Description) <= 1000 && len(w.Owner) <= 200 &&
		w.Issuer != "" && len(w.Issuer) <= 100 && w.Subject != "" && len(w.Subject) <= 512 &&
		validClaimMap(w.Claims) && validClaimMap(w.SeenClaims) && validCIDRs(w.SourceCIDRs) &&
		(w.Status == WorkloadPending || w.Status == WorkloadActive || w.Status == WorkloadSuspended || w.Status == WorkloadRejected) &&
		(w.Origin == OriginSelf || w.Origin == OriginAdmin)
}

func validAccess(a *WorkloadAccess) bool {
	if !grantIDRe.MatchString(a.ID) || !grantIDRe.MatchString(a.WorkloadID) || !workloadNameRe.MatchString(a.Name) ||
		!accountRe.MatchString(a.Account) || a.TTLSecs < 60 || a.TTLSecs > 900 || !validCIDRs(a.SourceCIDRs) ||
		utf8.RuneCountInString(a.Reason) > 500 || a.RequestedBy == "" {
		return false
	}
	switch a.Status {
	case AccessPending, AccessApproved, AccessRejected, AccessRevoked:
	default:
		return false
	}
	if (a.Profile == "") != (a.ProfileVersion == 0) || a.ProfileVersion < 0 ||
		(a.Profile != "" && !workloadNameRe.MatchString(a.Profile)) {
		return false
	}
	if a.Sensitive && (a.Target() != TargetServer || a.Profile == "") {
		return false
	}
	if a.Status == AccessApproved && a.ApprovedDigest == "" {
		return false
	}
	switch a.Target() {
	case TargetServer:
		return a.ServerID != "" && a.GroupID == "" && a.Tag == ""
	case TargetServerGroup:
		return a.ServerID == "" && a.GroupID != "" && a.Tag == ""
	case TargetTag:
		return a.ServerID == "" && a.GroupID == "" && ValidTag(a.Tag)
	}
	return false
}

func validProfile(p *ExecProfile) bool {
	if !workloadNameRe.MatchString(p.Name) || p.Version < 1 || utf8.RuneCountInString(p.Description) > 1000 ||
		p.MaxRuntime < 1 || p.MaxRuntime > 3600 || p.CreatedBy == "" {
		return false
	}
	for _, pr := range p.Params {
		if (len(pr.Enum) == 0) == (pr.Regex == "") { // exactly one constraint
			return false
		}
	}
	return true
}

func cloneWorkload(w *Workload) *Workload {
	cp := *w
	cp.Claims = maps.Clone(w.Claims)
	cp.SeenClaims = maps.Clone(w.SeenClaims)
	cp.SourceCIDRs = slices.Clone(w.SourceCIDRs)
	cp.ReviewDue = cloneTimePtr(w.ReviewDue)
	cp.LastSeenAt = cloneTimePtr(w.LastSeenAt)
	return &cp
}

func cloneAccess(a *WorkloadAccess) *WorkloadAccess {
	cp := *a
	cp.TargetType = a.Target()
	cp.SourceCIDRs = slices.Clone(a.SourceCIDRs)
	cp.ExpiresAt = cloneTimePtr(a.ExpiresAt)
	return &cp
}

func cloneProfile(p *ExecProfile) *ExecProfile {
	cp := *p
	cp.Argv = slices.Clone(p.Argv)
	cp.Params = maps.Clone(p.Params)
	for k, v := range cp.Params {
		v.Enum = slices.Clone(v.Enum)
		cp.Params[k] = v
	}
	return &cp
}

func cloneTimePtr(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	v := *t
	return &v
}

// selfApproval reports whether adminName created the workload, owns it or
// requested the access entry.
func selfApproval(adminName string, w *Workload, a *WorkloadAccess) bool {
	if adminName == "" {
		return false
	}
	return adminName == w.CreatedBy || adminName == w.Owner || adminName == a.RequestedBy
}

// requiredApprovals is the number of approvals entry a needs.
func requiredApprovals(a *WorkloadAccess, sensitiveRequired int) int {
	if a.Sensitive {
		return max(sensitiveRequired, 1)
	}
	return 1
}

// countsToward reports whether vote v counts toward the approvals of an
// entry with the current digest: an approval of this very content and, when
// two or more approvals are required, not a self approval.
func countsToward(v *WorkloadApproval, digest string, required int) bool {
	return v.Decision == DecisionApprove && v.Digest == digest && (required < 2 || !v.SelfApproved)
}

// applyNarrowing copies the narrowable fields of n onto cur.
func applyNarrowing(cur, n *WorkloadAccess) {
	cur.TargetType, cur.ServerID, cur.GroupID, cur.Tag = n.Target(), n.ServerID, n.GroupID, n.Tag
	cur.Account = n.Account
	cur.Profile, cur.ProfileVersion = n.Profile, n.ProfileVersion
	cur.TTLSecs = n.TTLSecs
	cur.SourceCIDRs = slices.Clone(n.SourceCIDRs)
	cur.ExpiresAt = cloneTimePtr(n.ExpiresAt)
}

// checkApproveArgs validates an ApproveRequest before it touches storage.
func checkApproveArgs(r *ApproveRequest) error {
	if !grantIDRe.MatchString(r.AccessID) || r.AdminSub == "" || r.AdminName == "" || r.Digest == nil || r.Audit == nil ||
		r.SeenDigest == "" || utf8.RuneCountInString(r.Note) > 500 {
		return ErrInvalidAccess
	}
	return nil
}

func checkRejectArgs(r *RejectRequest) error {
	if !grantIDRe.MatchString(r.AccessID) || r.AdminSub == "" || r.AdminName == "" || r.Audit == nil ||
		utf8.RuneCountInString(r.Note) > 500 {
		return ErrInvalidAccess
	}
	return nil
}

// reviewOverdue reports whether an active workload's review_due is unset or
// no later than now.
func reviewOverdue(w *Workload, now time.Time) bool {
	return w.Status == WorkloadActive && (w.ReviewDue == nil || !w.ReviewDue.After(now))
}

// checkNarrowed validates the content a Narrow callback returned against the
// original entry: identity fields cannot move.
func checkNarrowed(cur, n *WorkloadAccess) error {
	if n == nil {
		return ErrNarrowing
	}
	probe := cloneAccess(cur)
	applyNarrowing(probe, n)
	if !validAccess(probe) {
		return ErrNarrowing
	}
	return nil
}
