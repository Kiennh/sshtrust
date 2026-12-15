package server

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Decision zone of workload access: /v1/admin/workloads*. Every route here is
// behind s.admin (a human in AdminGroup with a token of the admin portal's
// client; service-account, workload, node and host tokens get 403) and what
// gives something needs a recent login (s.fresh). There is no automatic,
// bot or rule-based approval anywhere: an entry becomes approved only by
// ApproveWorkloadAccess, called from adminApproveWorkloadAccess with the vote
// of the administrator who made this very request.

func (s *Server) wlPathID(w http.ResponseWriter, r *http.Request) (string, bool) {
	id := r.PathValue("id")
	if !idRe.MatchString(id) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "không tìm thấy workload")
		return "", false
	}
	return id, true
}

// loadWorkload reads the workload of the path; 404 workload_not_found.
func (s *Server) loadWorkload(w http.ResponseWriter, r *http.Request) (*registry.Workload, bool) {
	id, ok := s.wlPathID(w, r)
	if !ok {
		return nil, false
	}
	wl, err := s.Store.GetWorkload(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "không tìm thấy workload")
		return nil, false
	} else if err != nil {
		s.internal(w, err)
		return nil, false
	}
	return wl, true
}

// loadAccess reads the entry {aid} of workload wl; 404 workload_access_not_found.
func (s *Server) loadAccess(w http.ResponseWriter, r *http.Request, wl *registry.Workload) (*registry.WorkloadAccess, bool) {
	aid := r.PathValue("aid")
	if idRe.MatchString(aid) {
		a, err := s.Store.GetWorkloadAccess(r.Context(), aid)
		if err == nil && a.WorkloadID == wl.ID {
			return a, true
		}
		if err != nil && !errors.Is(err, registry.ErrNotFound) {
			s.internal(w, err)
			return nil, false
		}
	}
	writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, "không tìm thấy mục quyền của workload này")
	return nil, false
}

func (s *Server) adminActor(r *http.Request) (sub, name string) {
	id, _ := authn.FromContext(r.Context())
	return id.Subject, id.PreferredUsername
}

// ---- reads ----

func (s *Server) adminListWorkloads(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := registry.WorkloadFilter{Status: registry.WorkloadStatus(q.Get("status")), Kind: registry.WorkloadKind(q.Get("kind")), Owner: q.Get("owner")}
	switch f.Status {
	case "", registry.WorkloadPending, registry.WorkloadActive, registry.WorkloadSuspended, registry.WorkloadRejected:
	default:
		badRequest(w, bad("status không hợp lệ"))
		return
	}
	if f.Kind != "" && f.Kind != registry.WorkloadCI && f.Kind != registry.WorkloadAgent {
		badRequest(w, bad("kind không hợp lệ"))
		return
	}
	if len(f.Owner) > 128 || !validText(f.Owner, 128) {
		badRequest(w, bad("owner không hợp lệ"))
		return
	}
	name := strings.ToLower(strings.TrimSpace(q.Get("q")))
	if len(name) > 64 || !validText(name, 64) {
		badRequest(w, bad("q không hợp lệ"))
		return
	}
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			badRequest(w, bad("limit phải trong khoảng 1..500"))
			return
		}
		limit = n
	}
	list, err := s.Store.ListWorkloads(r.Context(), f)
	if err != nil {
		s.internal(w, err)
		return
	}
	world, err := s.loadWorld(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	all, err := s.Store.ListWorkloadAccess(r.Context(), registry.WorkloadAccessFilter{})
	if err != nil {
		s.internal(w, err)
		return
	}
	by := map[string][]*registry.WorkloadAccess{}
	for _, a := range all {
		by[a.WorkloadID] = append(by[a.WorkloadID], a)
	}
	out := []api.WorkloadResponse{}
	for _, wl := range list {
		if name != "" && !strings.Contains(wl.Name, name) {
			continue
		}
		if len(out) == limit {
			break
		}
		resp, err := s.renderWorkload(r.Context(), wl, by[wl.ID], world, false)
		if err != nil {
			s.internal(w, err)
			return
		}
		out = append(out, *resp)
	}
	writeJSON(w, http.StatusOK, map[string]any{"workloads": out})
}

func (s *Server) adminGetWorkload(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	resp, err := s.workloadResponse(r.Context(), wl, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	// Other workloads with the same owner or the same subject (other issuers).
	all, err := s.Store.ListWorkloads(r.Context(), registry.WorkloadFilter{})
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, o := range all {
		if o.ID != wl.ID && ((wl.Owner != "" && o.Owner == wl.Owner) || o.Subject == wl.Subject) && len(resp.Related) < 20 {
			resp.Related = append(resp.Related, o.Name)
		}
	}
	sort.Strings(resp.Related)
	// IP of the last enroll call (from the audit trail).
	evs, err := s.Store.QueryAudit(r.Context(), registry.AuditFilter{UserSub: registry.WorkloadOwnerSub(wl.ID),
		Actions: []string{api.ActionWorkloadEnroll}, Result: registry.ResultOK, Limit: 1})
	if err == nil && len(evs) == 1 {
		resp.EnrollIP = evs[0].RemoteAddr
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- create and update ----

// workloadFromRequest validates the identity part of an admin body: issuer
// configured, subject allowed, pinned claims well formed, a Keycloak client
// that is not reserved, CIDRs, owner format and text. owner existence is
// checked by the caller (it needs the admin's Keycloak token).
func (s *Server) workloadFromRequest(ctx context.Context, req *api.WorkloadCreateRequest) (*registry.Workload, error) {
	if !api.WorkloadNameRe.MatchString(req.Name) {
		return nil, bad("name không hợp lệ: cần khớp %s", api.WorkloadNameRe)
	}
	if req.Kind != api.WorkloadKindCI && req.Kind != api.WorkloadKindAgent {
		return nil, bad("kind phải là ci hoặc agent")
	}
	owner := cleanClaimText(req.Owner, 128)
	if owner != "" && !usernameRe.MatchString(owner) {
		return nil, bad("owner phải là preferred_username (chữ thường, số, . _ @ + -)")
	}
	cidrs, err := normalizeCIDRs(req.SourceCIDRs)
	if err != nil {
		return nil, err
	}
	for _, c := range cidrs {
		if p, _ := netip.ParsePrefix(c); p.Bits() == 0 {
			return nil, bad("CIDR %s cho phép mọi địa chỉ; bỏ trống source_cidrs nếu không muốn giới hạn", c)
		}
	}
	reserved, err := s.reservedClients(ctx)
	if err != nil {
		return nil, err
	}
	claims := map[string]string{}
	for k, v := range req.Claims {
		if !validText(k, 100) || !validText(v, 1000) || strings.ContainsAny(v, "*?[") {
			return nil, bad("claim ghim %q không hợp lệ (không ký tự điều khiển hay ký tự đại diện)", cleanClaimText(k, 64))
		}
		claims[k] = v
	}
	if err := s.Workload.CheckWorkloadBinding(req.Issuer, req.Subject, claims, claims["azp"], reserved); err != nil {
		return nil, wlCause(http.StatusForbidden, err)
	}
	return &registry.Workload{Name: req.Name, Kind: registry.WorkloadKind(req.Kind), Description: cleanClaimText(req.Description, 1000), Owner: owner,
		Issuer: req.Issuer, Subject: req.Subject, Claims: claims, SourceCIDRs: cidrs}, nil
}

func (s *Server) adminCreateWorkload(w http.ResponseWriter, r *http.Request) {
	var req api.WorkloadCreateRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	wl, err := s.workloadFromRequest(r.Context(), &req)
	if err != nil {
		s.writeWorkloadErr(w, err)
		return
	}
	if wl.Owner != "" && !s.checkGrantUser(w, r, wl.Owner) {
		return
	}
	_, name := s.adminActor(r)
	now := s.Now()
	wl.ID, wl.Status, wl.Origin, wl.CreatedBy, wl.CreatedAt, wl.UpdatedAt = registry.NewID(), registry.WorkloadPending, registry.OriginAdmin, name, now, now
	wl.SeenClaims = map[string]string{}
	if err := s.Store.CreateWorkload(r.Context(), wl); err != nil {
		switch {
		case errors.Is(err, registry.ErrExists):
			writeErrCode(w, http.StatusConflict, api.ErrCodeWorkloadExists, "tên hoặc danh tính (issuer, sub) của workload đã tồn tại")
		case errors.Is(err, registry.ErrInvalidWorkload):
			badRequest(w, bad("thông tin workload không hợp lệ"))
		default:
			s.internal(w, err)
		}
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadCreate, TargetType: "workload", TargetID: wl.ID,
		Detail: map[string]any{"name": wl.Name, "kind": wl.Kind, "issuer": wl.Issuer, "subject": wl.Subject, "claims": wl.Claims,
			"owner": wl.Owner, "source_cidrs": wl.SourceCIDRs, "origin": registry.OriginAdmin}})
	resp, err := s.workloadResponse(r.Context(), wl, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) adminUpdateWorkload(w http.ResponseWriter, r *http.Request) {
	cur, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	var req api.WorkloadCreateRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	next, err := s.workloadFromRequest(r.Context(), &req)
	if err != nil {
		s.writeWorkloadErr(w, err)
		return
	}
	if next.Name != cur.Name || next.Kind != cur.Kind {
		badRequest(w, bad("không đổi được name hoặc kind của workload; tạo workload mới"))
		return
	}
	rebinds := next.Issuer != cur.Issuer || next.Subject != cur.Subject || !sameClaims(next.Claims, cur.Claims)
	// A new identity needs a recent login: checked before any write.
	if rebinds && !s.requireRecentLogin(w, r, opUpdateWorkloadBinding) {
		return
	}
	if next.Owner != "" && next.Owner != cur.Owner && !s.checkGrantUser(w, r, next.Owner) {
		return
	}
	next.ID = cur.ID
	now := s.Now()
	rebound, revoked, err := s.Store.UpdateWorkload(r.Context(), next, now)
	if err != nil {
		switch {
		case errors.Is(err, registry.ErrNotFound):
			writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "không tìm thấy workload")
		case errors.Is(err, registry.ErrExists):
			writeErrCode(w, http.StatusConflict, api.ErrCodeWorkloadExists, "danh tính (issuer, sub) này đã thuộc một workload khác")
		case errors.Is(err, registry.ErrInvalidWorkload):
			badRequest(w, bad("thông tin workload không hợp lệ"))
		default:
			s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadUpdate, TargetType: "workload", TargetID: cur.ID}, err)
			s.internal(w, err)
		}
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadUpdate, TargetType: "workload", TargetID: cur.ID,
		Detail: map[string]any{"name": cur.Name, "rebound": rebound, "revoked_certs": revoked, "issuer": next.Issuer, "subject": next.Subject,
			"claims": next.Claims, "owner": next.Owner, "source_cidrs": next.SourceCIDRs, "previous_status": cur.Status}})
	upd, err := s.Store.GetWorkload(r.Context(), cur.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	resp, err := s.workloadResponse(r.Context(), upd, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func sameClaims(a, b map[string]string) bool {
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

// ---- suspend, resume, revoke certs, delete ----

type workloadRevokeResponse struct {
	Workload     *api.WorkloadResponse `json:"workload"`
	RevokedCerts int64                 `json:"revoked_certs"`
}

func (s *Server) workloadStatusConflict(w http.ResponseWriter, status string) {
	writeErrParams(w, http.StatusConflict, api.ErrCodeWorkloadStatusConflict,
		"thao tác không áp dụng được cho workload ở trạng thái "+status, map[string]string{"status": status})
}

// adminSuspendWorkload cuts a workload off: no new certificates, and the live
// ones go onto the KRL in the same transaction. Not a dangerous operation (it
// only takes access away).
func (s *Server) adminSuspendWorkload(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	var revoked int64
	var err error
	for _, from := range []registry.WorkloadStatus{registry.WorkloadActive, registry.WorkloadPending} {
		if revoked, err = s.Store.TransitionWorkloadStatus(context.WithoutCancel(r.Context()), wl.ID, from, registry.WorkloadSuspended, s.Now()); !errors.Is(err, registry.ErrWrongStatus) {
			break
		}
	}
	switch {
	case errors.Is(err, registry.ErrWrongStatus):
		cur := wl.Status
		if now, gerr := s.Store.GetWorkload(r.Context(), wl.ID); gerr == nil {
			cur = now.Status
		}
		s.workloadStatusConflict(w, string(cur))
		return
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "không tìm thấy workload")
		return
	case err != nil:
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadSuspend, TargetType: "workload", TargetID: wl.ID}, err)
		s.internal(w, err)
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadSuspend, TargetType: "workload", TargetID: wl.ID,
		Detail: map[string]any{"name": wl.Name, "revoked_certs": revoked, "previous_status": wl.Status}})
	s.writeWorkloadAndRevoked(w, r, wl.ID, revoked)
}

func (s *Server) writeWorkloadAndRevoked(w http.ResponseWriter, r *http.Request, id string, revoked int64) {
	cur, err := s.Store.GetWorkload(r.Context(), id)
	if err != nil {
		s.internal(w, err)
		return
	}
	resp, err := s.workloadResponse(r.Context(), cur, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, workloadRevokeResponse{Workload: resp, RevokedCerts: revoked})
}

// adminResumeWorkload lifts a suspension, only for a workload that was active
// and whose review is not overdue: a workload that was never approved, or
// whose review lapsed, goes through an approval instead (nothing here can
// activate a workload that no administrator approved).
func (s *Server) adminResumeWorkload(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	now := s.Now()
	if wl.Status != registry.WorkloadSuspended || wl.ReviewDue == nil || !wl.ReviewDue.After(now) {
		reason := string(wl.Status)
		if wl.Status == registry.WorkloadSuspended {
			reason = "suspended (never approved or review overdue)"
		}
		s.workloadStatusConflict(w, reason)
		return
	}
	if _, err := s.Store.TransitionWorkloadStatus(r.Context(), wl.ID, registry.WorkloadSuspended, registry.WorkloadActive, now); err != nil {
		switch {
		case errors.Is(err, registry.ErrWrongStatus):
			s.workloadStatusConflict(w, "changed")
		case errors.Is(err, registry.ErrNotFound):
			writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "không tìm thấy workload")
		default:
			s.internal(w, err)
		}
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadResume, TargetType: "workload", TargetID: wl.ID, Detail: map[string]any{"name": wl.Name}})
	cur, err := s.Store.GetWorkload(r.Context(), wl.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	resp, err := s.workloadResponse(r.Context(), cur, true)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) adminRevokeWorkloadCerts(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	live, err := s.Store.LiveCertsForOwner(ctx, registry.WorkloadOwnerSub(wl.ID), s.Now())
	if err == nil {
		err = s.Store.RevokeCertsForOwner(ctx, registry.WorkloadOwnerSub(wl.ID))
	}
	if err != nil {
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadRevokeCerts, TargetType: "workload", TargetID: wl.ID}, err)
		s.internal(w, err)
		return
	}
	var n int64
	for _, c := range live {
		if !c.Revoked {
			n++
		}
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadRevokeCerts, TargetType: "workload", TargetID: wl.ID,
		Detail: map[string]any{"name": wl.Name, "revoked_certs": n}})
	s.writeWorkloadAndRevoked(w, r, wl.ID, n)
}

func (s *Server) adminDeleteWorkload(w http.ResponseWriter, r *http.Request) {
	id, ok := s.wlPathID(w, r)
	if !ok {
		return
	}
	wl, revoked, err := s.Store.DeleteWorkload(context.WithoutCancel(r.Context()), id, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "không tìm thấy workload")
		return
	} else if err != nil {
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadDelete, TargetType: "workload", TargetID: id}, err)
		s.internal(w, err)
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadDelete, TargetType: "workload", TargetID: id,
		Detail: map[string]any{"name": wl.Name, "issuer": wl.Issuer, "subject": wl.Subject, "revoked_certs": revoked}})
	writeJSON(w, http.StatusOK, api.WorkloadDeleteResponse{RevokedCerts: revoked})
}

// ---- entries ----

func (s *Server) adminCreateWorkloadAccess(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	var req api.WorkloadAccessRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	if wl.Status == registry.WorkloadRejected {
		s.workloadStatusConflict(w, string(wl.Status))
		return
	}
	world, err := s.loadWorld(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	_, name := s.adminActor(r)
	a, err := s.buildAccess(r.Context(), wl, world, &req, name, s.Now())
	if err != nil {
		s.writeWorkloadErr(w, err)
		return
	}
	fresh, err := s.storeAccess(r.Context(), wl, []*registry.WorkloadAccess{a})
	if err != nil {
		s.writeWorkloadErr(w, err)
		return
	}
	if len(fresh) == 1 {
		_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadAccessCreate, TargetType: "workload_access", TargetID: a.ID,
			Detail: s.accessAuditDetail(wl, a, map[string]any{"via": "portal"})})
	} else { // the same entry already exists: return it as it is
		list, err := s.Store.ListWorkloadAccess(r.Context(), registry.WorkloadAccessFilter{WorkloadID: wl.ID})
		if err != nil {
			s.internal(w, err)
			return
		}
		for _, e := range list {
			if e.Name == a.Name {
				a = e
			}
		}
	}
	var prof *registry.ExecProfile
	if a.Profile != "" {
		prof, _ = s.Store.GetExecProfile(r.Context(), a.Profile, a.ProfileVersion)
	}
	votes, err := s.Store.ListWorkloadApprovals(r.Context(), a.ID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, s.accessResponse(wl, a, world, prof, votes, true))
}

func (s *Server) approvalAudit(r *http.Request, action string, wl *registry.Workload, via string) func(*registry.ApprovalResult) (*registry.AuditEvent, error) {
	return func(res *registry.ApprovalResult) (*registry.AuditEvent, error) {
		detail := s.accessAuditDetail(wl, res.Access, map[string]any{"via": via, "votes": res.Votes, "required": res.Required,
			"self_approved": res.Vote.SelfApproved, "digest": res.Digest, "note": res.Vote.Note, "approved": res.Approved,
			"workload_activated": res.Activated, "review_renewed": res.Renewed, "rejected": res.Rejected})
		e := &registry.AuditEvent{Action: action, TargetType: "workload_access", TargetID: res.Access.ID, Result: registry.ResultOK, Detail: detail}
		s.auditFill(r, e)
		return e, nil
	}
}

// adminApproveWorkloadAccess records the vote of the administrator making this
// request (their own token; there is no way to vote for someone else, nor
// without a recent login) and, when enough votes carry the digest of the
// current content, approves the entry. The workload's identity is checked
// again here (K2: a client that has become a node, host or admin client no
// longer qualifies).
func (s *Server) adminApproveWorkloadAccess(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	a, ok := s.loadAccess(w, r, wl)
	if !ok {
		return
	}
	var req api.WorkloadApproveRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	if a.Status != registry.AccessPending || wl.Status == registry.WorkloadRejected {
		st := string(a.Status)
		if wl.Status == registry.WorkloadRejected {
			st = "workload " + string(wl.Status)
		}
		s.workloadStatusConflict(w, st)
		return
	}
	// The note: policy first (control/invisible characters, meaningful length
	// for sensitive entries), then the store counts it again inside the
	// transaction. Spaces do not count.
	note := strings.TrimSpace(req.Note)
	if err := policy.ValidApprovalNote(note, a.Sensitive); err != nil {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeApprovalNoteRequired, err.Error(), map[string]string{"min": strconv.Itoa(api.WorkloadApprovalNoteMin)})
		return
	}
	ctx := r.Context()
	reserved, err := s.reservedClients(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := s.Workload.CheckWorkloadBinding(wl.Issuer, wl.Subject, wl.Claims, wl.Claims["azp"], reserved); err != nil {
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	// The claimed owner must be a real, enabled user (when the Keycloak
	// directory is on; with the approving administrator's own token).
	if wl.Owner != "" && !s.checkGrantUser(w, r, wl.Owner) {
		return
	}
	var prof *registry.ExecProfile
	if a.Profile != "" {
		if prof, err = s.Store.GetExecProfile(ctx, a.Profile, a.ProfileVersion); err != nil && !errors.Is(err, registry.ErrNotFound) {
			s.internal(w, err)
			return
		}
	}
	// req.Digest is the content the administrator SAW, before narrowing.
	if req.Digest == "" || req.Digest != policy.ApprovedDigest(wl, a, prof) {
		writeErrCode(w, http.StatusConflict, api.ErrCodeApprovalDigestMismatch, "nội dung mục quyền đã thay đổi so với lúc bạn xem; hãy tải lại và xem lại trước khi duyệt")
		return
	}
	world, err := s.loadWorld(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	narrowed, pickedServer, err := s.narrowedEntry(ctx, a, req.Narrow, world)
	if err != nil {
		s.writeWorkloadErr(w, err)
		return
	}
	var nprof *registry.ExecProfile
	if narrowed.Profile != "" {
		if nprof, err = s.Store.GetExecProfile(ctx, narrowed.Profile, narrowed.ProfileVersion); err != nil {
			if errors.Is(err, registry.ErrNotFound) {
				writeErrCode(w, http.StatusBadRequest, api.ErrCodeExecProfileNotFound, "không tìm thấy profile "+narrowed.Profile+"@"+strconv.Itoa(narrowed.ProfileVersion))
				return
			}
			s.internal(w, err)
			return
		}
	}
	if narrowed.Sensitive && (nprof == nil || len(nprof.Argv) == 0) {
		writeErrCause(w, http.StatusForbidden, policy.ErrAccessTooWeak)
		return
	}
	sub, name := s.adminActor(r)
	now := s.Now()
	res, err := s.Store.ApproveWorkloadAccess(ctx, &registry.ApproveRequest{
		AccessID: a.ID, AdminSub: sub, AdminName: name, Note: note,
		SeenDigest: policy.ApprovedDigest(wl, narrowed, nprof), SensitiveRequired: s.Workload.SensitiveApprovals,
		SensitiveMinNote: api.WorkloadApprovalNoteMin, Digest: policy.ApprovedDigest,
		// The store only checks that the narrowed content is a valid entry;
		// that it is NARROWER, and still approvable, is decided here, under the
		// store's lock, on the entry as it is then.
		Narrow: func(cur *registry.WorkloadAccess) (*registry.WorkloadAccess, error) {
			n := cloneNarrowed(cur, narrowed)
			if err := policy.NarrowOnly(cur, n, pickedServer != nil && cur.Covers(pickedServer) && pickedServer.HasAccount(cur.Account)); err != nil {
				return nil, err
			}
			if err := s.Policy.CheckWorkloadAccessShape(s.Workload, wl, n); err != nil {
				return nil, err
			}
			return n, nil
		},
		ReviewDue: now.Add(time.Duration(s.Workload.ReviewDays) * 24 * time.Hour), Now: now,
		Audit: s.approvalAudit(r, api.ActionWorkloadAccessApprove, wl, "portal"),
	})
	if err != nil {
		s.writeApprovalErr(w, r, wl, a, err)
		return
	}
	resp := s.accessResponseFor(ctx, wl, res.Access, world)
	writeJSON(w, http.StatusOK, api.WorkloadApproveResponse{Access: resp, Votes: res.Votes, Required: res.Required, Approved: res.Approved,
		WorkloadActivated: res.Activated, SelfApproved: res.Vote.SelfApproved})
}

// accessResponseFor renders the entry as it is now for an admin reply.
func (s *Server) accessResponseFor(ctx context.Context, wl *registry.Workload, a *registry.WorkloadAccess, world *wlWorld) api.WorkloadAccessResponse {
	cur, err := s.Store.GetWorkloadAccess(ctx, a.ID)
	if err != nil {
		cur = a
	}
	if w2, err := s.Store.GetWorkload(ctx, wl.ID); err == nil {
		wl = w2
	}
	var prof *registry.ExecProfile
	if cur.Profile != "" {
		prof, _ = s.Store.GetExecProfile(ctx, cur.Profile, cur.ProfileVersion)
	}
	votes, _ := s.Store.ListWorkloadApprovals(ctx, cur.ID)
	return s.accessResponse(wl, cur, world, prof, votes, true)
}

// narrowedEntry applies the narrowing the administrator asked for to a copy of
// a. It only builds the proposed content; policy.NarrowOnly (called from the
// store's Narrow callback) decides whether it is narrower. pickedServer is the
// server of Narrow.Server, if any.
func (s *Server) narrowedEntry(ctx context.Context, a *registry.WorkloadAccess, n *api.WorkloadNarrowing, world *wlWorld) (*registry.WorkloadAccess, *registry.Server, error) {
	out := *a
	out.SourceCIDRs = append([]string{}, a.SourceCIDRs...)
	var picked *registry.Server
	if n == nil {
		return &out, nil, nil
	}
	if n.TTLSeconds != nil {
		out.TTLSecs = *n.TTLSeconds
	}
	if n.ExpiresAt != nil {
		t := n.ExpiresAt.UTC().Truncate(time.Second)
		out.ExpiresAt = &t
	}
	if n.SourceCIDRs != nil {
		cidrs, err := normalizeCIDRs(n.SourceCIDRs)
		if err != nil {
			return nil, nil, err
		}
		out.SourceCIDRs = cidrs
	}
	if n.Server != "" {
		if picked = world.serverByName(n.Server); picked == nil {
			return nil, nil, wlRefuse(http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server "+strconv.Quote(cleanClaimText(n.Server, 64)), nil)
		}
		out.TargetType, out.ServerID, out.GroupID, out.Tag = registry.TargetServer, picked.ID, "", ""
	}
	if n.Profile != "" || n.ProfileVersion != 0 {
		out.Profile, out.ProfileVersion = n.Profile, n.ProfileVersion
		if out.ProfileVersion == 0 && out.Profile != "" { // pin the newest version
			all, err := s.Store.ListExecProfiles(ctx)
			if err != nil {
				return nil, nil, err
			}
			for _, p := range all {
				if p.Name == out.Profile && p.Version > out.ProfileVersion {
					out.ProfileVersion = p.Version
				}
			}
		}
	}
	return &out, picked, nil
}

// cloneNarrowed returns cur with the narrowable fields of proposal (what
// narrowedEntry built from the entry as it was when the administrator looked).
func cloneNarrowed(cur, proposal *registry.WorkloadAccess) *registry.WorkloadAccess {
	out := *cur
	out.TargetType, out.ServerID, out.GroupID, out.Tag = proposal.Target(), proposal.ServerID, proposal.GroupID, proposal.Tag
	out.Account = proposal.Account
	out.Profile, out.ProfileVersion = proposal.Profile, proposal.ProfileVersion
	out.TTLSecs = proposal.TTLSecs
	out.SourceCIDRs = append([]string{}, proposal.SourceCIDRs...)
	out.ExpiresAt = proposal.ExpiresAt
	return &out
}

// writeApprovalErr maps the refusals of ApproveWorkloadAccess.
func (s *Server) writeApprovalErr(w http.ResponseWriter, r *http.Request, wl *registry.Workload, a *registry.WorkloadAccess, err error) {
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, "không tìm thấy mục quyền")
	case errors.Is(err, registry.ErrWrongStatus):
		s.workloadStatusConflict(w, "đã được quyết định")
	case errors.Is(err, registry.ErrDigestMismatch):
		writeErrCode(w, http.StatusConflict, api.ErrCodeApprovalDigestMismatch, "nội dung mục quyền đã thay đổi so với lúc bạn xem; hãy tải lại và xem lại trước khi duyệt")
	case errors.Is(err, registry.ErrAlreadyVoted):
		writeErrCode(w, http.StatusConflict, api.ErrCodeApprovalAlreadyVoted, "bạn đã duyệt đúng nội dung này rồi; cần admin khác")
	case errors.Is(err, registry.ErrNoteTooShort):
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeApprovalNoteRequired, "mục nhạy cảm cần ghi chú giải thích ít nhất "+strconv.Itoa(api.WorkloadApprovalNoteMin)+" ký tự",
			map[string]string{"min": strconv.Itoa(api.WorkloadApprovalNoteMin)})
	case errors.Is(err, registry.ErrAccessExpired):
		writeErrParams(w, http.StatusConflict, api.ErrCodeWorkloadStatusConflict, "mục quyền đã quá expires_at nên không duyệt được", map[string]string{"status": "expired"})
	case errors.Is(err, policy.ErrAccessTooWeak):
		writeErrCause(w, http.StatusForbidden, policy.ErrAccessTooWeak)
	case errors.Is(err, policy.ErrNarrowWidens), errors.Is(err, registry.ErrNarrowing), errors.Is(err, registry.ErrInvalidAccess):
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeApprovalNarrowingRefused, policy.ErrNarrowWidens.Error())
	default:
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadAccessApprove, TargetType: "workload_access", TargetID: a.ID}, err)
		s.internal(w, err)
	}
}

func (s *Server) adminRejectWorkloadAccess(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	a, ok := s.loadAccess(w, r, wl)
	if !ok {
		return
	}
	var req api.WorkloadRejectRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	note := strings.TrimSpace(req.Note)
	if err := policy.ValidApprovalNote(note, false); err != nil {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeApprovalNoteRequired, err.Error(), map[string]string{"min": strconv.Itoa(api.WorkloadApprovalNoteMin)})
		return
	}
	sub, name := s.adminActor(r)
	res, err := s.Store.RejectWorkloadAccess(r.Context(), &registry.RejectRequest{AccessID: a.ID, AdminSub: sub, AdminName: name, Note: note,
		Digest: policy.ApprovedDigest, Now: s.Now(), Audit: s.approvalAudit(r, api.ActionWorkloadAccessReject, wl, "portal")})
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, "không tìm thấy mục quyền")
		return
	case errors.Is(err, registry.ErrWrongStatus):
		s.workloadStatusConflict(w, "đã được quyết định")
		return
	case err != nil:
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadAccessReject, TargetType: "workload_access", TargetID: a.ID}, err)
		s.internal(w, err)
		return
	}
	world, err := s.loadWorld(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.WorkloadApproveResponse{Access: s.accessResponseFor(r.Context(), wl, res.Access, world),
		SelfApproved: res.Vote.SelfApproved})
}

// adminRevokeWorkloadAccess withdraws an entry (pending or approved) and
// revokes the workload's live certificates (they do not name the entry).
func (s *Server) adminRevokeWorkloadAccess(w http.ResponseWriter, r *http.Request) {
	wl, ok := s.loadWorkload(w, r)
	if !ok {
		return
	}
	a, ok := s.loadAccess(w, r, wl)
	if !ok {
		return
	}
	revoked, err := s.Store.RevokeWorkloadAccess(context.WithoutCancel(r.Context()), a.ID, s.Now())
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, "không tìm thấy mục quyền")
		return
	case errors.Is(err, registry.ErrWrongStatus):
		s.workloadStatusConflict(w, "đã được quyết định")
		return
	case err != nil:
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionWorkloadAccessRevoke, TargetType: "workload_access", TargetID: a.ID}, err)
		s.internal(w, err)
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionWorkloadAccessRevoke, TargetType: "workload_access", TargetID: a.ID,
		Detail: s.accessAuditDetail(wl, a, map[string]any{"via": "portal", "revoked_certs": revoked, "previous_status": a.Status})})
	writeJSON(w, http.StatusOK, api.WorkloadDeleteResponse{RevokedCerts: revoked})
}
