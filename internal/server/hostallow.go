package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Admin-managed policy.host_allow (API 0.8.0):
//
//	GET    /v1/admin/host-allow                s.admin
//	POST   /v1/admin/host-allow                s.admin + s.fresh(opAddHostAllow)
//	DELETE /v1/admin/host-allow?pattern=<p>    s.admin + s.fresh(opRemoveHostAllow)
//
// The effective list is the static policy.host_allow of the CA config
// (source "config", read-only: the floor) plus the patterns stored in the
// registry (source "admin"). It is read from the store on every request that
// decides on it (hostSign, server create/update, features), never cached and
// never written into the shared policy.Config, so a change applies at once on
// every replica. Removing a pattern only stops NEW host certificates;
// certificates already issued stay valid until they expire (host certs are
// not on the KRL).
//
// Widening the list lets the nodes of more servers obtain host certificates,
// i.e. decides which nodes may impersonate which hostnames. Administrators
// are already trusted with that (they set server hostnames and node
// clients), so no second approver is required, but both writes need a recent
// login (and the elevated client when configured), are rate limited per
// admin, and are audited in the same transaction as the change; refusals
// (admin chain included) are audited too.

// effectiveHostAllow returns the effective host_allow list (static ∪ admin)
// read now, and the admin entries.
func (s *Server) effectiveHostAllow(ctx context.Context) ([]string, []*registry.HostAllowEntry, error) {
	entries, err := s.Store.ListHostAllow(ctx)
	if err != nil {
		return nil, nil, err
	}
	admin := make([]string, 0, len(entries))
	for _, e := range entries {
		admin = append(admin, e.Pattern)
	}
	return policy.EffectiveHostAllow(s.staticHostAllow(), admin), entries, nil
}

func (s *Server) staticHostAllow() []string {
	if s.Policy == nil {
		return nil
	}
	return s.Policy.HostAllow
}

// isStaticHostAllow reports whether pattern is one of the config's patterns.
func (s *Server) isStaticHostAllow(pattern string) bool {
	k := policy.HostAllowKey(pattern)
	return slices.ContainsFunc(s.staticHostAllow(), func(p string) bool { return policy.HostAllowKey(p) == k })
}

// nodeServers: servers with a node_client (only their nodes obtain host
// certificates through the registry).
func nodeServers(svs []*registry.Server) []*registry.Server {
	var out []*registry.Server
	for _, sv := range svs {
		if sv.NodeClient != "" {
			out = append(out, sv)
		}
	}
	return out
}

// matchingServers: servers of svs whose hostname matches pattern.
func matchingServers(svs []*registry.Server, pattern string) []*registry.Server {
	var out []*registry.Server
	for _, sv := range svs {
		if policy.MatchHostAllow(sv.Hostname, []string{pattern}) {
			out = append(out, sv)
		}
	}
	return out
}

// strandedServers: servers of svs that match pattern but none of remaining.
func strandedServers(svs []*registry.Server, pattern string, remaining []string) []api.HostAllowServer {
	out := []api.HostAllowServer{}
	for _, sv := range matchingServers(svs, pattern) {
		if !policy.MatchHostAllow(sv.Hostname, remaining) {
			out = append(out, api.HostAllowServer{ID: sv.ID, Name: sv.Name, Hostname: sv.Hostname})
		}
	}
	return out
}

// withoutPattern returns list minus pattern (one occurrence, compared by
// key).
func withoutPattern(list []string, pattern string) []string {
	k := policy.HostAllowKey(pattern)
	out := make([]string, 0, len(list))
	removed := false
	for _, p := range list {
		if !removed && policy.HostAllowKey(p) == k {
			removed = true
			continue
		}
		out = append(out, p)
	}
	return out
}

// hostAllowEntry builds the API entry of one pattern.
func hostAllowEntry(pattern, source string, e *registry.HostAllowEntry, svs []*registry.Server, remaining []string) api.HostAllowEntry {
	out := api.HostAllowEntry{Pattern: pattern, Source: source, Warning: policy.HostAllowPatternWarning(pattern),
		Servers: len(matchingServers(svs, pattern)), AffectedIfRemoved: []api.HostAllowServer{}}
	if e != nil {
		at := e.CreatedAt
		out.CreatedBy, out.CreatedByUsername, out.CreatedAt = e.CreatedBy, e.CreatedByUsername, &at
	}
	if source == api.HostAllowSourceAdmin {
		out.AffectedIfRemoved = strandedServers(svs, pattern, remaining)
	}
	return out
}

func (s *Server) adminListHostAllow(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	entries, err := s.Store.ListHostAllow(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	svs = nodeServers(svs)
	out := api.HostAllowResponse{Patterns: []api.HostAllowEntry{}, AdminPatterns: len(entries),
		MaxAdminPatterns: api.HostAllowMaxAdminPatterns}
	for _, p := range policy.EffectiveHostAllow(s.staticHostAllow(), nil) {
		out.Patterns = append(out.Patterns, hostAllowEntry(p, api.HostAllowSourceConfig, nil, svs, nil))
	}
	for _, e := range entries {
		// Remaining after removing this admin row: a config copy of the same
		// pattern keeps it effective.
		remaining := policy.EffectiveHostAllow(s.staticHostAllow(), withoutPattern(adminPatterns(entries), e.Pattern))
		out.Patterns = append(out.Patterns, hostAllowEntry(e.Pattern, api.HostAllowSourceAdmin, e, svs, remaining))
	}
	writeJSON(w, http.StatusOK, out)
}

func adminPatterns(entries []*registry.HostAllowEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Pattern)
	}
	return out
}

// hostAllowEvent builds a host_allow.add / host_allow.remove event about
// pattern ("" when unknown).
func hostAllowEvent(action, pattern string, detail map[string]any) registry.AuditEvent {
	if detail == nil {
		detail = map[string]any{}
	}
	if pattern != "" {
		detail["pattern"] = pattern
	}
	return registry.AuditEvent{Action: action, TargetType: "host_allow", TargetID: pattern, Detail: detail}
}

// maxAuditServers: server names listed in host_allow audit detail.
const maxAuditServers = 20

func auditServerNames(svs []api.HostAllowServer) []string {
	out := []string{}
	for i, sv := range svs {
		if i == maxAuditServers {
			break
		}
		out = append(out, sv.Name)
	}
	return out
}

// hostAllowDeny audits a refused host_allow write and writes the error.
func (s *Server) hostAllowDeny(w http.ResponseWriter, r *http.Request, action, pattern string, code int, errCode, msg, reason string, params map[string]string) {
	id, _ := authn.FromContext(r.Context())
	e := hostAllowEvent(action, pattern, map[string]any{"reason": reason})
	e.Result = registry.ResultDenied
	s.auditDenial(r, id.Subject, e)
	writeErrParams(w, code, errCode, msg, params)
}

func (s *Server) adminAddHostAllow(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	act := api.ActionHostAllowAdd
	if s.rateLimited(w, s.lim.hostAllow, "admin.host_allow", id.Subject) {
		return
	}
	var req api.HostAllowRequest
	if err := decodeStrict(w, r, &req); err != nil {
		s.hostAllowDeny(w, r, act, "", http.StatusBadRequest, "", err.Error(), "invalid body", nil)
		return
	}
	pattern, err := policy.NormalizeHostAllowPattern(req.Pattern)
	if err != nil {
		e := hostAllowEvent(act, "", map[string]any{"reason": "invalid pattern", "pattern_bytes": len(req.Pattern)})
		e.Result = registry.ResultDenied
		s.auditDenial(r, id.Subject, e)
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.isStaticHostAllow(pattern) {
		s.hostAllowDeny(w, r, act, pattern, http.StatusConflict, api.ErrCodeHostAllowExists,
			"mẫu "+pattern+" đã có trong policy.host_allow của cấu hình CA (cố định, không cần thêm)", "pattern in config",
			map[string]string{"pattern": pattern})
		return
	}
	ctx := r.Context()
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	svs = nodeServers(svs)
	matching := len(matchingServers(svs, pattern))
	warning := policy.HostAllowPatternWarning(pattern)
	entry := &registry.HostAllowEntry{Pattern: pattern, CreatedBy: id.Subject, CreatedByUsername: id.PreferredUsername,
		CreatedAt: s.Now().UTC().Truncate(time.Microsecond)}
	var ev *registry.AuditEvent
	// The host_allow.add event is stored in the insert's own transaction
	// (fail-closed: no event, no pattern). Detached: atomic either way.
	err = s.Store.AddHostAllow(context.WithoutCancel(ctx), entry, api.HostAllowMaxAdminPatterns,
		func(e *registry.HostAllowEntry) (*registry.AuditEvent, error) {
			a := hostAllowEvent(act, e.Pattern, map[string]any{"source": api.HostAllowSourceAdmin,
				"matching_servers": matching, "broad": warning != ""})
			s.auditFill(r, &a)
			ev = &a
			return &a, nil
		})
	s.hostPatterns.invalidate() // /v1/client-config follows the change at once (this replica)
	switch {
	case errors.Is(err, registry.ErrExists):
		s.hostAllowDeny(w, r, act, pattern, http.StatusConflict, api.ErrCodeHostAllowExists,
			"mẫu "+pattern+" đã có trong danh sách host_allow", "pattern exists", map[string]string{"pattern": pattern})
		return
	case errors.Is(err, registry.ErrHostAllowLimit):
		s.hostAllowDeny(w, r, act, pattern, http.StatusConflict, api.ErrCodeHostAllowLimit,
			"đã có "+strconv.Itoa(api.HostAllowMaxAdminPatterns)+" mẫu host_allow do admin thêm (tối đa); gỡ bớt mẫu không dùng hoặc gộp bằng mẫu rộng hơn", "limit reached",
			map[string]string{"max": strconv.Itoa(api.HostAllowMaxAdminPatterns)})
		return
	case errors.Is(err, registry.ErrInvalidHostAllow):
		writeErr(w, http.StatusBadRequest, "mẫu host_allow không hợp lệ")
		return
	case err != nil:
		// Rolled back (audit write included): nothing changed.
		s.auditMutationError(r, hostAllowEvent(act, pattern, map[string]any{"source": api.HostAllowSourceAdmin}), err)
		s.internal(w, err)
		return
	}
	s.Log.Info("audit", auditAttrs(ev)...)
	entries, err := s.Store.ListHostAllow(ctx)
	if err != nil {
		// Committed already: answer with what is known.
		entries = []*registry.HostAllowEntry{entry}
	}
	remaining := policy.EffectiveHostAllow(s.staticHostAllow(), withoutPattern(adminPatterns(entries), pattern))
	writeJSON(w, http.StatusCreated, hostAllowEntry(pattern, api.HostAllowSourceAdmin, entry, svs, remaining))
}

// removalPattern canonicalises the ?pattern= of DELETE: the add rules when
// they accept it (IP literals in canonical form), otherwise lowercased and
// trimmed, so a row stored under older rules can still be removed.
func removalPattern(raw string) string {
	if p, err := policy.NormalizeHostAllowPattern(raw); err == nil {
		return p
	}
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
}

func (s *Server) adminRemoveHostAllow(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	act := api.ActionHostAllowRemove
	if s.rateLimited(w, s.lim.hostAllow, "admin.host_allow", id.Subject) {
		return
	}
	q := r.URL.Query()
	if len(q) != 1 || len(q["pattern"]) != 1 || strings.TrimSpace(q.Get("pattern")) == "" ||
		len(q.Get("pattern")) > 2*policy.MaxHostAllowPatternLen {
		s.hostAllowDeny(w, r, act, "", http.StatusBadRequest, "",
			"cần đúng một tham số query pattern (mẫu cần gỡ, đã URL-encode), không tham số nào khác", "invalid query", nil)
		return
	}
	pattern := removalPattern(q.Get("pattern"))
	if !validText(pattern, 2*policy.MaxHostAllowPatternLen) {
		s.hostAllowDeny(w, r, act, "", http.StatusBadRequest, "", "pattern chứa ký tự không hợp lệ", "invalid query", nil)
		return
	}
	ctx := r.Context()
	allow, entries, err := s.effectiveHostAllow(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	stored := slices.ContainsFunc(entries, func(e *registry.HostAllowEntry) bool { return e.Pattern == pattern })
	if !stored {
		if s.isStaticHostAllow(pattern) {
			s.hostAllowDeny(w, r, act, pattern, http.StatusConflict, api.ErrCodeConfigManaged,
				"mẫu "+pattern+" nằm trong policy.host_allow của cấu hình CA; chỉ gỡ được bằng cách sửa file cấu hình rồi khởi động lại CA",
				"pattern in config", map[string]string{"pattern": pattern})
			return
		}
		s.hostAllowDeny(w, r, act, pattern, http.StatusNotFound, api.ErrCodeHostAllowNotFound, "không tìm thấy mẫu host_allow "+pattern, "pattern not found",
			map[string]string{"pattern": pattern})
		return
	}
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	svs = nodeServers(svs)
	// Snapshot just before the change (informational: a server edited
	// concurrently may differ; hostSign re-reads both on every request).
	affected := strandedServers(svs, pattern, withoutPattern(allow, pattern))
	if s.isStaticHostAllow(pattern) {
		affected = []api.HostAllowServer{} // the config copy keeps it effective
	}
	var ev *registry.AuditEvent
	_, err = s.Store.DeleteHostAllow(context.WithoutCancel(ctx), pattern,
		func(e *registry.HostAllowEntry) (*registry.AuditEvent, error) {
			a := hostAllowEvent(act, e.Pattern, map[string]any{"source": api.HostAllowSourceAdmin,
				"created_by": e.CreatedBy, "created_by_username": e.CreatedByUsername,
				"matching_servers": len(matchingServers(svs, pattern)),
				"affected_servers": len(affected), "affected_server_names": auditServerNames(affected)})
			s.auditFill(r, &a)
			ev = &a
			return &a, nil
		})
	s.hostPatterns.invalidate() // /v1/client-config follows the change at once (this replica)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		// Removed concurrently by another administrator.
		s.hostAllowDeny(w, r, act, pattern, http.StatusNotFound, api.ErrCodeHostAllowNotFound, "không tìm thấy mẫu host_allow "+pattern, "pattern not found",
			map[string]string{"pattern": pattern})
		return
	case err != nil:
		s.auditMutationError(r, hostAllowEvent(act, pattern, map[string]any{"source": api.HostAllowSourceAdmin}), err)
		s.internal(w, err)
		return
	}
	s.Log.Info("audit", auditAttrs(ev)...)
	writeJSON(w, http.StatusOK, api.HostAllowDeleteResponse{Pattern: pattern, AffectedServers: affected})
}

// hostAllowList renders allow for messages: at most maxListed patterns.
func hostAllowList(allow []string) string {
	const maxListed = 10
	if len(allow) <= maxListed {
		return strings.Join(allow, ", ")
	}
	return strings.Join(allow[:maxListed], ", ") + ", … (+" + strconv.Itoa(len(allow)-maxListed) + " mẫu)"
}
