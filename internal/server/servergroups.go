package server

import (
	"context"
	"errors"
	"net/http"
	"slices"
	"sort"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Server groups and tags (API 0.10.0, docs/vi/dev/access.md). Grants may target a
// server group or a tag; they are evaluated when a certificate is requested
// (policy.ServerAccessOn), so adding a member or a tag gives access at once
// (dangerous: recent login) and removing one takes it away and revokes in
// the same transaction (no recent login, like every revocation).

// maxAuditList caps the lists (names, principals) put into audit detail.
const maxAuditList = 20

// auditList puts list (capped at maxAuditList) and its length into detail.
func auditList(detail map[string]any, key string, list []string) {
	detail[key+"_count"] = len(list)
	if len(list) > maxAuditList {
		list = list[:maxAuditList]
		detail[key+"_truncated"] = true
	}
	if list == nil {
		list = []string{}
	}
	detail[key] = list
}

func serverRef(sv *registry.Server) api.ServerRef {
	return api.ServerRef{ID: sv.ID, Name: sv.Name, Env: string(sv.Env)}
}

// serverIndex loads every server by ID.
func (s *Server) serverIndex(ctx context.Context) (map[string]*registry.Server, []*registry.Server, error) {
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, nil, err
	}
	m := make(map[string]*registry.Server, len(svs))
	for _, sv := range svs {
		m[sv.ID] = sv
	}
	return m, svs, nil
}

// refsOf returns the servers of ids (missing ones skipped), sorted by name.
func refsOf(ids []string, byID map[string]*registry.Server) []api.ServerRef {
	out := []api.ServerRef{}
	for _, id := range ids {
		if sv, ok := byID[id]; ok {
			out = append(out, serverRef(sv))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func refNames(refs []api.ServerRef) []string {
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.Name)
	}
	return out
}

func (s *Server) groupResponse(ctx context.Context, g *registry.ServerGroup, byID map[string]*registry.Server) (api.ServerGroupResponse, error) {
	n, err := s.Store.CountGrants(ctx, registry.GrantFilter{TargetType: registry.TargetServerGroup, GroupID: g.ID})
	if err != nil {
		return api.ServerGroupResponse{}, err
	}
	return api.ServerGroupResponse{
		ID: g.ID, Name: g.Name, Description: g.Description, Servers: refsOf(g.ServerIDs, byID), Grants: n,
		CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt, UpdatedAt: g.UpdatedAt,
	}, nil
}

// validServerIDs checks a server_ids list (each a server ID, at most
// api.MaxServerIDsPerRequest) and returns it deduplicated.
func validServerIDs(ids []string) ([]string, error) {
	if len(ids) > api.MaxServerIDsPerRequest {
		return nil, bad("tối đa %d server_ids mỗi yêu cầu", api.MaxServerIDsPerRequest)
	}
	out := make([]string, 0, len(ids))
	for _, id := range ids {
		if !idRe.MatchString(id) {
			return nil, bad("server_ids chứa ID server không hợp lệ: %q", id)
		}
		if !slices.Contains(out, id) {
			out = append(out, id)
		}
	}
	return out, nil
}

func validateGroupRequest(req *api.ServerGroupRequest) error {
	if !api.ServerGroupNameRe.MatchString(req.Name) {
		return bad("name của nhóm server không hợp lệ: cần khớp %s", api.ServerGroupNameRe)
	}
	if !validText(req.Description, api.MaxDescriptionLen) {
		return bad("description tối đa %d byte, không chứa ký tự điều khiển", api.MaxDescriptionLen)
	}
	return nil
}

func (s *Server) adminListServerGroups(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	gs, err := s.Store.ListServerGroups(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	byID, _, err := s.serverIndex(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]api.ServerGroupResponse, 0, len(gs))
	for _, g := range gs {
		resp, err := s.groupResponse(ctx, g, byID)
		if err != nil {
			s.internal(w, err)
			return
		}
		out = append(out, resp)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminCreateServerGroup(w http.ResponseWriter, r *http.Request) {
	actor, _ := authn.FromContext(r.Context())
	var req api.ServerGroupRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	if err := validateGroupRequest(&req); err != nil {
		badRequest(w, err)
		return
	}
	ids, err := validServerIDs(req.ServerIDs)
	if err != nil {
		badRequest(w, err)
		return
	}
	// Server names for the audit record, read before the write so that a
	// failed read after the commit cannot lose the audit (review L4).
	byID, _, err := s.serverIndex(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	// A new group has no grant yet: its initial members gain nothing, so
	// creating it is not a dangerous operation.
	now := s.Now()
	g := &registry.ServerGroup{ID: registry.NewID(), Name: req.Name, Description: req.Description, ServerIDs: ids,
		CreatedBy: actor.PreferredUsername, CreatedAt: now, UpdatedAt: now}
	switch err := s.Store.CreateServerGroup(r.Context(), g); {
	case errors.Is(err, registry.ErrExists):
		writeErrParams(w, http.StatusConflict, api.ErrCodeServerGroupExists, "đã có nhóm server tên "+g.Name, map[string]string{"name": g.Name})
		return
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeServerNotFound, "server_ids có server không tồn tại")
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	detail := map[string]any{"name": g.Name, "description": g.Description, "server_ids": ids}
	auditList(detail, "servers", refNames(refsOf(ids, byID)))
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionServerGroupCreate, TargetType: "server_group", TargetID: g.ID, Detail: detail})
	s.writeGroup(w, r, http.StatusCreated, g.ID)
}

// writeGroup reloads group id and writes it with status. Callers audit
// BEFORE calling it, from data they already hold.
func (s *Server) writeGroup(w http.ResponseWriter, r *http.Request, status int, id string) {
	ctx := context.WithoutCancel(r.Context())
	g, err := s.Store.GetServerGroup(ctx, id)
	if err != nil {
		s.internal(w, err)
		return
	}
	byID, _, err := s.serverIndex(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	resp, err := s.groupResponse(ctx, g, byID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, status, resp)
}

func (s *Server) adminGetServerGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "nhóm server")
	if !ok {
		return
	}
	if _, err := s.Store.GetServerGroup(r.Context(), id); errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	s.writeGroup(w, r, http.StatusOK, id)
}

func (s *Server) adminUpdateServerGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "nhóm server")
	if !ok {
		return
	}
	var req api.ServerGroupRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	if req.ServerIDs != nil {
		writeErr(w, http.StatusBadRequest, "server_ids chỉ dùng khi tạo nhóm; thêm/bớt server qua /v1/admin/server-groups/{id}/members")
		return
	}
	if err := validateGroupRequest(&req); err != nil {
		badRequest(w, err)
		return
	}
	cur, err := s.Store.GetServerGroup(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	// Grants and memberships are keyed by the group ID: renaming changes no
	// access, so nothing is revoked.
	upd := &registry.ServerGroup{ID: id, Name: req.Name, Description: req.Description, UpdatedAt: s.Now()}
	switch err := s.Store.UpdateServerGroup(r.Context(), upd); {
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
		return
	case errors.Is(err, registry.ErrExists):
		writeErrParams(w, http.StatusConflict, api.ErrCodeServerGroupExists, "đã có nhóm server tên "+upd.Name, map[string]string{"name": upd.Name})
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionServerGroupUpdate, TargetType: "server_group", TargetID: id,
		Detail: map[string]any{"name": upd.Name, "description": upd.Description,
			"before": map[string]any{"name": cur.Name, "description": cur.Description}}})
	s.writeGroup(w, r, http.StatusOK, id)
}

func (s *Server) adminDeleteServerGroup(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "nhóm server")
	if !ok {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	ev := registry.AuditEvent{Action: api.ActionServerGroupDelete, TargetType: "server_group", TargetID: id, Detail: map[string]any{}}
	byID, _, err := s.serverIndex(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	g, res, err := s.Store.DeleteServerGroup(ctx, id, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
		return
	} else if err != nil {
		s.auditMutationError(r, ev, err)
		s.internal(w, err)
		return
	}
	ev.Detail["name"], ev.Detail["revoked_certs"] = g.Name, res.RevokedCerts
	auditList(ev.Detail, "servers", refNames(refsOf(g.ServerIDs, byID)))
	auditList(ev.Detail, "revoked_principals", res.RevokedPrincipals)
	addCascade(ev.Detail, res.DeletedGrants)
	_ = s.audit(r, ev)
	writeJSON(w, http.StatusOK, api.ServerGroupDeleteResponse{DeletedGrants: len(res.DeletedGrants), RevokedCerts: res.RevokedCerts})
}

func (s *Server) adminAddServerGroupMembers(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "nhóm server")
	if !ok {
		return
	}
	var req api.ServerGroupMembersRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	ids, err := validServerIDs(req.ServerIDs)
	if err != nil {
		badRequest(w, err)
		return
	}
	if len(ids) == 0 {
		writeErr(w, http.StatusBadRequest, "server_ids không được rỗng")
		return
	}
	// Everything the audit record needs, read before the write (review L4):
	// adding members grants access, its audit must not depend on reads
	// after the commit.
	cur, err := s.Store.GetServerGroup(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	byID, _, err := s.serverIndex(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	nGrants, err := s.Store.CountGrants(r.Context(), registry.GrantFilter{TargetType: registry.TargetServerGroup, GroupID: id})
	if err != nil {
		s.internal(w, err)
		return
	}
	added, err := s.Store.AddServerGroupMembers(context.WithoutCancel(r.Context()), id, ids, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		// Group or one of the servers: tell which.
		if _, gerr := s.Store.GetServerGroup(r.Context(), id); errors.Is(gerr, registry.ErrNotFound) {
			writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
			return
		}
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeServerNotFound, "server_ids có server không tồn tại; chưa thêm server nào")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	detail := map[string]any{"name": cur.Name, "added_ids": added, "grants": nGrants}
	auditList(detail, "added_servers", refNames(refsOf(added, byID)))
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionServerGroupAddMembers, TargetType: "server_group", TargetID: id, Detail: detail})
	s.writeGroupMembers(w, r, id, added)
}

func (s *Server) writeGroupMembers(w http.ResponseWriter, r *http.Request, id string, added []string) {
	ctx := context.WithoutCancel(r.Context())
	g, err := s.Store.GetServerGroup(ctx, id)
	if err != nil {
		s.internal(w, err)
		return
	}
	byID, _, err := s.serverIndex(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	resp, err := s.groupResponse(ctx, g, byID)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ServerGroupMembersResponse{Group: resp, Added: added})
}

func (s *Server) adminRemoveServerGroupMember(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "nhóm server")
	if !ok {
		return
	}
	sid := r.PathValue("server_id")
	if !idRe.MatchString(sid) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupMemberNotFound, "server không thuộc nhóm")
		return
	}
	ctx := context.WithoutCancel(r.Context())
	ev := registry.AuditEvent{Action: api.ActionServerGroupRemoveMember, TargetType: "server_group", TargetID: id,
		Detail: map[string]any{"server_id": sid}}
	if sv, err := s.Store.GetServer(ctx, sid); err == nil {
		ev.Server = sv.Name
	}
	res, err := s.Store.RemoveServerGroupMember(ctx, id, sid, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupMemberNotFound, "không tìm thấy nhóm server, hoặc server không thuộc nhóm")
		return
	} else if err != nil {
		s.auditMutationError(r, ev, err)
		s.internal(w, err)
		return
	}
	if g, err := s.Store.GetServerGroup(ctx, id); err == nil {
		ev.Detail["name"] = g.Name
	}
	ev.Detail["revoked_certs"] = res.RevokedCerts
	auditList(ev.Detail, "revoked_principals", res.RevokedPrincipals)
	_ = s.audit(r, ev)
	writeJSON(w, http.StatusOK, api.RevocationResponse{RevokedCerts: res.RevokedCerts})
}

// normalizeTagsRequest validates the tags of PUT .../tags and returns them
// sorted and deduplicated.
func normalizeTagsRequest(tags []string) ([]string, error) {
	if tags == nil {
		return nil, bad("thiếu tags (gửi [] để gỡ mọi tag)")
	}
	out := []string{}
	for _, t := range tags {
		if !api.TagRe.MatchString(t) {
			return nil, bad("tag %q không hợp lệ: cần khớp %s", t, api.TagRe)
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	if len(out) > api.MaxTagsPerServer {
		return nil, bad("tối đa %d tag mỗi server", api.MaxTagsPerServer)
	}
	slices.Sort(out)
	return out, nil
}

func (s *Server) adminSetServerTags(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "server")
	if !ok {
		return
	}
	var req api.ServerTagsRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	tags, err := normalizeTagsRequest(req.Tags)
	if err != nil {
		badRequest(w, err)
		return
	}
	cur, err := s.Store.GetServer(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	// Adding a tag gives the server every grant of that tag: dangerous.
	// Removing only revokes: never slowed down by a re-login. The store
	// re-checks inside its transaction (allowAdd), so a concurrent change of
	// the tags cannot turn a "remove only" request into an addition.
	adds := false
	for _, t := range tags {
		if !cur.HasTag(t) {
			adds = true
			break
		}
	}
	if adds && !s.requireRecentLogin(w, r, opAddServerTags) {
		return
	}
	ctx := context.WithoutCancel(r.Context())
	ev := registry.AuditEvent{Action: api.ActionServerTags, TargetType: "server", TargetID: id, Server: cur.Name, Detail: map[string]any{}}
	res, err := s.Store.SetServerTags(ctx, id, tags, adds, s.Now())
	if errors.Is(err, registry.ErrTagAddNotAllowed) {
		// Tags changed since our read: the request now adds one.
		if !s.requireRecentLogin(w, r, opAddServerTags) {
			return
		}
		res, err = s.Store.SetServerTags(ctx, id, tags, true, s.Now())
	}
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
		return
	case errors.Is(err, registry.ErrInvalidTag):
		writeErr(w, http.StatusBadRequest, "tags không hợp lệ")
		return
	case err != nil:
		s.auditMutationError(r, ev, err)
		s.internal(w, err)
		return
	}
	ev.Detail["before"], ev.Detail["tags"], ev.Detail["added"], ev.Detail["removed"], ev.Detail["revoked_certs"] =
		res.Before, res.After, res.Added, res.Removed, res.RevokedCerts
	auditList(ev.Detail, "revoked_principals", res.RevokedPrincipals)
	_ = s.audit(r, ev)
	sv, err := s.Store.GetServer(ctx, id)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.ServerTagsResponse{Server: toServerResponse(sv), Added: res.Added, Removed: res.Removed,
		RevokedCerts: res.RevokedCerts})
}

func (s *Server) adminListTags(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	byTag := map[string][]api.ServerRef{}
	for _, sv := range svs { // sorted by name
		for _, t := range sv.Tags {
			byTag[t] = append(byTag[t], serverRef(sv))
		}
	}
	// Tags that only appear in grants are listed too (no server yet).
	gs, err := s.Store.ListGrants(ctx, registry.GrantFilter{TargetType: registry.TargetTag})
	if err != nil {
		s.internal(w, err)
		return
	}
	grants := map[string]int64{}
	for _, g := range gs {
		grants[g.Tag]++
		if _, ok := byTag[g.Tag]; !ok {
			byTag[g.Tag] = []api.ServerRef{}
		}
	}
	out := make([]api.TagSummary, 0, len(byTag))
	for t, refs := range byTag {
		out = append(out, api.TagSummary{Tag: t, Servers: refs, Grants: grants[t]})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Tag < out[j].Tag })
	writeJSON(w, http.StatusOK, out)
}
