package server

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// grantEvent builds the audit event of a grant mutation. For user grants the
// affected user is the subject; group, role and everyone grants record the
// group or realm role in detail (subject_type, subject);
// device grants record the device (and its owner when d, the device
// record, is known). The target is in detail.target_type, plus
// server_group_id/server_group or tag for group and tag grants (server is
// then empty).
func grantEvent(action string, g *registry.Grant, server string, d *registry.Device, detail map[string]any) registry.AuditEvent {
	detail["subject_type"], detail["subject"] = g.SubjectType, g.Subject
	detail["target_type"] = g.Target()
	switch g.Target() {
	case registry.TargetServerGroup:
		detail["server_group_id"], detail["server_group"] = g.GroupID, g.GroupName
	case registry.TargetTag:
		detail["tag"] = g.Tag
	}
	e := registry.AuditEvent{Action: action, TargetType: "grant", TargetID: g.ID, Server: server, Account: g.Account, Detail: detail}
	switch g.SubjectType {
	case registry.SubjectUser:
		e.User = g.Subject
	case registry.SubjectDevice:
		e.DeviceID = g.Subject
		if d != nil {
			e.User, e.UserSub = d.OwnerUsername, d.OwnerSub
			detail["owner_username"], detail["device_name"] = d.OwnerUsername, d.Name
		}
	}
	return e
}

// badRequest answers 400 with err's message; an errBadInput made by badCode
// also gives its code and params, anything else the generic bad_request.
func badRequest(w http.ResponseWriter, err error) {
	var bi errBadInput
	if errors.As(err, &bi) {
		writeErrParams(w, http.StatusBadRequest, bi.code, bi.msg, bi.params)
		return
	}
	writeErr(w, http.StatusBadRequest, err.Error())
}

// ---- user: GET /v1/servers ----

func (s *Server) myServers(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	q := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("q")))
	if len(q) > api.MaxQueryLen || !validText(q, api.MaxQueryLen) {
		writeErr(w, http.StatusBadRequest, "q quá dài hoặc chứa ký tự không hợp lệ")
		return
	}
	// Optional ?device_id=: also list grants to that device. Display only
	// (no proof of possession here; /v1/ssh/sign decides), so the device
	// must merely belong to the caller; someone else's device, an unknown
	// one and a malformed ID all answer the same 404.
	var dev *registry.Device
	if qs := r.URL.Query(); qs.Has("device_id") {
		did := qs.Get("device_id")
		if !idRe.MatchString(did) {
			writeErrCode(w, http.StatusNotFound, api.ErrCodeDeviceNotFound, "không tìm thấy thiết bị")
			return
		}
		d, err := s.Store.GetDevice(r.Context(), did)
		if errors.Is(err, registry.ErrNotFound) || (err == nil && d.OwnerSub != id.Subject) {
			writeErrCode(w, http.StatusNotFound, api.ErrCodeDeviceNotFound, "không tìm thấy thiết bị")
			return
		} else if err != nil {
			s.internal(w, err)
			return
		}
		dev = d
	}
	now := s.Now()
	acc, err := s.accessOf(r.Context(), id, dev, now)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := []api.MyServer{}
	idx := map[string]int{}
	for _, a := range acc {
		sv := &a.Server
		if q != "" && !containsFold(sv.Name, q) && !containsFold(sv.Hostname, q) && !containsFold(sv.Description, q) {
			continue
		}
		i, ok := idx[sv.ID]
		if !ok {
			i = len(out)
			idx[sv.ID] = i
			tags := sv.Tags
			if tags == nil {
				tags = []string{}
			}
			out = append(out, api.MyServer{
				ID: sv.ID, Name: sv.Name, Hostname: sv.Hostname, Address: sv.Address, Port: sv.Port, Env: string(sv.Env),
				Description: sv.Description, Tags: append([]string{}, tags...), Accounts: []api.MyAccount{},
			})
		}
		out[i].Accounts = append(out[i].Accounts, api.MyAccount{
			Account: a.Account, Principal: a.Principal, Via: a.Via, ExpiresAt: a.ExpiresAt,
			Sensitive: a.Sensitive, HardwareKeyRequired: a.HardwareKeyRequired,
		})
	}
	writeJSON(w, http.StatusOK, out)
}

// accessOf loads and evaluates the grants of id on device d (nil = none)
// exactly as sign does.
func (s *Server) accessOf(ctx context.Context, id *authn.Identity, d *registry.Device, now time.Time) ([]policy.ServerAccess, error) {
	deviceID := ""
	if d != nil {
		deviceID = d.ID
	}
	grants, err := s.Store.AccessFor(ctx, s.Policy.AccessSubjects(id, deviceID), now)
	if err != nil {
		return nil, err
	}
	return s.Policy.ServerAccessOn(id, d, grants, now), nil
}

// ---- admin: servers ----

func toServerResponse(sv *registry.Server) api.ServerResponse {
	acc := sv.Accounts
	if acc == nil {
		acc = []string{}
	}
	tags, groups := sv.Tags, sv.GroupIDs
	if tags == nil {
		tags = []string{}
	}
	if groups == nil {
		groups = []string{}
	}
	return api.ServerResponse{
		ID: sv.ID, Name: sv.Name, Hostname: sv.Hostname, Address: sv.Address, Port: sv.Port, Env: string(sv.Env),
		Description: sv.Description, Accounts: acc, NodeClient: sv.NodeClient,
		NodeClientPinned: sv.NodeClientSub != "", Tags: tags, ServerGroupIDs: groups,
		CreatedAt: sv.CreatedAt, UpdatedAt: sv.UpdatedAt,
	}
}

func (s *Server) adminListServers(w http.ResponseWriter, r *http.Request) {
	svs, err := s.Store.ListServers(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]api.ServerResponse, 0, len(svs))
	for _, sv := range svs {
		out = append(out, toServerResponse(sv))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminCreateServer(w http.ResponseWriter, r *http.Request) {
	var req api.ServerRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	sv, err := serverFromRequest(&req)
	if err != nil {
		badRequest(w, err)
		return
	}
	if err := s.checkProvisionRequest(&req); err != nil {
		badRequest(w, err)
		return
	}
	allow, _, err := s.effectiveHostAllow(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := checkHostAllow(sv, allow); err != nil {
		badRequest(w, err)
		return
	}
	if !s.checkHostnameFree(w, r, sv) {
		return
	}
	// The response may carry a one-time secret; no cache may keep it. Set
	// before any write so error responses carry it too.
	w.Header().Set("Cache-Control", "no-store")
	// Minting a node credential is dangerous (reauth.go): before any write.
	if req.ProvisionNodeClient && !s.requireRecentLogin(w, r, opProvisionNodeClient) {
		return
	}
	// Attaching an existing client lets it obtain host certificates for
	// this hostname (policy.host_allow): dangerous too.
	if !req.ProvisionNodeClient && sv.NodeClient != "" && len(allow) > 0 &&
		!s.requireRecentLogin(w, r, opAttachNodeClient) {
		return
	}
	sv.ID = registry.NewID()
	sv.CreatedAt, sv.UpdatedAt = s.Now(), s.Now()
	if err := s.Store.CreateServer(r.Context(), sv); err != nil {
		switch {
		case errors.Is(err, registry.ErrExists):
			writeErrParams(w, http.StatusConflict, api.ErrCodeServerExists, "đã có server tên "+sv.Name, map[string]string{"name": sv.Name})
		case errors.Is(err, registry.ErrNodeClientInUse):
			writeNodeClientInUse(w, sv.NodeClient)
		default:
			s.internal(w, err)
		}
		return
	}
	// Database first (unique name/node_client checks), then Keycloak; a
	// Keycloak failure rolls the row back.
	var secret string
	if req.ProvisionNodeClient {
		var ok bool
		if secret, ok = s.provisionNodeClient(w, r, sv); !ok {
			return
		}
	}
	// Never put the secret in audit detail (it is also logged).
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionServerCreate, TargetType: "server", TargetID: sv.ID,
		Server: sv.Name, Detail: map[string]any{"hostname": sv.Hostname, "address": sv.Address, "port": sv.Port, "env": sv.Env,
			"accounts": sv.Accounts, "node_client": sv.NodeClient, "provisioned_node_client": req.ProvisionNodeClient,
			"node_client_pinned": sv.NodeClientSub != ""}})
	writeJSON(w, http.StatusCreated, api.ServerCreateResponse{ServerResponse: toServerResponse(sv), NodeClientSecret: secret})
}

// pathID returns the {id} path value, or writes 404 if it cannot be an ID.
func pathID(w http.ResponseWriter, r *http.Request, what string) (string, bool) {
	id := r.PathValue("id")
	if !idRe.MatchString(id) {
		code := api.ErrCodeNotFound
		switch what {
		case "server":
			code = api.ErrCodeServerNotFound
		case "grant":
			code = api.ErrCodeGrantNotFound
		case "nhóm server":
			code = api.ErrCodeServerGroupNotFound
		}
		writeErrCode(w, http.StatusNotFound, code, "không tìm thấy "+what)
		return "", false
	}
	return id, true
}

func (s *Server) adminGetServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "server")
	if !ok {
		return
	}
	sv, err := s.Store.GetServer(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toServerResponse(sv))
}

func (s *Server) adminUpdateServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "server")
	if !ok {
		return
	}
	var req api.ServerRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	if req.ProvisionNodeClient {
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeProvisionOnCreateOnly, "provision_node_client chỉ dùng khi tạo server; sửa node_client không tạo client mới trên Keycloak")
		return
	}
	upd, err := serverFromRequest(&req)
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
	if upd.Name != cur.Name {
		// The name is part of every principal; renaming would silently
		// orphan the principals files on nodes. Delete and recreate instead.
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeServerRenameForbidden, "không được đổi name của server (name nằm trong principal); hãy xóa và tạo lại")
		return
	}
	// Effective host_allow (config ∪ admin patterns), read now.
	allow, _, err := s.effectiveHostAllow(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	// The hostname of a server with a node must stay within host_allow
	// (checked before any re-login prompt; unrelated edits are not re-checked).
	if upd.Hostname != cur.Hostname || upd.NodeClient != cur.NodeClient {
		if err := checkHostAllow(upd, allow); err != nil {
			badRequest(w, err)
			return
		}
		upd.ID = cur.ID // for checkHostnameFree: not a conflict with itself
		if !s.checkHostnameFree(w, r, upd) {
			return
		}
	}
	// Changing node_client decides which node gets this server's principals
	// (and may delete the old Keycloak client); changing env changes the
	// policy (MFA, hardware keys) of every account: dangerous (reauth.go).
	if upd.NodeClient != cur.NodeClient && !s.requireRecentLogin(w, r, opChangeNodeClient) {
		return
	}
	if upd.Env != cur.Env && !s.requireRecentLogin(w, r, opChangeServerEnv) {
		return
	}
	// Adding a login account can grant access at once: group, tag and
	// everyone grants may name an account the server does not have yet
	// (security review M2).
	for _, a := range upd.Accounts {
		if !cur.HasAccount(a) {
			if !s.requireRecentLogin(w, r, opAddServerAccounts) {
				return
			}
			break
		}
	}
	// Host certificates follow the hostname of a server with a node while
	// policy.host_allow is on: moving it is dangerous.
	if upd.Hostname != cur.Hostname && upd.NodeClient != "" && len(allow) > 0 &&
		!s.requireRecentLogin(w, r, opChangeServerHostname) {
		return
	}
	upd.ID, upd.CreatedAt, upd.UpdatedAt = cur.ID, cur.CreatedAt, s.Now()
	// For the response only (the store keeps them): tags and memberships.
	upd.Tags, upd.GroupIDs = cur.Tags, cur.GroupIDs
	// For the response only: the store keeps the pin while node_client is
	// unchanged and clears it otherwise, whatever upd says.
	if upd.NodeClient == cur.NodeClient {
		upd.NodeClientSub = cur.NodeClientSub
	}
	// Detached context: the transaction (update + cascade + revoke) must not
	// be cut short by a client disconnect; it is atomic either way.
	ctx := context.WithoutCancel(r.Context())
	ev := registry.AuditEvent{Action: api.ActionServerUpdate, TargetType: "server", TargetID: id, Server: cur.Name,
		Detail: map[string]any{"hostname": upd.Hostname, "address": upd.Address, "port": upd.Port, "env": upd.Env,
			"accounts": upd.Accounts, "node_client": upd.NodeClient,
			"before": map[string]any{"hostname": cur.Hostname, "address": cur.Address, "port": cur.Port, "env": cur.Env,
				"accounts": cur.Accounts, "node_client": cur.NodeClient}}}
	res, err := s.Store.UpdateServer(ctx, upd, s.Now(), s.Policy.ServerRevokePlan)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
		return
	case errors.Is(err, registry.ErrNodeClientInUse):
		writeNodeClientInUse(w, upd.NodeClient)
		return
	case err != nil:
		s.auditMutationError(r, ev, err)
		s.internal(w, err)
		return
	}
	ev.Detail["removed_accounts"], ev.Detail["revoked_accounts"], ev.Detail["revoked_certs"] =
		res.RemovedAccounts, res.RevokedAccounts, res.RevokedCerts
	// Host certs naming the old hostname / from the old node client are on
	// the Host CA's KRL now (docs/vi/dev/keys.md section 9).
	ev.Detail["revoked_host_certs"] = res.RevokedHostCerts
	addCascade(ev.Detail, res.DeletedGrants)
	// node_client changed or cleared: best-effort removal of the old client,
	// only if SSHTrust created it for this server. A new node_client is never
	// created or adopted here.
	var removed bool
	var note string
	if cur.NodeClient != "" && cur.NodeClient != upd.NodeClient && s.NodeClients != nil {
		removed, note = s.removeNodeClient(r, cur)
		ev.Detail["old_node_client_removed"], ev.Detail["old_node_client_note"] = removed, note
	}
	_ = s.audit(r, ev)
	writeJSON(w, http.StatusOK, api.ServerUpdateResponse{
		Server: toServerResponse(upd), RemovedAccounts: res.RemovedAccounts, RevokedCerts: res.RevokedCerts,
		RevokedHostCerts: res.RevokedHostCerts, OldNodeClientRemoved: removed, OldNodeClientNote: note,
	})
}

func (s *Server) adminDeleteServer(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "server")
	if !ok {
		return
	}
	ev := registry.AuditEvent{Action: api.ActionServerDelete, TargetType: "server", TargetID: id, Detail: map[string]any{}}
	sv, res, err := s.Store.DeleteServer(context.WithoutCancel(r.Context()), id, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
		return
	} else if err != nil {
		s.auditMutationError(r, ev, err)
		s.internal(w, err)
		return
	}
	ev.Server = sv.Name
	ev.Detail = map[string]any{"hostname": sv.Hostname, "env": sv.Env, "accounts": sv.Accounts,
		"node_client": sv.NodeClient, "revoked_certs": res.RevokedCerts, "revoked_host_certs": res.RevokedHostCerts}
	addCascade(ev.Detail, res.DeletedGrants)
	// After the deletion and revocation committed: best-effort cleanup of
	// the Keycloak client SSHTrust created for this server.
	removed, note := s.removeNodeClient(r, sv)
	if s.NodeClients != nil && sv.NodeClient != "" {
		ev.Detail["node_client_removed"], ev.Detail["node_client_note"] = removed, note
	}
	_ = s.audit(r, ev)
	writeJSON(w, http.StatusOK, api.ServerDeleteResponse{RevokedCerts: res.RevokedCerts,
		RevokedHostCerts: res.RevokedHostCerts, NodeClientRemoved: removed, NodeClientNote: note})
}

// checkHostAllow refuses (400) a server with a node_client whose hostname is
// outside the effective host_allow allow while it is non-empty: its node
// could never obtain a host certificate. Servers without a node are not
// restricted.
func checkHostAllow(sv *registry.Server, allow []string) error {
	if sv.NodeClient == "" {
		return nil
	}
	if err := policy.CheckServerHostnameIn(sv.Hostname, allow); err != nil {
		code, _ := policy.ErrorCode(err)
		return badCode(code, map[string]string{"hostname": sv.Hostname}, "hostname %s nằm ngoài policy.host_allow của CA (%s) nên node của server này không xin được host certificate; "+
			"dùng hostname trong phạm vi đó, bỏ node_client, hoặc thêm mẫu khớp hostname ở mục host_allow của admin portal",
			sv.Hostname, hostAllowList(allow))
	}
	return nil
}

// checkHostnameFree writes 409 when sv's hostname is already used by another
// server and either of the two has a node_client (policy.HostnameConflict):
// the node would certify a hostname another server also claims.
func (s *Server) checkHostnameFree(w http.ResponseWriter, r *http.Request, sv *registry.Server) bool {
	svs, err := s.Store.ListServers(r.Context())
	if err != nil {
		s.internal(w, err)
		return false
	}
	if o := policy.HostnameConflict(sv, svs); o != nil {
		writeErrParams(w, http.StatusConflict, api.ErrCodeHostnameInUse, "hostname "+sv.Hostname+" đã dùng cho server "+o.Name+
			"; khi một trong hai server có node_client thì hostname không được trùng (node xin host certificate theo hostname "+
			"của server, trùng thì không rõ node nào sở hữu hostname) — dùng hostname riêng hoặc bỏ node_client",
			map[string]string{"hostname": sv.Hostname, "server": o.Name})
		return false
	}
	return true
}

func nodeClientInUseMsg(client string) string {
	return "node_client " + client + " đã gắn với server khác; mỗi node_client chỉ được gắn một server"
}

func writeNodeClientInUse(w http.ResponseWriter, client string) {
	writeErrParams(w, http.StatusConflict, api.ErrCodeNodeClientInUse, nodeClientInUseMsg(client), map[string]string{"node_client": client})
}

// maxCascadeIDs: grant IDs listed in audit detail; beyond that only the count.
const maxCascadeIDs = 20

func addCascade(detail map[string]any, ids []string) {
	detail["deleted_grants"] = len(ids)
	if len(ids) > 0 && len(ids) <= maxCascadeIDs {
		detail["deleted_grant_ids"] = ids
	}
}

// auditMutationError records a failed admin mutation (result=error). The
// store transaction rolled back, so nothing changed and the admin can retry.
func (s *Server) auditMutationError(r *http.Request, e registry.AuditEvent, err error) {
	e.Result = registry.ResultError
	if e.Detail == nil {
		e.Detail = map[string]any{}
	}
	e.Detail["error"] = err.Error()
	_ = s.audit(r, e)
}

// ---- admin: grants ----

func toGrantResponse(g *registry.Grant, serverName string, d *registry.Device, now time.Time) api.GrantResponse {
	out := api.GrantResponse{
		ID: g.ID, TargetType: string(g.Target()), ServerID: g.ServerID, Server: serverName, Account: g.Account,
		ServerGroupID: g.GroupID, ServerGroup: g.GroupName, Tag: g.Tag,
		SubjectType: string(g.SubjectType),
		Subject:     g.Subject, ExpiresAt: g.ExpiresAt, Expired: !g.ActiveAt(now), Reason: g.Reason,
		CreatedBy: g.CreatedBy, CreatedAt: g.CreatedAt,
	}
	if g.Target() == registry.TargetServer {
		out.Principal = api.ServerPrincipal(serverName, g.Account)
	}
	if g.SubjectType == registry.SubjectDevice && d != nil {
		out.DeviceOwner, out.DeviceName, out.DeviceStatus = d.OwnerUsername, d.Name, string(d.Status)
	}
	return out
}

// grantDevices loads the device records of the device grants in gs (missing
// devices are simply absent from the map).
func (s *Server) grantDevices(ctx context.Context, gs []*registry.Grant) (map[string]*registry.Device, error) {
	out := map[string]*registry.Device{}
	for _, g := range gs {
		if g.SubjectType != registry.SubjectDevice {
			continue
		}
		if _, ok := out[g.Subject]; ok {
			continue
		}
		d, err := s.Store.GetDevice(ctx, g.Subject)
		if errors.Is(err, registry.ErrNotFound) {
			out[g.Subject] = nil
			continue
		} else if err != nil {
			return nil, err
		}
		out[g.Subject] = d
	}
	return out, nil
}

// parseGrantPage reads ?limit= and ?cursor= of GET /v1/admin/grants. Without
// limit there is no pagination (and cursor is refused).
func parseGrantPage(q url.Values) (limit int, after *registry.GrantCursor, err error) {
	if q.Has("limit") {
		limit, err = strconv.Atoi(q.Get("limit"))
		if err != nil || limit < 1 || limit > api.GrantsMaxLimit {
			return 0, nil, bad("limit phải là số nguyên trong khoảng 1..%d", api.GrantsMaxLimit)
		}
	}
	if q.Has("cursor") {
		if limit == 0 {
			return 0, nil, bad("cursor chỉ dùng kèm limit")
		}
		if after, err = registry.ParseGrantCursor(q.Get("cursor")); err != nil {
			return 0, nil, bad("cursor không hợp lệ")
		}
	}
	return limit, after, nil
}

func (s *Server) adminListGrants(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := registry.GrantFilter{ServerID: q.Get("server_id"), SubjectType: registry.SubjectType(q.Get("subject_type")), Subject: q.Get("subject"),
		TargetType: registry.TargetType(q.Get("target_type")), GroupID: q.Get("server_group_id"), Tag: q.Get("tag")}
	if f.ServerID != "" && !idRe.MatchString(f.ServerID) {
		writeErr(w, http.StatusBadRequest, "server_id không hợp lệ")
		return
	}
	if f.GroupID != "" && !idRe.MatchString(f.GroupID) {
		writeErr(w, http.StatusBadRequest, "server_group_id không hợp lệ")
		return
	}
	if f.Tag != "" && !api.TagRe.MatchString(f.Tag) {
		writeErr(w, http.StatusBadRequest, "tag không hợp lệ")
		return
	}
	if f.TargetType != "" && !registry.ValidTargetType(f.TargetType) {
		writeErr(w, http.StatusBadRequest, "target_type phải là server | server_group | tag")
		return
	}
	if f.SubjectType != "" && !registry.ValidSubjectType(f.SubjectType) {
		writeErr(w, http.StatusBadRequest, "subject_type phải là user | group | role | device | everyone")
		return
	}
	if len(f.Subject) > 128 || !validText(f.Subject, 128) {
		writeErr(w, http.StatusBadRequest, "subject không hợp lệ")
		return
	}
	limit, after, err := parseGrantPage(q)
	if err != nil {
		badRequest(w, err)
		return
	}
	ctx := r.Context()
	total, err := s.Store.CountGrants(ctx, f)
	if err != nil {
		s.internal(w, err)
		return
	}
	// One extra row tells whether another page exists.
	f.After = after
	if limit > 0 {
		f.Limit = limit + 1
	}
	gs, err := s.Store.ListGrants(ctx, f)
	if err != nil {
		s.internal(w, err)
		return
	}
	next := ""
	if limit > 0 && len(gs) > limit {
		gs = gs[:limit]
		last := gs[len(gs)-1]
		next = registry.GrantCursor{CreatedAt: last.CreatedAt, ID: last.ID}.Encode()
	}
	names, err := s.serverNames(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	devs, err := s.grantDevices(ctx, gs)
	if err != nil {
		s.internal(w, err)
		return
	}
	now := s.Now()
	out := make([]api.GrantResponse, 0, len(gs))
	for _, g := range gs {
		out = append(out, toGrantResponse(g, names[g.ServerID], devs[g.Subject], now))
	}
	w.Header().Set(api.HeaderTotalCount, strconv.FormatInt(total, 10))
	if next != "" {
		w.Header().Set(api.HeaderNextCursor, next)
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) serverNames(ctx context.Context) (map[string]string, error) {
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	m := make(map[string]string, len(svs))
	for _, sv := range svs {
		m[sv.ID] = sv.Name
	}
	return m, nil
}

// checkGrantDevice loads the device of a device grant: it must exist and
// not be revoked (pending is allowed: the grant takes effect once the
// device is approved, itself a dangerous operation). Writes the error.
func (s *Server) checkGrantDevice(w http.ResponseWriter, r *http.Request, deviceID string) (*registry.Device, bool) {
	d, err := s.Store.GetDevice(r.Context(), deviceID)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeDeviceNotFound, "không tìm thấy thiết bị "+deviceID, map[string]string{"device_id": deviceID})
		return nil, false
	} else if err != nil {
		s.internal(w, err)
		return nil, false
	}
	if d.Status == registry.StatusRevoked {
		writeErrParams(w, http.StatusConflict, api.ErrCodeDeviceRevoked,
			"thiết bị "+deviceID+" đã bị thu hồi; không cấp quyền cho thiết bị đã thu hồi",
			map[string]string{"device_id": deviceID})
		return nil, false
	}
	return d, true
}

func (s *Server) adminCreateGrant(w http.ResponseWriter, r *http.Request) {
	actor, _ := authn.FromContext(r.Context())
	var req api.GrantRequest
	if err := decodeStrict(w, r, &req); err != nil {
		badRequest(w, err)
		return
	}
	now := s.Now()
	if err := validateGrantRequest(&req, now); err != nil {
		badRequest(w, err)
		return
	}
	target := registry.TargetType(req.TargetType)
	if target == "" {
		target = registry.TargetServer
	}
	var sv *registry.Server
	var grp *registry.ServerGroup
	var err error
	switch target {
	case registry.TargetServer:
		sv, err = s.Store.GetServer(r.Context(), req.ServerID)
		if errors.Is(err, registry.ErrNotFound) {
			writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
			return
		} else if err != nil {
			s.internal(w, err)
			return
		}
		if !sv.HasAccount(req.Account) {
			writeErrParams(w, http.StatusBadRequest, api.ErrCodeAccountNotOnServer, "account "+req.Account+" không có trên server "+sv.Name,
				map[string]string{"server": sv.Name, "account": req.Account})
			return
		}
		// Defence in depth: policy ignores such a grant anyway.
		if req.SubjectType == api.SubjectEveryone && s.Policy.EveryoneAllowed(sv, req.Account) != nil {
			writeErrParams(w, http.StatusBadRequest, api.ErrCodeEveryoneSensitive, "không cấp quyền cho mọi người dùng (everyone) trên principal nhạy cảm "+
				api.ServerPrincipal(sv.Name, req.Account)+" (server prod, account root, hoặc khớp policy.sensitive)",
				map[string]string{"server": sv.Name, "account": req.Account})
			return
		}
	case registry.TargetServerGroup:
		grp, err = s.Store.GetServerGroup(r.Context(), req.ServerGroupID)
		if errors.Is(err, registry.ErrNotFound) {
			writeErrCode(w, http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server")
			return
		} else if err != nil {
			s.internal(w, err)
			return
		}
	}
	// User grants only to users that exist and are enabled in Keycloak (when
	// keycloak.admin_api is on; looked up with the admin's own token). Device
	// grants only to enrolled, non-revoked devices (no Keycloak lookup).
	// Group and role grants (membership lives in Keycloak) and seed grants
	// are not looked up.
	var dev *registry.Device
	switch req.SubjectType {
	case api.SubjectUser:
		if !s.checkGrantUser(w, r, req.Subject) {
			return
		}
	case api.SubjectDevice:
		var ok bool
		if dev, ok = s.checkGrantDevice(w, r, req.Subject); !ok {
			return
		}
	}
	g := &registry.Grant{
		ID: registry.NewID(), TargetType: target, Account: req.Account,
		SubjectType: registry.SubjectType(req.SubjectType), Subject: req.Subject,
		ExpiresAt: req.ExpiresAt, Reason: req.Reason, CreatedBy: actor.PreferredUsername, CreatedAt: now,
	}
	serverName := ""
	switch target {
	case registry.TargetServer:
		g.ServerID, serverName = sv.ID, sv.Name
	case registry.TargetServerGroup:
		g.GroupID, g.GroupName = grp.ID, grp.Name
	case registry.TargetTag:
		g.Tag = req.Tag
	}
	if g.ExpiresAt != nil {
		t := g.ExpiresAt.UTC().Truncate(time.Second)
		g.ExpiresAt = &t
	}
	if err := s.Store.CreateGrant(r.Context(), g); err != nil {
		switch {
		case errors.Is(err, registry.ErrExists):
			writeErrCode(w, http.StatusConflict, api.ErrCodeGrantExists, "grant này đã tồn tại")
		case errors.Is(err, registry.ErrNotFound):
			writeErrCode(w, http.StatusNotFound, api.ErrCodeGrantTargetGone, "server, account hoặc nhóm server vừa bị xóa")
		default:
			s.internal(w, err)
		}
		return
	}
	_ = s.audit(r, grantEvent(api.ActionGrantCreate, g, serverName, dev, map[string]any{"expires_at": g.ExpiresAt, "reason": g.Reason}))
	writeJSON(w, http.StatusCreated, toGrantResponse(g, serverName, dev, now))
}

func (s *Server) adminDeleteGrant(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(w, r, "grant")
	if !ok {
		return
	}
	// Deletion and revocation commit together (see AccessStore.DeleteGrant).
	del, err := s.Store.DeleteGrantDetail(context.WithoutCancel(r.Context()), id, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeGrantNotFound, "không tìm thấy grant")
		return
	} else if err != nil {
		s.auditMutationError(r, registry.AuditEvent{Action: api.ActionGrantDelete, TargetType: "grant", TargetID: id}, err)
		s.internal(w, err)
		return
	}
	g, serverName, n := del.Grant, del.Server, del.RevokedCerts
	// Owner of a device grant's device, for the audit record only
	// (best-effort: the deletion already committed).
	var dev *registry.Device
	if g.SubjectType == registry.SubjectDevice {
		if d, err := s.Store.GetDevice(context.WithoutCancel(r.Context()), g.Subject); err == nil {
			dev = d
		}
	}
	detail := map[string]any{"server_id": g.ServerID, "revoked_certs": n}
	auditList(detail, "revoked_principals", del.RevokedPrincipals)
	_ = s.audit(r, grantEvent(api.ActionGrantDelete, g, serverName, dev, detail))
	writeJSON(w, http.StatusOK, api.RevocationResponse{RevokedCerts: n})
}

// ---- admin: devices and users ----

// maxAdminList is the default and maximum of the limit parameter of
// GET /v1/admin/devices and /v1/admin/users (security review M3): the
// response never holds more rows; X-SSHTrust-Truncated: true says rows
// were left out.
const maxAdminList = 1000

// adminListLimit parses the optional limit query parameter (1..maxAdminList,
// default maxAdminList).
func adminListLimit(r *http.Request) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return maxAdminList, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > maxAdminList {
		return 0, bad("limit phải là số nguyên trong khoảng 1..%d", maxAdminList)
	}
	return n, nil
}

func (s *Server) adminListDevices(w http.ResponseWriter, r *http.Request) {
	status, owner := r.URL.Query().Get("status"), r.URL.Query().Get("owner")
	if status != "" && !validDeviceStatus(status) {
		writeErr(w, http.StatusBadRequest, "status phải là pending | active | revoked")
		return
	}
	if len(owner) > 255 || !validText(owner, 255) {
		writeErr(w, http.StatusBadRequest, "owner không hợp lệ")
		return
	}
	limit, err := adminListLimit(r)
	if err != nil {
		badRequest(w, err)
		return
	}
	// One extra row tells whether the list was cut.
	ds, err := s.Store.ListDevicesFiltered(r.Context(), registry.DeviceFilter{
		Status: registry.DeviceStatus(status), Owner: owner, Limit: limit + 1})
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(ds) > limit {
		ds = ds[:limit]
		w.Header().Set("X-SSHTrust-Truncated", "true")
	}
	out := make([]api.DeviceResponse, 0, len(ds))
	for _, d := range ds {
		out = append(out, s.adminDeviceResponse(d))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminListUsers(w http.ResponseWriter, r *http.Request) {
	limit, err := adminListLimit(r)
	if err != nil {
		badRequest(w, err)
		return
	}
	owners, err := s.Store.ListDeviceOwners(r.Context(), limit+1)
	if err != nil {
		s.internal(w, err)
		return
	}
	if len(owners) > limit {
		owners = owners[:limit]
		w.Header().Set("X-SSHTrust-Truncated", "true")
	}
	out := make([]api.UserSummary, 0, len(owners))
	for _, o := range owners {
		out = append(out, api.UserSummary{Username: o.Username, Sub: o.Sub, Devices: o.Devices,
			ActiveDevices: o.ActiveDevices, LastSeenAt: o.LastSeenAt})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) adminUserAccess(w http.ResponseWriter, r *http.Request) {
	username := r.PathValue("username")
	if !usernameRe.MatchString(username) {
		writeErr(w, http.StatusBadRequest, "username không hợp lệ")
		return
	}
	ctx, now := r.Context(), s.Now()
	ds, err := s.Store.ListDevices(ctx, "")
	if err != nil {
		s.internal(w, err)
		return
	}
	out := api.UserAccessResponse{Username: username, Subs: []string{}, Grants: []api.UserGrant{}, LiveCerts: []api.CertRecord{}}
	var devIDs []string
	for _, d := range ds {
		if d.OwnerUsername != username {
			continue
		}
		devIDs = append(devIDs, d.ID)
		if !slices.Contains(out.Subs, d.OwnerSub) {
			out.Subs = append(out.Subs, d.OwnerSub)
		}
	}
	slices.Sort(out.Subs)
	slices.Sort(devIDs)
	gs, err := s.Store.ListGrants(ctx, registry.GrantFilter{SubjectType: registry.SubjectUser, Subject: username})
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, did := range devIDs {
		dgs, err := s.Store.ListGrants(ctx, registry.GrantFilter{SubjectType: registry.SubjectDevice, Subject: did})
		if err != nil {
			s.internal(w, err)
			return
		}
		gs = append(gs, dgs...)
	}
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, g := range gs {
		via, deviceID := "user", ""
		if g.SubjectType == registry.SubjectDevice {
			via, deviceID = "device", g.Subject
		}
		// One row per covered server that has the account (a group/tag grant
		// covers whatever its target holds right now).
		switch g.Target() {
		case registry.TargetServerGroup:
			name := g.GroupName
			if name == "" {
				name = g.GroupID
			}
			via += "@server-group:" + name
		case registry.TargetTag:
			via += "@tag:" + g.Tag
		}
		for _, sv := range svs {
			if !g.Covers(sv) || !sv.HasAccount(g.Account) {
				continue
			}
			out.Grants = append(out.Grants, api.UserGrant{
				GrantID: g.ID, ServerID: sv.ID, Server: sv.Name, Hostname: sv.Hostname, Port: sv.Port,
				Env: string(sv.Env), Account: g.Account, Principal: api.ServerPrincipal(sv.Name, g.Account),
				Via: via, DeviceID: deviceID, ExpiresAt: g.ExpiresAt, Expired: !g.ActiveAt(now),
				Sensitive:           s.Policy.ServerSensitive(sv, g.Account),
				HardwareKeyRequired: s.Policy.ServerHardwareKeyRequired(sv, g.Account),
			})
		}
	}
	for _, sub := range out.Subs {
		cs, err := s.Store.LiveCertsForOwner(ctx, sub, now)
		if err != nil {
			s.internal(w, err)
			return
		}
		for _, c := range cs {
			out.LiveCerts = append(out.LiveCerts, api.CertRecord{
				Serial: c.Serial, KeyID: c.KeyID, DeviceID: c.DeviceID, Principals: c.Principals,
				ValidAfter: c.ValidAfter, ValidUntil: c.ValidUntil, Revoked: c.Revoked,
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- node: GET /v1/node/principals ----

// nodePrincipals tells an sshtrust-node which principals each login account
// on its servers accepts. Only servers whose node_client equals the token's
// azp are returned; the list is static per server (grants decide who gets
// the principal in a certificate, not the node).
func (s *Server) nodePrincipals(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	if err := s.Policy.CheckNodeIdentity(id); err != nil {
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	svs, err := s.Store.ListServers(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	out := api.NodePrincipalsResponse{Servers: []api.NodeServer{}}
	for _, sv := range svs {
		// A server whose node identity is pinned is served only to that sub.
		if !policy.NodeOwnsServer(id, sv) {
			continue
		}
		if policy.NodeTokenPredatesRotation(id, sv) {
			s.Log.Warn("node token refused: issued before secret rotation", "path", r.URL.Path, "node_client", id.AuthorizedParty, "server", sv.Name)
			writeErrCause(w, http.StatusForbidden, policy.ErrNodeTokenRotated)
			return
		}
		host, err := policy.NormalizeHostname(sv.Hostname)
		if err != nil {
			host = sv.Hostname // legacy row: as stored
		}
		ns := api.NodeServer{Name: sv.Name, Hostname: host, Accounts: map[string][]string{}}
		for _, a := range sv.Accounts {
			ns.Accounts[a] = []string{api.ServerPrincipal(sv.Name, a)}
		}
		out.Servers = append(out.Servers, ns)
	}
	writeJSON(w, http.StatusOK, out)
}
