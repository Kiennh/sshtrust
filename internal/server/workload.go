package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Workload access: SSH for CI runners and AI agents
// (docs/vi/dev/plans/agent-clients.md). Three trust zones:
//
//   - REQUEST (this file: enroll, me, sign): a platform token proves WHO the
//     workload is; everything else it says (name, description, owner, reason)
//     is untrusted data. These handlers create nothing that grants anything:
//     enroll makes pending records, and only sign issues a certificate, after
//     a fixed rule (policy.DecideWorkload) over what an administrator approved.
//   - DECISION (workload_admin.go): human admin tokens only, recent login for
//     everything that gives. There is no route, flag or role that approves by
//     itself, by a bot or by another workload.
//   - EXECUTION: the CA's rules, sshd and sshtrust-node.

// WorkloadTokenVerifier is satisfied by *authn.WorkloadVerifier (and fakes in
// tests). A workload token is valid only on the workload endpoints: it never
// becomes an authn.Identity and never reaches s.auth / s.human / s.admin.
type WorkloadTokenVerifier interface {
	Verify(ctx context.Context, raw string) (*authn.WorkloadIdentity, error)
}

// workloadOn reports whether workload access is enabled and usable.
func (s *Server) workloadOn() bool {
	return s.Workload != nil && s.Workload.Enabled && s.WorkloadTokens != nil && s.Policy != nil
}

func writeWorkloadDisabled(w http.ResponseWriter) {
	writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadDisabled, "tính năng workload access chưa được bật trên CA (workload.enabled)")
}

// wlOn answers 404 workload_disabled unless workload access is on. Placed
// inside the admin chain (after s.admin) so non-admins learn nothing.
func (s *Server) wlOn(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.workloadOn() {
			writeWorkloadDisabled(w)
			return
		}
		next(w, r)
	}
}

const (
	maxWorkloadBody = 64 << 10
	// maxPendingAccessPerWorkload bounds the entries one workload can leave
	// waiting for a decision: a prompt-injected agent cannot bury the
	// administrators in requests.
	maxPendingAccessPerWorkload = 20
	// maxJITSeconds bounds expires_in_seconds of a request.
	maxJITSeconds = 30 * 24 * 3600
	// maxEntriesPerWorkload bounds every entry of one workload (any status).
	maxEntriesPerWorkload = 200
)

func (s *Server) workloadRoutes(mux *http.ServeMux) {
	// Request zone: workload token (s.workloadAuth), never s.auth.
	mux.Handle("POST /v1/workload/enroll", s.workloadAuth(s.workloadEnroll))
	mux.Handle("GET /v1/workload/me", s.workloadAuth(s.workloadMe))
	mux.Handle("POST /v1/workload/ssh/sign", s.workloadAuth(s.workloadSign))
	// Node: the profile versions approved entries pin on its servers.
	mux.Handle("GET /v1/node/exec-profiles", s.auth(s.wlOn(s.nodeExecProfiles)))
	// Decision zone: human admin tokens (s.admin); everything that gives
	// something needs a recent login (s.fresh, reauth.go).
	mux.Handle("GET /v1/admin/workloads", s.auth(s.admin(s.wlOn(s.adminListWorkloads))))
	mux.Handle("POST /v1/admin/workloads", s.auth(s.admin(s.wlOn(s.fresh(opCreateWorkload, s.adminCreateWorkload)))))
	mux.Handle("GET /v1/admin/workloads/{id}", s.auth(s.admin(s.wlOn(s.adminGetWorkload))))
	mux.Handle("PUT /v1/admin/workloads/{id}", s.auth(s.admin(s.wlOn(s.adminUpdateWorkload))))
	mux.Handle("DELETE /v1/admin/workloads/{id}", s.auth(s.admin(s.wlOn(s.fresh(opDeleteWorkload, s.adminDeleteWorkload)))))
	mux.Handle("POST /v1/admin/workloads/{id}/suspend", s.auth(s.admin(s.wlOn(s.adminSuspendWorkload))))
	mux.Handle("POST /v1/admin/workloads/{id}/resume", s.auth(s.admin(s.wlOn(s.fresh(opResumeWorkload, s.adminResumeWorkload)))))
	mux.Handle("POST /v1/admin/workloads/{id}/revoke-certs", s.auth(s.admin(s.wlOn(s.adminRevokeWorkloadCerts))))
	mux.Handle("POST /v1/admin/workloads/{id}/access", s.auth(s.admin(s.wlOn(s.fresh(opCreateWorkloadAccess, s.adminCreateWorkloadAccess)))))
	mux.Handle("POST /v1/admin/workloads/{id}/access/{aid}/approve",
		s.auth(s.admin(s.wlOn(s.fresh(opApproveWorkloadAccess, s.adminApproveWorkloadAccess)))))
	mux.Handle("POST /v1/admin/workloads/{id}/access/{aid}/reject", s.auth(s.admin(s.wlOn(s.adminRejectWorkloadAccess))))
	mux.Handle("DELETE /v1/admin/workloads/{id}/access/{aid}", s.auth(s.admin(s.wlOn(s.adminRevokeWorkloadAccess))))
	mux.Handle("GET /v1/admin/exec-profiles", s.auth(s.admin(s.wlOn(s.adminListExecProfiles))))
	mux.Handle("GET /v1/admin/exec-profiles/{name}", s.auth(s.admin(s.wlOn(s.adminGetExecProfile))))
	mux.Handle("POST /v1/admin/exec-profiles/{name}/versions",
		s.auth(s.admin(s.wlOn(s.fresh(opCreateExecProfileVersion, s.adminCreateExecProfileVersion)))))
}

// ---- middleware ----

// workloadAuth verifies a workload (platform) token with WorkloadTokens, then
// applies the per-workload rate limit. For issuers of kind keycloak it also
// refuses a client that is a node, host, admin or user client (K2: a node's
// token must never double as a workload's). The identity goes into the
// context for the handler; it is never an authn.Identity.
func (s *Server) workloadAuth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.workloadOn() {
			writeWorkloadDisabled(w)
			return
		}
		raw, ok := authn.BearerToken(r)
		if !ok {
			s.authFailed(w, r, slog.LevelDebug, "missing bearer token", "", api.ErrCodeTokenMissing, "thiếu bearer token")
			return
		}
		tok, err := s.WorkloadTokens.Verify(r.Context(), raw)
		if err != nil {
			s.workloadTokenFailed(w, r, err, raw)
			return
		}
		if tok.Kind == authn.IssuerKeycloak {
			reserved, err := s.reservedClients(r.Context())
			if err != nil {
				s.internal(w, err)
				return
			}
			azp, _ := tok.StringClaim("azp")
			if err := s.Workload.CheckWorkloadBinding(tok.Issuer, tok.Subject, nil, azp, reserved); err != nil {
				s.workloadRefused(r, tok, nil, err.Error(), nil)
				writeErrCause(w, http.StatusForbidden, err)
				return
			}
		}
		// Issuer names are [a-z0-9-]: "issuer:sub" is unambiguous.
		if s.rateLimited(w, s.lim.workload, "workload", tok.Issuer+":"+tok.Subject) {
			return
		}
		next(w, r.WithContext(authn.WithWorkload(r.Context(), tok)))
	})
}

// workloadTokenFailed answers a token the verifier refused. Only a generic
// message reaches the client; the detail is logged (redacted, gated per IP).
func (s *Server) workloadTokenFailed(w http.ResponseWriter, r *http.Request, err error, raw string) {
	detail := tokenErrString(err, raw)
	switch {
	case errors.Is(err, authn.ErrIssuerUnavailable):
		s.Log.Warn("workload issuer unavailable", "err", detail)
		writeErrCode(w, http.StatusServiceUnavailable, api.ErrCodeWorkloadIssuerUnavailable, "chưa liên hệ được nhà phát hành token (issuer); hãy thử lại sau")
	case errors.Is(err, authn.ErrTokenTooOld):
		s.authFailed(w, r, slog.LevelWarn, "workload token rejected", detail, api.ErrCodeWorkloadTokenTooOld,
			"token quá cũ hoặc thiếu iat; hãy lấy token mới ngay trước khi gọi CA")
	case errors.Is(err, authn.ErrClaimRequired):
		// The claim NAME helps the operator, the value never leaves the CA.
		claim := ""
		if i := strings.LastIndex(err.Error(), ": "); i >= 0 {
			claim = err.Error()[i+2:]
		}
		s.authFailedStatus(w, r, slog.LevelWarn, "workload token rejected", detail, http.StatusForbidden, api.ErrCodeWorkloadClaimRequired,
			"token thiếu hoặc sai claim bắt buộc của issuer (require_claims)", map[string]string{"claim": claim})
	case errors.Is(err, authn.ErrSubjectForbidden):
		s.authFailedStatus(w, r, slog.LevelWarn, "workload token rejected", detail, http.StatusForbidden, api.ErrCodeWorkloadSubjectForbidden,
			"sub của token không được phép cho loại issuer này", nil)
	case errors.Is(err, authn.ErrNotServiceAccount):
		s.authFailedStatus(w, r, slog.LevelWarn, "workload token rejected", detail, http.StatusForbidden, api.ErrCodeWorkloadClientReserved,
			"token Keycloak này không phải của một service account; workload chỉ dùng service account", nil)
	default:
		s.authFailed(w, r, slog.LevelWarn, "workload token rejected", detail, api.ErrCodeTokenInvalid, "token không hợp lệ")
	}
}

// reservedClients maps the Keycloak client IDs that are nodes, hosts, admin
// portal or user clients to what they are: a kind-keycloak workload must not
// be one of them (policy.WorkloadConfig.CheckWorkloadBinding).
func (s *Server) reservedClients(ctx context.Context) (map[string]string, error) {
	m := map[string]string{}
	add := func(client, what string) {
		if client != "" && m[client] == "" {
			m[client] = what
		}
	}
	add(s.AdminPortalClient, "admin")
	add(s.AdminElevatedClient, "admin")
	add(s.ClientID, "user")
	add(s.IOSClientID, "user")
	for _, h := range s.Policy.Hosts {
		add(h.Client, "host")
	}
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	for _, sv := range svs {
		add(sv.NodeClient, "node")
	}
	return m, nil
}

// ---- text of untrusted origin ----

// cleanClaimText makes text a workload (or an administrator) wrote safe to
// store, audit and show: invalid UTF-8, control characters, invisible
// formatting (bidi overrides) and line/paragraph separators are dropped, the
// rest is cut at max characters and trimmed. Markup is NOT stripped: the
// portal shows it escaped, as data.
func cleanClaimText(s string, max int) string {
	var b strings.Builder
	n := 0
	for _, r := range strings.ToValidUTF8(s, "") {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Zl, r) || unicode.Is(unicode.Zp, r) {
			if r == '\n' || r == '\t' {
				r = ' '
			} else {
				continue
			}
		}
		if n++; n > max {
			break
		}
		b.WriteRune(r)
	}
	return strings.TrimSpace(b.String())
}

// ---- audit helpers ----

// wlActor fills the actor of an audit event raised by a workload (request zone).
func wlActor(e *registry.AuditEvent, tok *authn.WorkloadIdentity, wl *registry.Workload) {
	e.ActorSub = tok.Issuer + ":" + tok.Subject
	if wl != nil {
		e.ActorUsername = "wl-" + wl.Name
		e.User, e.UserSub = "wl-"+wl.Name, registry.WorkloadOwnerSub(wl.ID)
	}
}

// workloadRefused records a refusal in the request zone (rate limited like
// every denial event).
func (s *Server) workloadRefused(r *http.Request, tok *authn.WorkloadIdentity, wl *registry.Workload, reason string, extra map[string]any) {
	detail := map[string]any{"reason": reason, "via": "workload", "issuer": tok.Issuer}
	maps2(detail, extra)
	e := registry.AuditEvent{Action: api.ActionCertDeny, TargetType: "cert", Result: registry.ResultDenied, Detail: detail}
	if r.URL.Path == "/v1/workload/enroll" {
		e.Action, e.TargetType = api.ActionWorkloadEnroll, "workload"
	}
	wlActor(&e, tok, wl)
	if wl != nil {
		e.TargetID = wl.ID
	}
	s.auditDenial(r, tok.Issuer+":"+tok.Subject, e)
}

func maps2(dst, src map[string]any) {
	for k, v := range src {
		dst[k] = v
	}
}

// ---- errors of the workload handlers ----

// wlErr is a refusal with its HTTP form; cause (a policy error) overrides the
// code with policy.ErrorCode.
type wlErr struct {
	status int
	code   string
	msg    string
	params map[string]string
	cause  error
}

func (e *wlErr) Error() string { return e.msg }
func (e *wlErr) Unwrap() error { return e.cause }

func wlRefuse(status int, code, msg string, params map[string]string) *wlErr {
	return &wlErr{status: status, code: code, msg: msg, params: params}
}

func wlCause(status int, err error) *wlErr {
	return &wlErr{status: status, msg: err.Error(), cause: err}
}

// writeWorkloadErr writes err: a *wlErr, a validation error (400) or 500.
func (s *Server) writeWorkloadErr(w http.ResponseWriter, err error) {
	var we *wlErr
	var bi errBadInput
	switch {
	case errors.As(err, &we):
		if we.cause != nil {
			writeErrCauseParams(w, we.status, we.cause, we.params)
			return
		}
		writeErrParams(w, we.status, we.code, we.msg, we.params)
	case errors.As(err, &bi):
		writeErrParams(w, http.StatusBadRequest, bi.code, bi.msg, bi.params)
	default:
		s.internal(w, err)
	}
}

// ---- building entries (enroll and POST /v1/admin/workloads/{id}/access) ----

// wlWorld is the registry state a request reads once: servers and groups.
type wlWorld struct {
	servers []*registry.Server
	groups  []*registry.ServerGroup
}

func (s *Server) loadWorld(ctx context.Context) (*wlWorld, error) {
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	gs, err := s.Store.ListServerGroups(ctx)
	if err != nil {
		return nil, err
	}
	return &wlWorld{servers: svs, groups: gs}, nil
}

// covered returns the servers a (that have its account) covers, by name.
func (w *wlWorld) covered(a *registry.WorkloadAccess) []*registry.Server {
	var out []*registry.Server
	for _, sv := range w.servers {
		if a.Covers(sv) && sv.HasAccount(a.Account) {
			out = append(out, sv)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (w *wlWorld) serverByName(name string) *registry.Server {
	for _, sv := range w.servers {
		if sv.Name == name {
			return sv
		}
	}
	return nil
}

func (w *wlWorld) serverByID(id string) *registry.Server {
	for _, sv := range w.servers {
		if sv.ID == id {
			return sv
		}
	}
	return nil
}

// normalizeCIDRs parses CIDRs a requester or administrator gave and returns
// them masked, sorted and without duplicates; an unparsable one is refused.
func normalizeCIDRs(in []string) ([]string, error) {
	if len(in) > 32 {
		return nil, bad("tối đa 32 CIDR")
	}
	out := make([]string, 0, len(in))
	for _, c := range in {
		p, err := netip.ParsePrefix(strings.TrimSpace(c))
		if err != nil {
			return nil, bad("CIDR %q không hợp lệ", cleanClaimText(c, 64))
		}
		out = append(out, p.Masked().String())
	}
	sort.Strings(out)
	return slices.Compact(out), nil
}

// buildAccess validates req and returns the pending entry it asks for. It
// writes nothing. The CA computes Sensitive itself from the servers the target
// covers (prod, root, policy.sensitive): the request has no such field and
// anything extra in the body is ignored. An entry that could never be
// approved (a sensitive one without an explicit server, a fixed profile, a
// pinned workflow or a short TTL) is refused here, so the approval queue only
// holds things an administrator can decide on.
func (s *Server) buildAccess(ctx context.Context, wl *registry.Workload, world *wlWorld, req *api.WorkloadAccessRequest, requestedBy string, now time.Time) (*registry.WorkloadAccess, error) {
	wc := s.Workload
	if !api.WorkloadNameRe.MatchString(req.Name) {
		return nil, bad("name của mục quyền không hợp lệ: cần khớp %s", api.WorkloadNameRe)
	}
	if !api.AccountRe.MatchString(req.Account) {
		return nil, bad("account %q không hợp lệ: cần khớp %s", cleanClaimText(req.Account, 64), api.AccountRe)
	}
	targets := 0
	for _, t := range []string{req.Server, req.ServerGroup, req.Tag} {
		if t != "" {
			targets++
		}
	}
	if targets != 1 {
		return nil, bad("mỗi mục quyền cần đúng một đích: server, server_group hoặc tag")
	}
	maxTTL := int(wc.MaxTTL / time.Second)
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = min(300, maxTTL)
	}
	if ttl < api.WorkloadTTLMinSeconds || ttl > min(api.WorkloadTTLMaxSeconds, maxTTL) {
		return nil, bad("ttl_seconds phải trong khoảng %d..%d", api.WorkloadTTLMinSeconds, min(api.WorkloadTTLMaxSeconds, maxTTL))
	}
	cidrs, err := normalizeCIDRs(req.SourceCIDRs)
	if err != nil {
		return nil, err
	}
	a := &registry.WorkloadAccess{
		ID: registry.NewID(), WorkloadID: wl.ID, Name: req.Name, Account: req.Account, TTLSecs: ttl, SourceCIDRs: cidrs,
		Reason: cleanClaimText(req.Reason, 500), Status: registry.AccessPending, RequestedBy: requestedBy, CreatedAt: now,
	}
	if req.ExpiresInSeconds != 0 {
		if req.ExpiresInSeconds < 60 || req.ExpiresInSeconds > maxJITSeconds {
			return nil, bad("expires_in_seconds phải trong khoảng 60..%d", maxJITSeconds)
		}
		t := now.Add(time.Duration(req.ExpiresInSeconds) * time.Second).UTC().Truncate(time.Second)
		a.ExpiresAt = &t
	}
	switch {
	case req.Server != "":
		sv := world.serverByName(req.Server)
		if sv == nil {
			return nil, wlRefuse(http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server "+strconv.Quote(cleanClaimText(req.Server, 64)),
				map[string]string{"server": cleanClaimText(req.Server, 64)})
		}
		if !sv.HasAccount(req.Account) {
			return nil, wlRefuse(http.StatusBadRequest, api.ErrCodeAccountNotOnServer, "account "+req.Account+" không có trên server "+sv.Name,
				map[string]string{"server": sv.Name, "account": req.Account})
		}
		a.TargetType, a.ServerID = registry.TargetServer, sv.ID
	case req.ServerGroup != "":
		var g *registry.ServerGroup
		for _, c := range world.groups {
			if c.Name == req.ServerGroup {
				g = c
			}
		}
		if g == nil {
			return nil, wlRefuse(http.StatusNotFound, api.ErrCodeServerGroupNotFound, "không tìm thấy nhóm server "+strconv.Quote(cleanClaimText(req.ServerGroup, 64)), nil)
		}
		a.TargetType, a.GroupID = registry.TargetServerGroup, g.ID
	default:
		if !registry.ValidTag(req.Tag) {
			return nil, bad("tag %q không hợp lệ", cleanClaimText(req.Tag, 64))
		}
		a.TargetType, a.Tag = registry.TargetTag, req.Tag
	}
	var prof *registry.ExecProfile
	if req.Profile != "" {
		if !api.WorkloadNameRe.MatchString(req.Profile) || req.ProfileVersion < 0 {
			return nil, bad("profile không hợp lệ")
		}
		version := req.ProfileVersion
		if version == 0 {
			all, err := s.Store.ListExecProfiles(ctx)
			if err != nil {
				return nil, err
			}
			for _, p := range all {
				if p.Name == req.Profile && p.Version > version {
					version = p.Version
				}
			}
		}
		var err error
		if prof, err = s.Store.GetExecProfile(ctx, req.Profile, version); errors.Is(err, registry.ErrNotFound) {
			return nil, wlRefuse(http.StatusBadRequest, api.ErrCodeExecProfileNotFound, "không tìm thấy profile "+req.Profile+"@"+strconv.Itoa(version),
				map[string]string{"profile": req.Profile})
		} else if err != nil {
			return nil, err
		}
		a.Profile, a.ProfileVersion = req.Profile, version
	} else if req.ProfileVersion != 0 {
		return nil, bad("profile_version cần đi kèm profile")
	}
	a.Sensitive, _ = s.Policy.ClassifyWorkloadAccess(a.Account, world.covered(a))
	if err := s.Policy.CheckWorkloadAccessShape(wc, wl, a); err != nil {
		return nil, wlCause(http.StatusForbidden, err)
	}
	// A profile without argv is a shell, and a pty profile can be interactive
	// (W5-M3): neither for a sensitive entry.
	if err := policy.CheckSensitiveProfile(a, prof); err != nil {
		return nil, wlCause(http.StatusForbidden, err)
	}
	return a, nil
}

// sameAccessContent reports whether two entries ask for the same thing (a
// repeated enroll of a CI job must not fail or pile up duplicates).
func sameAccessContent(a, b *registry.WorkloadAccess) bool {
	return a.Target() == b.Target() && a.ServerID == b.ServerID && a.GroupID == b.GroupID && a.Tag == b.Tag &&
		a.Account == b.Account && a.Profile == b.Profile && a.ProfileVersion == b.ProfileVersion &&
		a.TTLSecs == b.TTLSecs && sameCIDRSet(a.SourceCIDRs, b.SourceCIDRs)
}

func sameCIDRSet(a, b []string) bool {
	x, y := slices.Clone(a), slices.Clone(b)
	sort.Strings(x)
	sort.Strings(y)
	return slices.Equal(x, y)
}

// storeAccess stores the entries of a request. An entry that already exists
// with the same name and content (and is still pending or approved) is kept
// as it is; the same name with other content is a 409. Returns the entries
// newly created.
func (s *Server) storeAccess(ctx context.Context, wl *registry.Workload, entries []*registry.WorkloadAccess) ([]*registry.WorkloadAccess, error) {
	existing, err := s.Store.ListWorkloadAccess(ctx, registry.WorkloadAccessFilter{WorkloadID: wl.ID})
	if err != nil {
		return nil, err
	}
	pending := 0
	for _, e := range existing {
		if e.Status == registry.AccessPending {
			pending++
		}
	}
	var fresh []*registry.WorkloadAccess
	for _, a := range entries {
		var dup *registry.WorkloadAccess
		for _, e := range existing {
			if e.Name == a.Name {
				dup = e
			}
		}
		if dup != nil {
			if (dup.Status == registry.AccessPending || dup.Status == registry.AccessApproved) && sameAccessContent(dup, a) {
				continue
			}
			return nil, wlRefuse(http.StatusConflict, api.ErrCodeConflict, "mục quyền "+a.Name+" đã tồn tại với nội dung hoặc trạng thái khác; đặt tên mới cho yêu cầu mới",
				map[string]string{"access": a.Name})
		}
		fresh = append(fresh, a)
	}
	if len(existing)+len(fresh) > maxEntriesPerWorkload || pending+len(fresh) > maxPendingAccessPerWorkload {
		return nil, wlRefuse(http.StatusTooManyRequests, api.ErrCodeWorkloadTooManyPending,
			"workload này đã có quá nhiều mục quyền đang chờ duyệt; hãy chờ admin xử lý", map[string]string{"max": strconv.Itoa(maxPendingAccessPerWorkload)})
	}
	for i, a := range fresh {
		if err := s.Store.CreateWorkloadAccessLimited(ctx, a, maxPendingAccessPerWorkload); err != nil {
			switch {
			case errors.Is(err, registry.ErrTooManyPending):
				return fresh[:i], wlRefuse(http.StatusTooManyRequests, api.ErrCodeWorkloadTooManyPending,
					"workload này đã có quá nhiều mục quyền đang chờ duyệt; hãy chờ admin xử lý", map[string]string{"max": strconv.Itoa(maxPendingAccessPerWorkload)})
			case errors.Is(err, registry.ErrExists):
				return fresh[:i], wlRefuse(http.StatusConflict, api.ErrCodeConflict, "mục quyền "+a.Name+" vừa được tạo bởi yêu cầu khác", nil)
			case errors.Is(err, registry.ErrNotFound):
				return fresh[:i], wlRefuse(http.StatusNotFound, api.ErrCodeNotFound, "server, nhóm hoặc profile vừa bị xóa", nil)
			case errors.Is(err, registry.ErrInvalidAccess):
				return fresh[:i], wlRefuse(http.StatusBadRequest, api.ErrCodeBadRequest, "mục quyền không hợp lệ", nil)
			}
			return fresh[:i], err
		}
	}
	return fresh, nil
}

// ---- POST /v1/workload/enroll ----

// pinnedClaims are the claims the CA pins on a workload that enrolls itself:
// the workflow (GitHub job_workflow_ref, GitLab ci_config_ref_uri) or the
// Keycloak client (azp), copied from the verified token. Many workflows of one
// repository share a `sub`, so a sensitive entry is only meaningful with the
// workflow pinned; pinning more is always the safe direction, and an
// administrator sees and can change the pins.
func pinnedClaims(tok *authn.WorkloadIdentity) map[string]string {
	pins := map[string]string{}
	var names []string
	switch tok.Kind {
	case authn.IssuerGitHub:
		names = []string{"job_workflow_ref"}
	case authn.IssuerGitLab:
		names = []string{"ci_config_ref_uri"}
	case authn.IssuerKeycloak:
		names = []string{"azp"}
	}
	for _, n := range names {
		if v, ok := tok.StringClaim(n); ok && v != "" && len(v) <= 1000 {
			pins[n] = v
		}
	}
	return pins
}

func (s *Server) workloadEnroll(w http.ResponseWriter, r *http.Request) {
	tok, _ := authn.WorkloadFromContext(r.Context())
	// Before reading the body: one platform tenant cannot fill the queue.
	if s.rateLimited(w, s.lim.workloadEnrollIssuer, "workload.enroll.issuer", tok.Issuer) {
		return
	}
	var req api.WorkloadEnrollRequest
	// Not strict on purpose: a field the CA does not know (a client claiming
	// "sensitive" or "approved") is ignored, never honoured.
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWorkloadBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON không hợp lệ")
		return
	}
	ctx := r.Context()
	now := s.Now()
	if !api.WorkloadNameRe.MatchString(req.Name) {
		badRequest(w, bad("name không hợp lệ: cần khớp %s", api.WorkloadNameRe))
		return
	}
	if req.Kind != api.WorkloadKindCI && req.Kind != api.WorkloadKindAgent {
		badRequest(w, bad("kind phải là ci hoặc agent"))
		return
	}
	if len(req.Requests) > api.WorkloadMaxRequests {
		badRequest(w, bad("tối đa %d yêu cầu mỗi lần enroll", api.WorkloadMaxRequests))
		return
	}
	owner := cleanClaimText(req.Owner, 128)
	if owner != "" && !usernameRe.MatchString(owner) {
		badRequest(w, bad("owner phải là preferred_username (chữ thường, số, . _ @ + -)"))
		return
	}
	desc := cleanClaimText(req.Description, 1000)
	// The identity comes from the VERIFIED token, never from the body.
	reserved, err := s.reservedClients(ctx)
	if err != nil {
		s.internal(w, err)
		return
	}
	azp, _ := tok.StringClaim("azp")
	// The claims about to be pinned are checked too: a value with control or
	// format characters is refused, never cleaned (L2).
	if err := s.Workload.CheckWorkloadBinding(tok.Issuer, tok.Subject, pinnedClaims(tok), azp, reserved); err != nil {
		s.workloadRefused(r, tok, nil, err.Error(), nil)
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	// Failed enrolls are limited on their own: a refusal costs the CA a read
	// of the inventory and is the only feedback a pending workload gets (M4).
	failKey := tok.Issuer + ":" + tok.Subject
	if !s.lim.workloadEnrollFail.hasRoom(failKey, now) {
		s.rateLimited(w, s.lim.workloadEnrollFail, "workload.enroll.fail", failKey)
		return
	}
	wl, err := s.Store.GetWorkloadByIdentity(ctx, tok.Issuer, tok.Subject)
	created := false
	if errors.Is(err, registry.ErrNotFound) {
		wl = &registry.Workload{
			ID: registry.NewID(), Name: req.Name, Kind: registry.WorkloadKind(req.Kind), Description: desc, Owner: owner,
			Issuer: tok.Issuer, Subject: tok.Subject, Claims: pinnedClaims(tok), SeenClaims: policy.SanitizeSeenClaims(tok.Claims),
			SourceCIDRs: []string{}, Status: registry.WorkloadPending, Origin: registry.OriginSelf, CreatedAt: now, UpdatedAt: now,
		}
		switch err = s.Store.CreateWorkloadLimited(ctx, wl, s.Workload.MaxPending); {
		case err == nil:
			created = true
		case errors.Is(err, registry.ErrExists):
			// The same identity enrolled at the same moment (use its record), or
			// the name belongs to another workload.
			if wl, err = s.Store.GetWorkloadByIdentity(ctx, tok.Issuer, tok.Subject); err != nil {
				s.workloadRefused(r, tok, nil, "workload name taken", map[string]any{"name": req.Name})
				writeErrCode(w, http.StatusConflict, api.ErrCodeWorkloadExists, "tên workload đã được dùng cho một workload khác; chọn tên khác")
				return
			}
		case errors.Is(err, registry.ErrTooManyPending):
			s.workloadRefused(r, tok, nil, "too many pending workloads", map[string]any{"max_pending": s.Workload.MaxPending})
			writeErrParams(w, http.StatusTooManyRequests, api.ErrCodeWorkloadTooManyPending,
				"đang có quá nhiều workload chờ duyệt; hãy chờ admin xử lý rồi thử lại", map[string]string{"max": strconv.Itoa(s.Workload.MaxPending)})
			return
		case errors.Is(err, registry.ErrInvalidWorkload):
			badRequest(w, bad("thông tin workload không hợp lệ"))
			return
		default:
			s.internal(w, err)
			return
		}
	} else if err != nil {
		s.internal(w, err)
		return
	}
	// The record found by sub must belong to THIS token: the same sub can carry
	// another workflow or client than the one pinned (M3).
	if err := policy.MatchPinnedClaims(wl, tok); err != nil {
		s.workloadRefused(r, tok, wl, "pinned claims differ from the token", map[string]any{"claims": policy.SanitizeSeenClaims(tok.Claims)})
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	if wl.Status == registry.WorkloadSuspended || wl.Status == registry.WorkloadRejected {
		s.workloadRefused(r, tok, wl, "workload "+string(wl.Status), nil)
		writeErrParams(w, http.StatusForbidden, api.ErrCodeWorkloadNotActive, "workload đang bị tạm ngưng hoặc bị từ chối; liên hệ admin",
			map[string]string{"status": string(wl.Status)})
		return
	}
	var entries []*registry.WorkloadAccess
	if len(req.Requests) > 0 {
		world, err := s.loadWorld(ctx)
		if err != nil {
			s.internal(w, err)
			return
		}
		seenNames := map[string]bool{}
		for i := range req.Requests {
			rq := &req.Requests[i]
			if seenNames[rq.Name] {
				badRequest(w, bad("tên mục quyền %q lặp lại trong cùng yêu cầu", cleanClaimText(rq.Name, 64)))
				return
			}
			seenNames[rq.Name] = true
			a, err := s.buildAccess(ctx, wl, world, rq, "workload", now)
			if err != nil {
				s.workloadRefused(r, tok, wl, "enroll request refused: "+err.Error(), map[string]any{"access": cleanClaimText(rq.Name, 64)})
				s.lim.workloadEnrollFail.allow(failKey, now)
				s.writeWorkloadErr(w, workloadSafeErr(err))
				return
			}
			entries = append(entries, a)
		}
	}
	fresh, err := s.storeAccess(ctx, wl, entries)
	// Entries created before a later one failed exist: audit them either way (L-a).
	auditFresh := func() {
		for _, a := range fresh {
			ae := registry.AuditEvent{Action: api.ActionWorkloadAccessCreate, TargetType: "workload_access", TargetID: a.ID,
				Detail: s.accessAuditDetail(wl, a, nil)}
			ae.Detail["via"] = "workload"
			ae.Detail["claims"] = policy.SanitizeSeenClaims(tok.Claims)
			wlActor(&ae, tok, wl)
			_ = s.audit(r, ae)
		}
	}
	if err != nil {
		auditFresh()
		s.lim.workloadEnrollFail.allow(failKey, now)
		s.writeWorkloadErr(w, err)
		return
	}
	_ = s.Store.TouchWorkload(ctx, wl.ID, now)
	ev := registry.AuditEvent{Action: api.ActionWorkloadEnroll, TargetType: "workload", TargetID: wl.ID,
		Detail: map[string]any{"via": "workload", "created": created, "issuer": tok.Issuer, "name": wl.Name, "kind": wl.Kind,
			"owner_claimed": owner, "claims": policy.SanitizeSeenClaims(tok.Claims), "requests": len(req.Requests), "new_entries": len(fresh)}}
	wlActor(&ev, tok, wl)
	_ = s.audit(r, ev)
	auditFresh()
	resp, err := s.workloadResponse(ctx, wl, false)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// workloadSafeErr is what a WORKLOAD may learn from a refused request: a
// refusal that depends on the server inventory or classification (unknown
// server, group or profile, account missing, entry too weak for what the
// target covers) becomes one generic code, so a pending, unapproved workload
// cannot map the inventory or learn which servers are sensitive (M4). Format
// errors of its own input pass unchanged. The audit holds the real reason.
func workloadSafeErr(err error) error {
	var we *wlErr
	if errors.As(err, &we) {
		return wlRefuse(http.StatusBadRequest, api.ErrCodeAccessRequestInvalid,
			"yêu cầu quyền không hợp lệ hoặc chưa được chấp nhận; liên hệ admin để biết lý do", nil)
	}
	return err
}

// accessAuditDetail is the audit detail describing an entry: only validated or
// sanitized fields (the reason is the requester's claim, cleaned at build time).
func (s *Server) accessAuditDetail(wl *registry.Workload, a *registry.WorkloadAccess, extra map[string]any) map[string]any {
	d := map[string]any{"workload": wl.Name, "workload_id": wl.ID, "access": a.Name, "target_type": a.Target(), "account": a.Account,
		"ttl_seconds": a.TTLSecs, "source_cidrs": a.SourceCIDRs, "sensitive": a.Sensitive, "requested_by": a.RequestedBy}
	switch a.Target() {
	case registry.TargetServer:
		d["server_id"] = a.ServerID
	case registry.TargetServerGroup:
		d["server_group_id"] = a.GroupID
	case registry.TargetTag:
		d["tag"] = a.Tag
	}
	if a.Profile != "" {
		d["profile"] = a.Profile + "@" + strconv.Itoa(a.ProfileVersion)
	}
	if a.ExpiresAt != nil {
		d["expires_at"] = a.ExpiresAt
	}
	if a.Reason != "" {
		d["reason_claimed"] = a.Reason
	}
	maps2(d, extra)
	return d
}

// ---- GET /v1/workload/me ----

func (s *Server) workloadMe(w http.ResponseWriter, r *http.Request) {
	tok, _ := authn.WorkloadFromContext(r.Context())
	wl, err := s.Store.GetWorkloadByIdentity(r.Context(), tok.Issuer, tok.Subject)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "workload chưa đăng ký; gọi enroll trước")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	if err := policy.MatchPinnedClaims(wl, tok); err != nil {
		s.workloadRefused(r, tok, wl, "pinned claims differ from the token", map[string]any{"claims": policy.SanitizeSeenClaims(tok.Claims)})
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	resp, err := s.workloadResponse(r.Context(), wl, false)
	if err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- responses ----

// accessResponse renders one entry. admin adds what only administrators see:
// the digest of the current content, warnings and the votes.
func (s *Server) accessResponse(wl *registry.Workload, a *registry.WorkloadAccess, world *wlWorld, prof *registry.ExecProfile,
	votes []*registry.WorkloadApproval, admin bool) api.WorkloadAccessResponse {
	covered := world.covered(a)
	refs := make([]api.ServerRef, 0, len(covered))
	for _, sv := range covered {
		refs = append(refs, api.ServerRef{ID: sv.ID, Name: sv.Name, Env: string(sv.Env)})
	}
	out := api.WorkloadAccessResponse{
		ID: a.ID, Name: a.Name, TargetType: string(a.Target()), ServerID: a.ServerID, ServerGroupID: a.GroupID, Tag: a.Tag,
		Servers: refs, Account: a.Account, Profile: a.Profile, ProfileVersion: a.ProfileVersion, TTLSeconds: a.TTLSecs,
		SourceCIDRs: append([]string{}, a.SourceCIDRs...), Sensitive: a.Sensitive, ExpiresAt: a.ExpiresAt, Reason: a.Reason,
		Status: string(a.Status), ApprovedDigest: a.ApprovedDigest, RequiredApprovals: 1, RequestedBy: a.RequestedBy, CreatedAt: a.CreatedAt,
	}
	if a.Sensitive {
		out.RequiredApprovals = max(1, s.Workload.SensitiveApprovals)
		_, out.SensitiveReasons = s.Policy.ClassifyWorkloadAccess(a.Account, covered)
	}
	if !admin && a.Status != registry.AccessApproved {
		// An unapproved workload must not map the inventory: no covered
		// servers, no classification (M4). An administrator approved the
		// approved ones, so those are shown.
		out.Servers, out.SensitiveReasons = []api.ServerRef{}, nil
		out.Sensitive, out.RequiredApprovals = false, 1
	}
	if admin {
		out.Digest = policy.ApprovedDigest(wl, a, prof)
		out.Warnings = s.accessWarnings(wl, a, prof)
		for _, v := range votes {
			out.Approvals = append(out.Approvals, api.WorkloadApprovalResponse{AdminSub: v.AdminSub, AdminName: v.AdminName,
				Decision: v.Decision, Note: v.Note, Digest: v.Digest, SelfApproved: v.SelfApproved, CreatedAt: v.CreatedAt})
		}
	}
	return out
}

// accessWarnings are stable hints for the approving administrator; the portal
// translates them.
func (s *Server) accessWarnings(wl *registry.Workload, a *registry.WorkloadAccess, prof *registry.ExecProfile) []string {
	var out []string
	if a.Sensitive && len(a.SourceCIDRs) == 0 && len(wl.SourceCIDRs) == 0 {
		out = append(out, "no_source_cidr")
	}
	if is, ok := s.Workload.IssuerConfig(wl.Issuer); ok {
		if (is.Kind == authn.IssuerGitHub && wl.Claims["job_workflow_ref"] == "") || (is.Kind == authn.IssuerGitLab && wl.Claims["ci_config_ref_uri"] == "") {
			out = append(out, "no_workflow_pin")
		}
	}
	if a.Profile == "" {
		out = append(out, "free_shell")
	}
	if prof != nil {
		out = append(out, profileWarnings(prof.Params)...)
	}
	if a.RequestedBy != "workload" {
		out = append(out, "requested_by_admin")
	}
	return out
}

// workloadResponse renders a workload with its entries. admin adds digests,
// votes, related workloads and the last enroll IP.
func (s *Server) workloadResponse(ctx context.Context, wl *registry.Workload, admin bool) (*api.WorkloadResponse, error) {
	world, err := s.loadWorld(ctx)
	if err != nil {
		return nil, err
	}
	entries, err := s.Store.ListWorkloadAccess(ctx, registry.WorkloadAccessFilter{WorkloadID: wl.ID})
	if err != nil {
		return nil, err
	}
	return s.renderWorkload(ctx, wl, entries, world, admin)
}

func (s *Server) renderWorkload(ctx context.Context, wl *registry.Workload, entries []*registry.WorkloadAccess, world *wlWorld, admin bool) (*api.WorkloadResponse, error) {
	out := &api.WorkloadResponse{
		ID: wl.ID, Name: wl.Name, Kind: string(wl.Kind), Description: wl.Description, Owner: wl.Owner, Issuer: wl.Issuer, Subject: wl.Subject,
		Claims: nonNilMap(wl.Claims), SeenClaims: nonNilMap(wl.SeenClaims), SourceCIDRs: append([]string{}, wl.SourceCIDRs...),
		Status: string(wl.Status), Origin: string(wl.Origin), CreatedBy: wl.CreatedBy, ReviewDue: wl.ReviewDue, LastSeenAt: wl.LastSeenAt,
		CreatedAt: wl.CreatedAt, UpdatedAt: wl.UpdatedAt, Access: []api.WorkloadAccessResponse{},
	}
	profiles := map[string]*registry.ExecProfile{}
	for _, a := range entries {
		var prof *registry.ExecProfile
		if a.Profile != "" {
			k := a.Profile + "@" + strconv.Itoa(a.ProfileVersion)
			if p, ok := profiles[k]; ok {
				prof = p
			} else if p, err := s.Store.GetExecProfile(ctx, a.Profile, a.ProfileVersion); err == nil {
				prof, profiles[k] = p, p
			} else if !errors.Is(err, registry.ErrNotFound) {
				return nil, err
			}
		}
		var votes []*registry.WorkloadApproval
		if admin {
			var err error
			if votes, err = s.Store.ListWorkloadApprovals(ctx, a.ID); err != nil {
				return nil, err
			}
		}
		if a.Status == registry.AccessPending {
			out.PendingAccess++
		}
		out.Access = append(out.Access, s.accessResponse(wl, a, world, prof, votes, admin))
	}
	return out, nil
}

func nonNilMap(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// ---- POST /v1/workload/ssh/sign ----

func (s *Server) workloadSign(w http.ResponseWriter, r *http.Request) {
	tok, _ := authn.WorkloadFromContext(r.Context())
	ctx := r.Context()
	var req api.WorkloadSignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxWorkloadBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON không hợp lệ")
		return
	}
	// Bound attacker-controlled input before policy, audit or logging see it.
	if !api.WorkloadNameRe.MatchString(req.Access) {
		badRequest(w, bad("access không hợp lệ"))
		return
	}
	if len(req.Servers) == 0 {
		badRequest(w, bad("servers không được rỗng"))
		return
	}
	if len(req.Servers) > policy.MaxWorkloadServersCeiling {
		writeErrCause(w, http.StatusForbidden, policy.ErrWorkloadTooManyServers)
		return
	}
	for i, n := range req.Servers {
		if n == "" || len(n) > 128 || !validText(n, 128) || strings.ContainsAny(n, " \t\n,") || slices.Contains(req.Servers[:i], n) {
			badRequest(w, bad("tên server không hợp lệ hoặc bị lặp"))
			return
		}
	}
	sshPub, err := parseP256Key(req.SSHPublicKey)
	if err != nil {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeInvalidPublicKey, "ssh_public_key không hợp lệ: cần đúng một khóa "+ssh.KeyAlgoECDSA256+
			" dạng authorized_keys (không nhận certificate hay loại khóa khác)", map[string]string{"field": "ssh_public_key"})
		return
	}
	wl, err := s.Store.GetWorkloadByIdentity(ctx, tok.Issuer, tok.Subject)
	if errors.Is(err, registry.ErrNotFound) {
		s.workloadRefused(r, tok, nil, "unknown workload", map[string]any{"access": req.Access})
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadNotFound, "workload chưa đăng ký; gọi enroll trước")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	deny := func(reason string, detail map[string]any) {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["access"], detail["requested_servers"], detail["key_fingerprint"] = req.Access, req.Servers, ssh.FingerprintSHA256(sshPub)
		s.workloadRefused(r, tok, wl, reason, detail)
	}
	if err := api.VerifyProof(sshPub, api.WorkloadSignMessage(req.Timestamp, req.Access, req.Servers, sshPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		deny("proof: "+err.Error(), nil)
		pc, pp := proofErrCode(err)
		writeErrParams(w, http.StatusForbidden, pc, "proof: "+err.Error(), pp)
		return
	}
	entries, err := s.Store.ListWorkloadAccess(ctx, registry.WorkloadAccessFilter{WorkloadID: wl.ID})
	if err != nil {
		s.internal(w, err)
		return
	}
	var entry *registry.WorkloadAccess
	for _, e := range entries {
		if e.Name == req.Access {
			entry = e
		}
	}
	if entry == nil {
		deny("unknown access entry", nil)
		writeErrCode(w, http.StatusNotFound, api.ErrCodeWorkloadAccessNotFound, "không tìm thấy mục quyền "+req.Access+" của workload này")
		return
	}
	now := s.Now()
	in, err := s.workloadInput(ctx, tok, wl, entry, req.Servers, now)
	if err != nil {
		s.internal(w, err)
		return
	}
	dec, err := policy.DecideWorkload(s.Workload, s.Policy, *in)
	if err != nil {
		d := map[string]any{"workload_status": wl.Status, "access_status": entry.Status}
		deny(err.Error(), d)
		writeErrCauseParams(w, http.StatusForbidden, err, workloadDenialParams(err, wl, entry))
		return
	}
	keyID := api.WorkloadKeyID(wl.Name, sshPub)
	cert, err := s.Issuer.IssueUser(ctx, ca.UserCertRequest{
		PublicKey: sshPub, KeyID: keyID, Principals: dec.Principals, TTL: dec.TTL,
		SourceAddress: dec.SourceAddr, ForceCommand: dec.ForceCommand, Extensions: dec.Extensions,
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	validUntil := time.Unix(int64(cert.ValidBefore), 0)
	fp16 := api.WorkloadKeyFP16(sshPub)
	if err := s.Store.RecordCert(ctx, &registry.IssuedCert{
		Serial: cert.Serial, KeyID: keyID, OwnerSub: registry.WorkloadOwnerSub(wl.ID), DeviceID: fp16,
		Principals: dec.Principals, ValidAfter: time.Unix(int64(cert.ValidAfter), 0),
		ValidUntil: validUntil, RemoteAddr: s.clientIP(r), CreatedAt: s.Now(),
	}); err != nil {
		s.internal(w, err)
		return
	}
	revokeUnsent := func(why string) {
		if rerr := s.Store.RevokeSerial(context.WithoutCancel(ctx), cert.Serial); rerr != nil {
			s.Log.Error("revoke unsent workload cert failed", "why", why, "serial", cert.Serial, "err", rerr)
		}
	}
	// Re-check after the cert is on record (docs 5.2 step 6): a suspension,
	// revocation or change may have committed after our first read but before
	// RecordCert, so its sweep could not see this cert. Every read here locks
	// FOR SHARE (PostgreSQL): the change is either visible now or commits after
	// and revokes the recorded cert itself. Fail closed on any doubt.
	why, rerr := s.recheckWorkload(ctx, tok, wl.ID, entry.ID, req.Servers, in, dec, now)
	if rerr != nil {
		revokeUnsent("recheck failed")
		s.internal(w, rerr)
		return
	}
	if why != "" {
		revokeUnsent("access changed")
		deny("access changed during issuance: "+why, map[string]any{"serial": strconv.FormatUint(cert.Serial, 10)})
		writeErrCode(w, http.StatusConflict, api.ErrCodeAccessChanged, "quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ; hãy xin lại")
		return
	}
	// Fail-closed: the certificate is returned only once its audit event is
	// stored; otherwise it is revoked (it never left the CA).
	detail := map[string]any{"via": "workload", "workload": wl.Name, "workload_id": wl.ID, "access": entry.Name, "access_id": entry.ID,
		"approved_digest": dec.Digest, "key_id": keyID, "principals": dec.Principals, "servers": dec.Servers, "ttl": dec.TTL.String(),
		"valid_until": validUntil, "source_address": dec.SourceAddr, "force_command": dec.ForceCommand, "sensitive": dec.Sensitive,
		"key_fingerprint": ssh.FingerprintSHA256(sshPub), "issuer": tok.Issuer, "claims": policy.SanitizeSeenClaims(tok.Claims)}
	if len(dec.Dropped) > 0 {
		detail["dropped_sensitive_servers"] = dec.Dropped
	}
	ev := registry.AuditEvent{Action: api.ActionCertIssue, TargetType: "cert", TargetID: strconv.FormatUint(cert.Serial, 10),
		Serial: serialPtr(cert.Serial), DeviceID: fp16, Detail: detail}
	wlActor(&ev, tok, wl)
	if len(dec.Servers) == 1 {
		ev.Server, ev.Account = dec.Servers[0], entry.Account
	}
	if err := s.audit(r, ev); err != nil {
		revokeUnsent("audit failed")
		s.internal(w, err)
		return
	}
	_ = s.Store.TouchWorkload(ctx, wl.ID, now)
	resp := api.WorkloadSignResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial:      cert.Serial, Principals: dec.Principals, ValidUntil: validUntil,
		UserCA: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.Issuer.UserCAPublicKey()))),
	}
	if s.HostCA != nil {
		resp.HostCA = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostCA)))
	}
	writeJSON(w, http.StatusOK, resp)
}

// workloadDenialParams: the status a client needs to explain a refusal.
func workloadDenialParams(err error, wl *registry.Workload, a *registry.WorkloadAccess) map[string]string {
	switch {
	case errors.Is(err, policy.ErrWorkloadNotActive):
		return map[string]string{"status": string(wl.Status)}
	case errors.Is(err, policy.ErrAccessNotApproved):
		return map[string]string{"status": string(a.Status)}
	}
	return nil
}

// workloadInput loads what policy.DecideWorkload reads. When a requested
// server does not exist the input carries no servers at all: DecideWorkload
// then checks the workload and the entry first and refuses with
// ErrServerNotCovered only for an approved entry, so a pending or unapproved
// workload cannot probe server names (W5-M2).
func (s *Server) workloadInput(ctx context.Context, tok *authn.WorkloadIdentity, wl *registry.Workload, a *registry.WorkloadAccess,
	serverNames []string, now time.Time) (*policy.WorkloadInput, error) {
	svs, err := s.Store.ListServers(ctx)
	if err != nil {
		return nil, err
	}
	var picked []*registry.Server
	for _, n := range serverNames {
		var found *registry.Server
		for _, sv := range svs {
			if sv.Name == n {
				found = sv
			}
		}
		if found == nil {
			picked = nil
			break
		}
		picked = append(picked, found)
	}
	var prof *registry.ExecProfile
	if a.Profile != "" {
		if prof, err = s.Store.GetExecProfile(ctx, a.Profile, a.ProfileVersion); errors.Is(err, registry.ErrNotFound) {
			prof, err = nil, nil // DecideWorkload refuses: the profile is gone
		} else if err != nil {
			return nil, err
		}
	}
	reserved, err := s.reservedClients(ctx)
	if err != nil {
		return nil, err
	}
	return &policy.WorkloadInput{Token: tok, Workload: wl, Access: a, Servers: picked, Profile: prof, Reserved: reserved, Now: now}, nil
}

// recheckWorkload runs the decision again on fresh reads (locking on
// PostgreSQL) and returns a reason when the certificate just issued must not
// be handed out: the workload or entry changed or went away, a server went
// away or changed, or the result differs (fewer principals, shorter TTL,
// another source-address or force-command, another digest).
func (s *Server) recheckWorkload(ctx context.Context, tok *authn.WorkloadIdentity, workloadID, accessID string, serverNames []string,
	old *policy.WorkloadInput, dec *policy.WorkloadDecision, at time.Time) (string, error) {
	wl, err := s.Store.GetWorkloadForRecheck(ctx, workloadID)
	if errors.Is(err, registry.ErrNotFound) {
		return "workload deleted", nil
	} else if err != nil {
		return "", err
	}
	a, err := s.Store.GetWorkloadAccessForRecheck(ctx, accessID)
	if errors.Is(err, registry.ErrNotFound) {
		return "access entry deleted", nil
	} else if err != nil {
		return "", err
	}
	var servers []*registry.Server
	for _, sv := range old.Servers {
		cur, err := s.Store.GetServerForRecheck(ctx, sv.ID)
		if errors.Is(err, registry.ErrNotFound) {
			return "server " + sv.Name + " deleted", nil
		} else if err != nil {
			return "", err
		}
		if !slices.Contains(serverNames, cur.Name) {
			return "server " + sv.Name + " renamed", nil
		}
		servers = append(servers, cur)
	}
	var prof *registry.ExecProfile
	if a.Profile != "" {
		if prof, err = s.Store.GetExecProfile(ctx, a.Profile, a.ProfileVersion); errors.Is(err, registry.ErrNotFound) {
			prof, err = nil, nil
		} else if err != nil {
			return "", err
		}
	}
	reserved, err := s.reservedClients(ctx)
	if err != nil {
		return "", err
	}
	again, err := policy.DecideWorkload(s.Workload, s.Policy, policy.WorkloadInput{Token: tok, Workload: wl, Access: a, Servers: servers,
		Profile: prof, Reserved: reserved, Now: at})
	if err != nil {
		return err.Error(), nil
	}
	switch {
	case !slices.Equal(again.Principals, dec.Principals):
		return "principals changed", nil
	case again.TTL < dec.TTL:
		return "ttl reduced", nil
	case again.SourceAddr != dec.SourceAddr || again.ForceCommand != dec.ForceCommand:
		return "certificate restrictions changed", nil
	case again.Digest != dec.Digest:
		return "approved content changed", nil
	}
	return "", nil
}
