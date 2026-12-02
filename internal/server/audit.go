package server

import (
	"context"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Audit write policy (see also api/openapi.yaml):
//   - fail-closed: cert.issue, host_cert.issue (the certificate is not
//     returned if its audit event cannot be stored) and POST /v1/node/events
//     (500, the node retries; resends are deduplicated);
//   - transactional: device.delete (ok) is stored in the delete's own
//     store transaction; a failed write rolls the delete back (500);
//   - best-effort: everything else (admin mutations, device events,
//     denials). The action has already taken effect; a failed write is
//     logged at ERROR with the full event so the log is the fallback record.
// Every event is also written to the structured log.

// audit fills defaults from the request, logs e and stores it.
func (s *Server) audit(r *http.Request, e registry.AuditEvent) error {
	s.auditFill(r, &e)
	attrs := auditAttrs(&e)
	// Detached from the request: the action it records has already been
	// committed, so a client disconnect must not lose the audit row.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), auditWriteTimeout)
	defer cancel()
	if _, err := s.Store.AppendAudit(ctx, &e); err != nil {
		s.Log.Error("audit write failed", append(attrs, "err", err)...)
		return err
	}
	s.Log.Info("audit", attrs...)
	return nil
}

// auditFill fills e's defaults from the request (actor, source, time,
// result, remote address) and caps its detail, as audit does before storing.
// For events a store writes inside its own transaction.
func (s *Server) auditFill(r *http.Request, e *registry.AuditEvent) {
	if id, ok := authn.FromContext(r.Context()); ok && e.ActorSub == "" && e.Source == "" {
		e.ActorSub, e.ActorUsername = id.Subject, id.PreferredUsername
	}
	if e.Source == "" {
		e.Source = registry.SourceCA
	}
	if e.At.IsZero() {
		e.At = s.Now()
	}
	if e.Result == "" {
		e.Result = registry.ResultOK
	}
	if e.RemoteAddr == "" {
		e.RemoteAddr = s.clientIP(r)
	}
	e.Detail = capDetail(e.Detail)
}

// auditAttrs is e as structured log attributes.
func auditAttrs(e *registry.AuditEvent) []any {
	attrs := []any{"action", e.Action, "result", e.Result, "source", e.Source, "actor", e.ActorUsername,
		"actor_sub", e.ActorSub, "target_type", e.TargetType, "target_id", e.TargetID, "user", e.User,
		"server", e.Server, "account", e.Account, "device", e.DeviceID, "remote", e.RemoteAddr}
	if e.Serial != nil {
		attrs = append(attrs, "serial", *e.Serial)
	}
	if len(e.Detail) > 0 {
		attrs = append(attrs, "detail", e.Detail)
	}
	return attrs
}

func serialPtr(v uint64) *uint64 { return &v }

// auditWriteTimeout bounds an audit write that outlives its request.
const auditWriteTimeout = 5 * time.Second

// maxAuditDetail bounds the JSON size of AuditEvent.Detail.
const maxAuditDetail = 8 << 10

// capDetail replaces an oversize detail with a marker and the keys it had,
// so no request can make one audit row arbitrarily large.
func capDetail(d map[string]any) map[string]any {
	b, err := json.Marshal(d)
	if err == nil && len(b) <= maxAuditDetail {
		return d
	}
	keys := make([]string, 0, len(d))
	for k := range d {
		if len(keys) < 32 && len(k) <= 64 {
			keys = append(keys, k)
		}
	}
	slices.Sort(keys)
	out := map[string]any{"truncated": true, "size": len(b), "keys": keys}
	if v, ok := d["reason"].(string); ok && len(v) <= 512 {
		out["reason"] = v
	}
	return out
}

// ---- query parsing ----

var actionFilterRe = regexp.MustCompile(`^[a-z_]+(\.[a-z_]+)*\.?$`)

// userVisibleActions: what GET /v1/audit/me may return. Admin actions on
// servers/grants/users are never included.
var userVisibleActions = []string{
	api.ActionDeviceEnroll, api.ActionDeviceApprove, api.ActionDeviceRevoke,
	api.ActionCertIssue, api.ActionCertDeny, api.ActionSSHLogin, api.ActionSSHLoginFailed,
}

func userMayQueryAction(a string) bool {
	if strings.HasSuffix(a, ".") {
		return slices.ContainsFunc(userVisibleActions, func(v string) bool { return strings.HasPrefix(v, a) })
	}
	return slices.Contains(userVisibleActions, a)
}

func shortParam(q url.Values, name string) (string, error) {
	v := q.Get(name)
	if len(v) > 256 || !validText(v, 256) || strings.ContainsAny(v, "\n\t") {
		return "", bad("tham số %s không hợp lệ", name)
	}
	return v, nil
}

func parseTimeParam(q url.Values, name string) (time.Time, error) {
	v := q.Get(name)
	if v == "" {
		return time.Time{}, nil
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}, bad("%s phải theo RFC3339, ví dụ 2026-11-26T09:00:00Z", name)
	}
	return t, nil
}

func parseLimit(q url.Values) (int, error) {
	v := q.Get("limit")
	if v == "" {
		return api.AuditDefaultLimit, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > api.AuditMaxLimit {
		return 0, bad("limit phải trong khoảng 1..%d", api.AuditMaxLimit)
	}
	return n, nil
}

func parseCursorParam(q url.Values) (*registry.Cursor, error) {
	v := q.Get("cursor")
	if v == "" {
		return nil, nil
	}
	c, err := registry.ParseCursor(v)
	if err != nil {
		return nil, bad("cursor không hợp lệ")
	}
	return c, nil
}

// allowedAuditParams per caller kind; anything else is a 400 so a user
// cannot believe a filter (e.g. user=) was applied when it was not.
var (
	adminAuditParams = []string{"user", "actor", "action", "server", "account", "device_id", "serial",
		"result", "source", "from", "to", "limit", "cursor", "format"}
	userAuditParams = []string{"action", "server", "account", "device_id", "serial", "result", "from", "to", "limit", "cursor"}
)

func parseAuditFilter(q url.Values, allowed []string) (registry.AuditFilter, error) {
	var f registry.AuditFilter
	for k := range q {
		if !slices.Contains(allowed, k) {
			return f, bad("tham số %s không được hỗ trợ", k)
		}
	}
	var err error
	str := func(name string, dst *string) {
		if err == nil {
			*dst, err = shortParam(q, name)
		}
	}
	str("user", &f.User)
	str("actor", &f.Actor)
	str("server", &f.Server)
	str("account", &f.Account)
	str("device_id", &f.DeviceID)
	str("source", &f.Source)
	if err != nil {
		return f, err
	}
	acts := q["action"]
	if len(acts) > 20 {
		return f, bad("tối đa 20 giá trị action")
	}
	for _, a := range acts {
		if !actionFilterRe.MatchString(a) || len(a) > 64 {
			return f, bad("action %q không hợp lệ (ví dụ cert.issue hoặc tiền tố grant.)", a)
		}
	}
	f.Actions = acts
	if v := q.Get("serial"); v != "" {
		n, perr := strconv.ParseUint(v, 10, 64)
		if perr != nil {
			return f, bad("serial phải là số nguyên không dấu 64-bit")
		}
		f.Serial = &n
	}
	switch v := registry.AuditResult(q.Get("result")); v {
	case "", registry.ResultOK, registry.ResultDenied, registry.ResultError:
		f.Result = v
	default:
		return f, bad("result phải là ok | denied | error")
	}
	if f.From, err = parseTimeParam(q, "from"); err != nil {
		return f, err
	}
	if f.To, err = parseTimeParam(q, "to"); err != nil {
		return f, err
	}
	if !f.From.IsZero() && !f.To.IsZero() && !f.From.Before(f.To) {
		return f, bad("from phải trước to")
	}
	if f.Limit, err = parseLimit(q); err != nil {
		return f, err
	}
	if f.After, err = parseCursorParam(q); err != nil {
		return f, err
	}
	return f, nil
}

func toAPIEvent(e *registry.AuditEvent) api.AuditEvent {
	d := e.Detail
	if d == nil {
		d = map[string]any{}
	}
	return api.AuditEvent{
		ID: e.ID, At: e.At, Source: e.Source, Action: e.Action, Result: string(e.Result),
		ActorSub: e.ActorSub, ActorUsername: e.ActorUsername, TargetType: e.TargetType, TargetID: e.TargetID,
		User: e.User, UserSub: e.UserSub, Server: e.Server, Account: e.Account, DeviceID: e.DeviceID,
		Serial: e.Serial, RemoteAddr: e.RemoteAddr, Verified: e.Verified, Detail: d,
	}
}

// queryPage fetches one page (limit+1 rows to know whether more exist).
func (s *Server) queryPage(ctx context.Context, f registry.AuditFilter) ([]*registry.AuditEvent, string, error) {
	limit := f.Limit
	f.Limit = limit + 1
	evs, err := s.Store.QueryAudit(ctx, f)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(evs) > limit {
		evs = evs[:limit]
		last := evs[len(evs)-1]
		next = registry.Cursor{At: last.At, ID: uint64(last.ID)}.Encode()
	}
	return evs, next, nil
}

// ---- GET /v1/admin/audit ----

func (s *Server) adminAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f, err := parseAuditFilter(q, adminAuditParams)
	if err != nil {
		badRequest(w, err)
		return
	}
	switch q.Get("format") {
	case "", "json":
	case "csv":
		s.adminAuditCSV(w, r, f)
		return
	default:
		writeErr(w, http.StatusBadRequest, "format phải là json | csv")
		return
	}
	evs, next, err := s.queryPage(r.Context(), f)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := api.AuditPage{Events: make([]api.AuditEvent, 0, len(evs)), NextCursor: next}
	for _, e := range evs {
		page.Events = append(page.Events, toAPIEvent(e))
	}
	writeJSON(w, http.StatusOK, page)
}

var csvHeader = []string{"id", "at", "source", "action", "result", "actor_username", "actor_sub",
	"target_type", "target_id", "user", "user_sub", "server", "account", "device_id", "serial",
	"remote_addr", "verified", "detail"}

// csvSafe neutralises spreadsheet formula injection (=, +, -, @, tab, CR).
func csvSafe(v string) string {
	if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
		return "'" + v
	}
	return v
}

// adminAuditCSV streams up to about api.AuditCSVMaxRows events, ignoring
// limit, one page at a time (memory bounded by AuditMaxLimit rows).
//
//   - Upper bound pinned: the position of the newest matching row when the
//     export starts; rows inserted later at a newer position are excluded.
//   - Pages continue from the last row written (cursor, never OFFSET), so
//     no row between pages is skipped.
//   - Truncation: the boundary (position of row number AuditCSVMaxRows,
//     located once before streaming so it can go in headers) is sent as
//     X-SSHTrust-Next-Cursor and the stream stops at it. Every row written
//     is at or before the boundary, so ?cursor=<it> continues without gaps.
//     Node events reported late with an older `at` may land inside the
//     exported range; they are written too (the file may exceed the cap by
//     those few rows) rather than skipped.
func (s *Server) adminAuditCSV(w http.ResponseWriter, r *http.Request, f registry.AuditFilter) {
	ctx := r.Context()
	if top, err := s.Store.AuditCursorAt(ctx, f, 0); err == nil {
		pinned := *top
		pinned.ID++ // After is exclusive; include the top row itself
		if f.After == nil || f.After.Beyond(pinned.At, pinned.ID) {
			f.After = &pinned
		}
	} else if !errors.Is(err, registry.ErrNotFound) {
		s.internal(w, err)
		return
	}
	var stop *registry.Cursor
	if _, err := s.Store.AuditCursorAt(ctx, f, api.AuditCSVMaxRows); err == nil {
		if stop, err = s.Store.AuditCursorAt(ctx, f, api.AuditCSVMaxRows-1); err != nil {
			s.internal(w, err)
			return
		}
	} else if !errors.Is(err, registry.ErrNotFound) {
		s.internal(w, err)
		return
	}
	h := w.Header()
	h.Set("Content-Type", "text/csv; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="sshtrust-audit.csv"`)
	if stop != nil {
		h.Set("X-SSHTrust-Truncated", "true")
		h.Set("X-SSHTrust-Next-Cursor", stop.Encode())
	}
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	defer cw.Flush()
	_ = cw.Write(csvHeader)
	for {
		f.Limit = api.AuditMaxLimit
		evs, err := s.Store.QueryAudit(ctx, f)
		if err != nil {
			// Headers are gone; end the body so the export is visibly incomplete.
			s.Log.Error("audit csv export failed", "err", err)
			_ = cw.Write([]string{"# lỗi: xuất CSV bị dừng giữa chừng"})
			return
		}
		for _, e := range evs {
			if stop != nil && stop.Beyond(e.At, uint64(e.ID)) {
				return
			}
			_ = cw.Write(csvRow(e))
		}
		cw.Flush()
		if len(evs) < f.Limit {
			return
		}
		last := evs[len(evs)-1]
		f.After = &registry.Cursor{At: last.At, ID: uint64(last.ID)}
	}
}

func csvRow(e *registry.AuditEvent) []string {
	serial, verified := "", ""
	if e.Serial != nil {
		serial = strconv.FormatUint(*e.Serial, 10)
	}
	if e.Verified != nil {
		verified = strconv.FormatBool(*e.Verified)
	}
	detail, _ := json.Marshal(e.Detail)
	if e.Detail == nil {
		detail = []byte("{}")
	}
	row := []string{strconv.FormatInt(e.ID, 10), e.At.UTC().Format(time.RFC3339Nano), e.Source, e.Action,
		string(e.Result), e.ActorUsername, e.ActorSub, e.TargetType, e.TargetID, e.User, e.UserSub,
		e.Server, e.Account, e.DeviceID, serial, e.RemoteAddr, verified, string(detail)}
	for i := range row {
		row[i] = csvSafe(row[i])
	}
	return row
}

// ---- GET /v1/audit/me ----

// myAudit returns events about the caller only, matched by Keycloak sub
// (never by username, which may be recycled). Node-reported logins appear
// only once verified against an issued cert of the caller. When someone else
// acted (an admin approving the device), their identity and IP are hidden.
func (s *Server) myAudit(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	f, err := parseAuditFilter(r.URL.Query(), userAuditParams)
	if err != nil {
		badRequest(w, err)
		return
	}
	for _, a := range f.Actions {
		if !userMayQueryAction(a) {
			writeErrParams(w, http.StatusBadRequest, api.ErrCodeAuditActionNotAllowed, "action "+a+" không có trong nhật ký cá nhân",
				map[string]string{"action": a})
			return
		}
	}
	if len(f.Actions) == 0 {
		f.Actions = userVisibleActions
	} else {
		// Prefixes like "device." are allowed; expand to the visible set so
		// a prefix can never reach an admin action.
		var acts []string
		for _, v := range userVisibleActions {
			for _, a := range f.Actions {
				if v == a || (strings.HasSuffix(a, ".") && strings.HasPrefix(v, a)) {
					acts = append(acts, v)
					break
				}
			}
		}
		f.Actions = acts
	}
	f.UserSub = id.Subject
	evs, next, err := s.queryPage(r.Context(), f)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := api.AuditPage{Events: make([]api.AuditEvent, 0, len(evs)), NextCursor: next}
	for _, e := range evs {
		if e.UserSub != id.Subject || !slices.Contains(userVisibleActions, e.Action) ||
			(e.Verified != nil && !*e.Verified) {
			continue // defence in depth: unverified node claims never reach a user
		}
		ev := toAPIEvent(e)
		if e.Source == registry.SourceCA && e.ActorSub != id.Subject {
			ev.ActorSub, ev.ActorUsername, ev.RemoteAddr = "", "", ""
		}
		page.Events = append(page.Events, ev)
	}
	writeJSON(w, http.StatusOK, page)
}

// ---- GET /v1/admin/certs ----

func (s *Server) adminCerts(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for k := range q {
		if !slices.Contains([]string{"user", "server", "active", "limit", "cursor"}, k) {
			writeErrParams(w, http.StatusBadRequest, api.ErrCodeUnsupportedParameter, "tham số "+k+" không được hỗ trợ",
				map[string]string{"parameter": k})
			return
		}
	}
	var f registry.CertFilter
	f.Username = q.Get("user")
	if f.Username != "" && !usernameRe.MatchString(f.Username) {
		writeErr(w, http.StatusBadRequest, "user không hợp lệ")
		return
	}
	f.Server = q.Get("server")
	if f.Server != "" && !api.ServerNameRe.MatchString(f.Server) {
		writeErr(w, http.StatusBadRequest, "server không hợp lệ")
		return
	}
	switch q.Get("active") {
	case "", "false":
	case "true":
		f.ActiveAt = s.Now()
	default:
		writeErr(w, http.StatusBadRequest, "active phải là true | false")
		return
	}
	var err error
	if f.Limit, err = parseLimit(q); err != nil {
		badRequest(w, err)
		return
	}
	if f.After, err = parseCursorParam(q); err != nil {
		badRequest(w, err)
		return
	}
	limit := f.Limit
	f.Limit++
	cs, err := s.Store.ListCerts(r.Context(), f)
	if err != nil {
		s.internal(w, err)
		return
	}
	page := api.CertPage{Certs: make([]api.CertRecord, 0, len(cs))}
	if len(cs) > limit {
		cs = cs[:limit]
		last := cs[len(cs)-1]
		page.NextCursor = registry.Cursor{At: last.CreatedAt, ID: last.Serial}.Encode()
	}
	for _, c := range cs {
		created := c.CreatedAt
		user := ""
		if strings.HasSuffix(c.KeyID, "@"+c.DeviceID) {
			user = strings.TrimSuffix(c.KeyID, "@"+c.DeviceID)
		}
		page.Certs = append(page.Certs, api.CertRecord{
			Serial: c.Serial, KeyID: c.KeyID, DeviceID: c.DeviceID, Principals: c.Principals,
			ValidAfter: c.ValidAfter, ValidUntil: c.ValidUntil, Revoked: c.Revoked,
			User: user, OwnerSub: c.OwnerSub, RemoteAddr: c.RemoteAddr, CreatedAt: &created,
		})
	}
	writeJSON(w, http.StatusOK, page)
}

// ---- POST /v1/node/events ----

const maxNodeEventsBody = 256 << 10

var deviceIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// splitKeyID parses "<username>@<device-id>"; ok=false if malformed.
func splitKeyID(k string) (user, device string, ok bool) {
	i := strings.LastIndexByte(k, '@')
	if i <= 0 {
		return "", "", false
	}
	user, device = k[:i], k[i+1:]
	return user, device, usernameRe.MatchString(user) && deviceIDRe.MatchString(device)
}

// nodeEvents records sshd login events reported by sshtrust-node. They are
// the node's claims: stored with source "node:<client>" and never used for
// authorization. The server is bound by the token's azp (Server.NodeClient).
func (s *Server) nodeEvents(w http.ResponseWriter, r *http.Request) {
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
	mine := map[string]*registry.Server{}
	var only *registry.Server
	for _, sv := range svs {
		if policy.NodeOwnsServer(id, sv) {
			if policy.NodeTokenPredatesRotation(id, sv) {
				s.Log.Warn("node token refused: issued before secret rotation", "path", r.URL.Path, "node_client", id.AuthorizedParty, "server", sv.Name)
				writeErrCause(w, http.StatusForbidden, policy.ErrNodeTokenRotated)
				return
			}
			mine[sv.Name] = sv
			only = sv
		}
	}
	if len(mine) == 0 {
		writeErrCode(w, http.StatusForbidden, api.ErrCodeNodeNotAssigned, "node chưa được gán cho server nào (node_client)")
		return
	}
	if len(mine) > 1 {
		only = nil
	}
	var req api.NodeEventsRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxNodeEventsBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON không hợp lệ hoặc quá lớn")
		return
	}
	if len(req.Events) > api.NodeEventsMaxBatch {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeTooManyEvents, "tối đa "+strconv.Itoa(api.NodeEventsMaxBatch)+" sự kiện mỗi lần",
			map[string]string{"max": strconv.Itoa(api.NodeEventsMaxBatch)})
		return
	}
	now := s.Now()
	source := "node:" + id.AuthorizedParty
	userCAFP := ssh.FingerprintSHA256(s.Issuer.UserCAPublicKey())
	warned := map[string]bool{}
	resp := api.NodeEventsResponse{Rejected: []api.NodeEventRejected{}}
	reject := func(i int, msg string) {
		resp.Rejected = append(resp.Rejected, api.NodeEventRejected{Index: i, Error: msg})
	}
	for i, ev := range req.Events {
		var action string
		switch ev.Kind {
		case "login":
			action = api.ActionSSHLogin
		case "login_failed":
			action = api.ActionSSHLoginFailed
		default:
			reject(i, "kind phải là login | login_failed")
			continue
		}
		if ev.At.IsZero() {
			reject(i, "thiếu at")
			continue
		}
		if ev.At.After(now.Add(api.NodeEventMaxFuture)) {
			reject(i, "at ở tương lai quá xa (đồng hồ node lệch?)")
			continue
		}
		if s.AuditRetention > 0 && ev.At.Before(now.Add(-s.AuditRetention)) {
			resp.Dropped++
			continue
		}
		sv := only
		if ev.Server != "" {
			sv = mine[ev.Server]
			if sv == nil {
				reject(i, "server không thuộc node này")
				continue
			}
		} else if sv == nil {
			reject(i, "node phục vụ nhiều server: cần trường server")
			continue
		}
		if ev.Account == "" || len(ev.Account) > 64 || !validText(ev.Account, 64) || strings.ContainsAny(ev.Account, " \t\n") {
			reject(i, "account không hợp lệ")
			continue
		}
		ip := net.ParseIP(ev.RemoteAddr)
		if ip == nil {
			reject(i, "remote_addr phải là địa chỉ IP")
			continue
		}
		if len(ev.KeyID) > 256 || !validText(ev.KeyID, 256) || len(ev.CAFingerprint) > 128 || !validText(ev.CAFingerprint, 128) {
			reject(i, "key_id hoặc ca_fingerprint không hợp lệ")
			continue
		}
		var serial *uint64
		if ev.Serial != "" {
			n, err := strconv.ParseUint(ev.Serial, 10, 64)
			if err != nil {
				reject(i, "serial phải là số nguyên không dấu 64-bit dạng chuỗi")
				continue
			}
			serial = &n
		}

		// Budget check before any DB work, so events that will be dropped
		// cost no query; the budget is consumed only after the insert
		// (duplicates are free).
		budget := s.lim.node(action == api.ActionSSHLoginFailed)
		if !budget.hasRoom(id.AuthorizedParty, now) {
			if !warned[action] {
				warned[action] = true
				s.Log.Warn("node events budget exhausted", "node", id.AuthorizedParty, "action", action)
			}
			resp.Dropped++
			continue
		}

		e := registry.AuditEvent{
			At: ev.At.UTC(), Source: source, ActorSub: id.Subject, ActorUsername: id.PreferredUsername,
			Action: action, TargetType: "login", Server: sv.Name, Account: ev.Account,
			Serial: serial, RemoteAddr: ip.String(), Result: registry.ResultOK,
			Detail: map[string]any{"key_id": ev.KeyID},
		}
		if action == api.ActionSSHLoginFailed {
			e.Result = registry.ResultDenied
		}
		if ev.CAFingerprint != "" {
			e.Detail["ca_fingerprint"] = ev.CAFingerprint
		}
		// verified = the CA issued this exact cert (serial + key_id), the
		// node reports our User CA fingerprint (required), the cert was valid
		// at the reported time, and for ssh.login the cert really carries
		// "<server>:<account>" for this server/account. Only then does the
		// event name a user/device in its columns; otherwise the node's claim
		// stays in detail and never reaches anyone's /v1/audit/me.
		verified := false
		if serial != nil && ev.KeyID != "" {
			c, err := s.Store.GetCert(r.Context(), *serial)
			switch {
			case err == nil && c.KeyID == ev.KeyID:
				caOK := ev.CAFingerprint != "" && ev.CAFingerprint == userCAFP
				validAt := !ev.At.Before(c.ValidAfter) && ev.At.Before(c.ValidUntil)
				principalOK := slices.Contains(c.Principals, api.ServerPrincipal(sv.Name, ev.Account))
				e.Detail["ca_fingerprint_ok"], e.Detail["cert_valid_at_login"], e.Detail["principal_ok"] = caOK, validAt, principalOK
				// A failed login with our cert is expected to lack the
				// principal (that is often why it failed).
				if caOK && validAt && (principalOK || action == api.ActionSSHLoginFailed) {
					verified = true
					e.UserSub, e.DeviceID = c.OwnerSub, c.DeviceID
					if u, _, ok := splitKeyID(c.KeyID); ok {
						e.User = u
					}
					e.TargetID = strconv.FormatUint(c.Serial, 10)
					e.Detail["cert_revoked"] = c.Revoked
				}
			case err != nil && !errors.Is(err, registry.ErrNotFound):
				s.internal(w, err)
				return
			}
		}
		if !verified {
			if user, device, ok := splitKeyID(ev.KeyID); ok {
				e.Detail["claimed_user"], e.Detail["claimed_device"] = user, device
			}
		}
		e.Verified = &verified
		e.IdemKey = nodeEventKey(source, sv.Name, &ev, ip.String())
		inserted, err := s.Store.AppendAudit(r.Context(), &e)
		if err != nil {
			s.Log.Error("audit write failed", "action", action, "source", source, "server", sv.Name, "err", err)
			s.internal(w, err) // fail-closed: the node keeps the batch and retries
			return
		}
		if inserted {
			budget.consume(id.AuthorizedParty, now)
			resp.Accepted++
		} else {
			resp.Duplicates++
		}
	}
	s.Log.Info("node events", "node", id.AuthorizedParty, "accepted", resp.Accepted,
		"duplicates", resp.Duplicates, "dropped", resp.Dropped, "rejected", len(resp.Rejected))
	writeJSON(w, http.StatusOK, resp)
}

// nodeEventKey is the idempotency key of a node event: a resend of the same
// observation maps to the same key.
func nodeEventKey(source, server string, ev *api.NodeEvent, ip string) string {
	h := sha256.New()
	for _, part := range []string{source, server, strconv.FormatInt(ev.At.UnixNano(), 10), ev.Kind,
		ev.Account, ip, ev.Serial, ev.KeyID} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// ---- retention ----

// RunAuditRetention purges audit data older than retention every interval
// (with jitter) until ctx is done. Safe with several CA replicas: each run
// is one time-bounded DELETE per table. retention <= 0 disables it.
func RunAuditRetention(ctx context.Context, store registry.Store, retention, interval time.Duration, log interface {
	Info(string, ...any)
	Error(string, ...any)
}) {
	if retention <= 0 {
		return
	}
	wait := time.Duration(rand.Int64N(int64(interval/10) + 1)) // spread replicas
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		now := time.Now()
		n, err := store.PurgeAudit(ctx, now.Add(-retention), now)
		if err != nil {
			log.Error("audit retention failed", "err", err)
		} else if n > 0 {
			log.Info("audit retention", "deleted", n, "cutoff", now.Add(-retention))
		}
		wait = interval + time.Duration(rand.Int64N(int64(interval/10)+1))
	}
}
