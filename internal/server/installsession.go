package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// One-time install sessions.
//
// An admin creates a session for a server whose Keycloak node client was
// created by SSHTrust (POST /v1/admin/servers/{id}/install-sessions) and gets
// `curl -fsSL <public_url>/i/<token> | sudo bash`. The first GET of that URL
// before expiry consumes the session atomically, rotates the client secret
// and returns the install script with client ID, server name and the new
// secret embedded. The token is a 256-bit bearer secret: it appears only in
// the create response; the database stores SHA-256(token); it is never
// logged or audited, and neither is the client secret.

const (
	// installTokenBytes of crypto/rand, base64url without padding.
	installTokenBytes = 32
	// installSessionPurgeAfter: sessions expired longer than this are
	// deleted whenever a session is created.
	installSessionPurgeAfter = 24 * time.Hour
)

// installTokenRe: exactly the shape newInstallToken produces. Anything else
// is answered 404 without touching the store.
var installTokenRe = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

func newInstallToken() (string, []byte) {
	b := make([]byte, installTokenBytes)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	tok := base64.RawURLEncoding.EncodeToString(b)
	return tok, installTokenHash(tok)
}

func installTokenHash(tok string) []byte {
	h := sha256.Sum256([]byte(tok))
	return h[:]
}

func (s *Server) installSessionsEnabled() bool {
	return s.NodeClients != nil && s.NodeInstall.PublicURL != ""
}

// decodeInstallSessionRequest reads the optional body; no body = defaults.
func decodeInstallSessionRequest(w http.ResponseWriter, r *http.Request) (time.Duration, error) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxAdminBody))
	if err != nil {
		return 0, bad("nội dung yêu cầu quá lớn (tối đa %d byte)", maxAdminBody)
	}
	var req api.InstallSessionRequest
	if len(bytes.TrimSpace(raw)) > 0 {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		if err := decodeStrict(w, r, &req); err != nil {
			return 0, err
		}
	}
	ttl := req.TTLSeconds
	if ttl == 0 {
		ttl = api.InstallSessionDefaultTTL
	}
	if ttl < api.InstallSessionMinTTL || ttl > api.InstallSessionMaxTTL {
		return 0, bad("ttl_seconds phải trong khoảng %d..%d giây", api.InstallSessionMinTTL, api.InstallSessionMaxTTL)
	}
	return time.Duration(ttl) * time.Second, nil
}

// ---- admin: POST /v1/admin/servers/{id}/install-sessions ----

func (s *Server) adminCreateInstallSession(w http.ResponseWriter, r *http.Request) {
	// The response carries a one-time bearer URL; no cache may keep it.
	w.Header().Set("Cache-Control", "no-store")
	id, ok := pathID(w, r, "server")
	if !ok {
		return
	}
	ttl, err := decodeInstallSessionRequest(w, r)
	if err != nil {
		badRequest(w, err)
		return
	}
	if s.NodeInstall.PublicURL == "" {
		writeErr(w, http.StatusConflict, "CA chưa cấu hình public_url nên không tạo được lệnh cài node")
		return
	}
	if s.NodeClients == nil {
		writeErr(w, http.StatusConflict, "CA chưa bật keycloak.provisioner nên không tạo được phiên cài một lần; dùng lệnh cài thường và nhập client secret thủ công")
		return
	}
	if !scriptSafe.MatchString(s.NodeInstall.PublicURL) {
		s.internal(w, errors.New("install session: public_url is not script-safe"))
		return
	}
	sv, err := s.Store.GetServer(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "không tìm thấy server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	if sv.NodeClient == "" {
		writeErr(w, http.StatusConflict, "server "+sv.Name+" chưa có node_client; gắn node_client (do SSHTrust tạo) trước khi tạo phiên cài")
		return
	}
	if !installClientIDRe.MatchString(sv.NodeClient) || !installServerRe.MatchString(sv.Name) {
		writeErr(w, http.StatusConflict, "tên server hoặc node_client chứa ký tự không nhúng an toàn được vào script cài; dùng lệnh cài thường")
		return
	}
	if err := s.Policy.CheckProvisionableNodeClient(sv.NodeClient); err != nil {
		writeErr(w, http.StatusConflict, "không tạo phiên cài cho client "+sv.NodeClient+": policy.hosts tin client này để cấp host certificate mà không ghim subject; ghim subject trong policy.hosts hoặc đổi node_client")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), keycloakOpTimeout)
	defer cancel()
	managed, err := s.NodeClients.IsManagedNodeClient(ctx, sv.NodeClient, sv.ID)
	if err != nil {
		s.Log.Warn("keycloak: check node client failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		writeErr(w, http.StatusBadGateway, "không kiểm tra được Keycloak client của node (xem log CA); hãy thử lại")
		return
	}
	if !managed {
		writeErr(w, http.StatusConflict, "Keycloak client "+sv.NodeClient+" không tồn tại hoặc không do SSHTrust tạo cho server này; phiên cài một lần chỉ dùng với client do CA tạo (provision_node_client) — hãy dùng lệnh cài thường và nhập secret thủ công")
		return
	}
	actor, _ := authn.FromContext(r.Context())
	now := s.Now()
	// Best-effort housekeeping: a failure only leaves stale (unusable) rows.
	if _, err := s.Store.PurgeInstallSessions(ctx, now.Add(-installSessionPurgeAfter)); err != nil {
		s.Log.Warn("purge install sessions failed", "err", err)
	}
	tok, hash := newInstallToken()
	sess := &registry.InstallSession{
		ID: registry.NewID(), ServerID: sv.ID, NodeClient: sv.NodeClient, TokenHash: hash,
		CreatedBy: actor.PreferredUsername, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	superseded, err := s.Store.CreateInstallSession(context.WithoutCancel(r.Context()), sess)
	if errors.Is(err, registry.ErrNotFound) {
		writeErr(w, http.StatusNotFound, "server vừa bị xóa")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	// Never put the token (or the URL containing it) in audit or logs.
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionInstallSessionCreate, TargetType: "server", TargetID: sv.ID,
		Server: sv.Name, Detail: map[string]any{"session_id": sess.ID, "node_client": sv.NodeClient,
			"ttl_seconds": int(ttl / time.Second), "expires_at": sess.ExpiresAt, "superseded": superseded}})
	u := s.NodeInstall.PublicURL + "/i/" + tok
	writeJSON(w, http.StatusCreated, api.InstallSessionResponse{
		Command: "curl -fsSL " + u + " | sudo bash", InstallURL: u,
		ExpiresAt: sess.ExpiresAt, TTLSeconds: int(ttl / time.Second),
	})
}

// ---- public: GET /i/{token} ----

const installNotFoundMsg = "không tìm thấy phiên cài (sai, đã dùng hoặc đã hết hạn); hãy tạo phiên mới trên admin portal\n"

func writeText(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, msg)
}

func (s *Server) installSessionScript(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	// GET only. ServeMux routes HEAD to GET patterns, and link scanners /
	// previewers send HEAD or OPTIONS: none of them may spend the token.
	if r.Method != http.MethodGet {
		h.Set("Allow", http.MethodGet)
		writeText(w, http.StatusMethodNotAllowed, "chỉ hỗ trợ GET\n")
		return
	}
	if !s.installSessionsEnabled() {
		writeText(w, http.StatusNotFound, installNotFoundMsg)
		return
	}
	if s.rateLimited(w, s.lim.install, "install session", ipKey(r)) {
		return
	}
	tok := r.PathValue("token")
	if !installTokenRe.MatchString(tok) {
		writeText(w, http.StatusNotFound, installNotFoundMsg)
		return
	}
	n := s.NodeInstall
	tmpl := n.installTemplate()
	// Check the template before consuming anything: a template without the
	// credential placeholders would burn the session and the old secret.
	for _, ph := range []string{phCAURL, phTokenURL, phUserCAFP, phClientID, phServer, phClientSecret} {
		if !strings.Contains(tmpl, ph) {
			s.Log.Error("install session: template lacks placeholder", "placeholder", ph)
			writeText(w, http.StatusInternalServerError, "CA cấu hình sai: script cài thiếu chỗ nhúng thông tin node; phiên chưa bị dùng\n")
			return
		}
	}
	// Detached: once consumed, finish (rotate, audit) even if the client
	// goes away; the session is spent either way.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), keycloakOpTimeout)
	defer cancel()
	sess, err := s.Store.ConsumeInstallSession(ctx, installTokenHash(tok), clientIP(r), s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeText(w, http.StatusNotFound, installNotFoundMsg)
		return
	} else if err != nil {
		s.Log.Error("install session: consume failed", "err", err)
		writeText(w, http.StatusInternalServerError, "lỗi nội bộ của CA; hãy thử lại\n")
		return
	}
	ev := registry.AuditEvent{Action: api.ActionInstallSessionConsume, TargetType: "server", TargetID: sess.ServerID,
		Detail: map[string]any{"session_id": sess.ID, "node_client": sess.NodeClient}}
	fail := func(code int, msg, reason string, cause error) {
		ev.Result = registry.ResultError
		ev.Detail["reason"] = reason
		if cause != nil {
			ev.Detail["error"] = cause.Error() // keycloakadmin errors never carry secrets
		}
		_ = s.audit(r, ev)
		writeText(w, code, msg)
	}
	const spent = "; phiên này đã bị dùng — hãy tạo phiên mới trên admin portal\n"
	sv, err := s.Store.GetServer(ctx, sess.ServerID)
	switch {
	case errors.Is(err, registry.ErrNotFound):
		fail(http.StatusNotFound, installNotFoundMsg, "server deleted", nil)
		return
	case err != nil:
		s.Log.Error("install session: load server failed", "err", err)
		fail(http.StatusInternalServerError, "lỗi nội bộ của CA"+spent, "store error", err)
		return
	}
	ev.Server = sv.Name
	if sv.NodeClient != sess.NodeClient {
		fail(http.StatusNotFound, installNotFoundMsg, "node_client changed", nil)
		return
	}
	// Re-validate before anything irreversible (rotation).
	if !installClientIDRe.MatchString(sv.NodeClient) || !installServerRe.MatchString(sv.Name) {
		fail(http.StatusBadGateway, "tên server hoặc node_client không nhúng an toàn được vào script"+spent, "unsafe value", nil)
		return
	}
	// Policy may have changed since the session was created: never hand out
	// a secret for a client an unpinned policy.hosts rule trusts.
	if err := s.Policy.CheckProvisionableNodeClient(sv.NodeClient); err != nil {
		fail(http.StatusBadGateway, "policy.hosts tin client "+sv.NodeClient+" mà không ghim subject nên CA không cấp secret"+spent, "node client trusted by unpinned policy.hosts rule", nil)
		return
	}
	secret, err := s.NodeClients.RotateNodeClientSecret(ctx, sv.NodeClient, sv.ID)
	if err != nil {
		reason := "keycloak error"
		if errors.Is(err, keycloakadmin.ErrNotManaged) {
			reason = "node client not managed"
		}
		s.Log.Warn("install session: rotate node client secret failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		fail(http.StatusBadGateway, "không tạo được client secret mới trên Keycloak"+spent, reason, err)
		return
	}
	body, err := renderSessionScript(tmpl, n.PublicURL, n.TokenURL, ssh.FingerprintSHA256(s.Issuer.UserCAPublicKey()),
		sv.NodeClient, sv.Name, secret)
	if err != nil {
		// renderScript never puts the secret value into its error.
		s.Log.Error("install session: render failed", "server", sv.Name, "err", err)
		fail(http.StatusBadGateway, "giá trị không nhúng an toàn được vào script (secret đã bị đổi, node cũ cần cài lại)"+spent, "unsafe value", err)
		return
	}
	_ = s.audit(r, ev)
	h.Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = io.WriteString(w, body)
}
