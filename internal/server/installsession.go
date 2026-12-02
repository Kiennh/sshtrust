package server

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// One-time install sessions.
//
// An admin creates a session for a server whose Keycloak node client was
// created by SSHTrust (POST /v1/admin/servers/{id}/install-sessions) and gets
// `curl -fsSL <public_url>/i/<token> | sudo bash`. The first GET of that URL
// before expiry consumes the session atomically and returns the install
// script with client ID, server name and the client secret embedded.
//
// The client's CURRENT secret is READ (never rotated) WHEN THE SESSION IS
// CREATED, with the admin's own Keycloak token (keycloak.admin_api): GET
// /i/{token} is unauthenticated, so no admin token exists then, and the CA
// has no credential of its own. Creating a session therefore changes nothing
// in Keycloak: a node already running with that secret keeps working, and a
// session that expires or is superseded breaks nothing. Rotating the secret
// is a separate dangerous operation (POST
// /v1/admin/servers/{id}/node-client/rotate-secret, nodeclient_rotate.go),
// which also cancels unused sessions since they hold the old secret.
//
// Storage: the token is a 256-bit bearer secret that appears only in the
// create response. The database keeps SHA-256(token) for lookup and the new
// secret sealed with AES-256-GCM under a key derived from the token by
// HKDF-SHA256 (label installSecretInfo, unrelated to the lookup hash), with
// the session ID, server ID and node_client as associated data. A database
// dump therefore yields neither a usable token nor a secret. The ciphertext
// is cleared by the consume itself (same statement), when the session is
// superseded or cancelled by a rotation (row deleted), and once expired: by
// RunInstallSessionCleanup every InstallSessionCleanupInterval and at every
// session creation (ClearExpiredInstallSecrets). An expired ciphertext is
// useless anyway: the token is not stored and expired sessions never open. GET /i/{token} decrypts and renders; it never calls Keycloak.
// Token and secret never appear in a log line or an audit event.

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

// installSecretInfo is the HKDF label of the session secret key. Changing
// the sealing format = new label (and old sessions become unusable, which
// only means creating a new session).
const installSecretInfo = "sshtrust install-session node-client-secret v1"

// installSecretKey derives the AES-256 key sealing a session's secret from
// the 32 random bytes of its token.
func installSecretKey(tok string) ([]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(tok)
	if err != nil || len(raw) != installTokenBytes {
		return nil, errors.New("install session: malformed token")
	}
	return hkdf.Key(sha256.New, raw, nil, installSecretInfo, 32)
}

// installSecretAAD binds a ciphertext to its session row: a ciphertext
// moved to another row (another server or client) does not open.
func installSecretAAD(sess *registry.InstallSession) []byte {
	return []byte("sshtrust-install-session-v1\x00" + sess.ID + "\x00" + sess.ServerID + "\x00" + sess.NodeClient)
}

func installAEAD(tok string) (cipher.AEAD, error) {
	key, err := installSecretKey(tok)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(blk)
}

// sealInstallSecret returns nonce || AES-256-GCM(secret).
func sealInstallSecret(tok string, sess *registry.InstallSession, secret string) ([]byte, error) {
	aead, err := installAEAD(tok)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize(), aead.NonceSize()+len(secret)+aead.Overhead())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, []byte(secret), installSecretAAD(sess)), nil
}

// openInstallSecret reverses sealInstallSecret. The error never carries the
// token, the ciphertext or the plaintext.
func openInstallSecret(tok string, sess *registry.InstallSession, ct []byte) (string, error) {
	aead, err := installAEAD(tok)
	if err != nil {
		return "", err
	}
	if len(ct) < aead.NonceSize()+aead.Overhead() {
		return "", errors.New("install session: sealed secret too short")
	}
	pt, err := aead.Open(nil, ct[:aead.NonceSize()], ct[aead.NonceSize():], installSecretAAD(sess))
	if err != nil {
		return "", errors.New("install session: sealed secret does not open with this token")
	}
	defer clear(pt)
	return string(pt), nil
}

// sessionTemplateOK reports whether tmpl has every placeholder a session
// script fills; logs the first one missing.
func (s *Server) sessionTemplateOK(tmpl string) bool {
	for _, ph := range []string{phCAURL, phTokenURL, phUserCAFP, phClientID, phServer, phClientSecret} {
		if !strings.Contains(tmpl, ph) {
			s.Log.Error("install session: template lacks placeholder", "placeholder", ph)
			return false
		}
	}
	return true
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
		writeErrCode(w, http.StatusConflict, api.ErrCodePublicURLMissing, "CA chưa cấu hình public_url nên không tạo được lệnh cài node")
		return
	}
	if s.NodeClients == nil {
		writeErrCode(w, http.StatusConflict, api.ErrCodeKeycloakAdminAPIDisabled, "CA chưa bật keycloak.admin_api nên không tạo được phiên cài một lần; dùng lệnh cài thường và nhập client secret thủ công")
		return
	}
	if !scriptSafe.MatchString(s.NodeInstall.PublicURL) {
		s.internal(w, errors.New("install session: public_url is not script-safe"))
		return
	}
	// Refuse before reading the secret if no script could carry it.
	if !s.sessionTemplateOK(s.NodeInstall.installTemplate()) {
		writeErrCode(w, http.StatusInternalServerError, api.ErrCodeInstallTemplateInvalid, "CA cấu hình sai: script cài thiếu chỗ nhúng thông tin node; chưa có gì bị thay đổi")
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
	if sv.NodeClient == "" {
		writeErrParams(w, http.StatusConflict, api.ErrCodeNodeClientMissing, "server "+sv.Name+" chưa có node_client; gắn node_client (do SSHTrust tạo) trước khi tạo phiên cài",
			map[string]string{"server": sv.Name})
		return
	}
	if !installClientIDRe.MatchString(sv.NodeClient) || !installServerRe.MatchString(sv.Name) {
		writeErrCode(w, http.StatusConflict, api.ErrCodeInstallNotScriptSafe, "tên server hoặc node_client chứa ký tự không nhúng an toàn được vào script cài; dùng lệnh cài thường")
		return
	}
	if err := s.Policy.CheckProvisionableNodeClient(sv.NodeClient); err != nil {
		code, _ := policy.ErrorCode(err)
		writeErrParams(w, http.StatusConflict, code, "không tạo phiên cài cho client "+sv.NodeClient+": policy.hosts tin client này để cấp host certificate mà không ghim subject; ghim subject trong policy.hosts hoặc đổi node_client",
			map[string]string{"node_client": sv.NodeClient})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), keycloakOpTimeout)
	defer cancel()
	managed, err := s.NodeClients.IsManagedNodeClient(ctx, sv.NodeClient, sv.ID)
	if err != nil {
		s.Log.Warn("keycloak: check node client failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		if s.writeKeycloakAuthErr(w, err, roleManageClients, "; phiên cài chưa được tạo") {
			return
		}
		writeErrCode(w, http.StatusBadGateway, api.ErrCodeKeycloakUnavailable, "không kiểm tra được Keycloak client của node (xem log CA); hãy thử lại")
		return
	}
	if !managed {
		writeErrParams(w, http.StatusConflict, api.ErrCodeNodeClientNotManaged, "Keycloak client "+sv.NodeClient+" không tồn tại hoặc không do SSHTrust tạo cho server này; phiên cài một lần chỉ dùng với client do CA tạo (provision_node_client) — hãy dùng lệnh cài thường và nhập secret thủ công",
			map[string]string{"node_client": sv.NodeClient})
		return
	}
	actor, _ := authn.FromContext(r.Context())
	now := s.Now()
	// Best-effort housekeeping: a failure only leaves stale (unusable) rows.
	if _, err := s.Store.ClearExpiredInstallSecrets(ctx, now); err != nil {
		s.Log.Warn("clear expired install session secrets failed", "err", err)
	}
	if _, err := s.Store.PurgeInstallSessions(ctx, now.Add(-installSessionPurgeAfter)); err != nil {
		s.Log.Warn("purge install sessions failed", "err", err)
	}
	tok, hash := newInstallToken()
	sess := &registry.InstallSession{
		ID: registry.NewID(), ServerID: sv.ID, NodeClient: sv.NodeClient, TokenHash: hash,
		CreatedBy: actor.PreferredUsername, CreatedAt: now, ExpiresAt: now.Add(ttl),
	}
	ev := registry.AuditEvent{Action: api.ActionInstallSessionCreate, TargetType: "server", TargetID: sv.ID,
		Server: sv.Name, Detail: map[string]any{"session_id": sess.ID, "node_client": sv.NodeClient,
			"ttl_seconds": int(ttl / time.Second), "expires_at": sess.ExpiresAt}}
	// Read (not rotate) the current secret: the running node is unaffected.
	secret, err := s.NodeClients.ReadNodeClientSecret(ctx, sv.NodeClient, sv.ID)
	if err != nil {
		s.Log.Warn("install session: read node client secret failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		ev.Detail["reason"] = "read secret failed"
		s.auditMutationError(r, ev, err) // keycloakadmin errors never carry secrets or tokens
		if s.writeKeycloakAuthErr(w, err, roleManageClients, "; phiên cài chưa được tạo") {
			return
		}
		if errors.Is(err, keycloakadmin.ErrNotManaged) {
			writeErrParams(w, http.StatusConflict, api.ErrCodeNodeClientNotManaged, "Keycloak client "+sv.NodeClient+" vừa thay đổi và không còn do SSHTrust tạo cho server này; phiên cài chưa được tạo",
				map[string]string{"node_client": sv.NodeClient})
			return
		}
		writeErrCode(w, http.StatusBadGateway, api.ErrCodeKeycloakUnavailable, "không đọc được client secret trên Keycloak (xem log CA); phiên cài chưa được tạo, secret của node không đổi")
		return
	}
	if !installSecretRe.MatchString(secret) {
		// Never embeddable: fail now rather than at GET /i/{token}.
		ev.Detail["reason"] = "unsafe secret value"
		s.auditMutationError(r, ev, errors.New("node client secret not script-safe"))
		// 409, not 502: this is a configuration state that only an admin
		// action (rotating the secret) clears; retrying never helps.
		writeErrCode(w, http.StatusConflict, api.ErrCodeInstallSecretUnsafe, "client secret hiện tại trên Keycloak không nhúng an toàn được vào script; thử lại không giúp được, hãy xoay secret (node-client/rotate-secret) rồi tạo phiên lại — phiên cài chưa được tạo")
		return
	}
	sess.SecretCiphertext, err = sealInstallSecret(tok, sess, secret)
	if err != nil {
		s.auditMutationError(r, ev, err)
		s.internal(w, err)
		return
	}
	superseded, err := s.Store.CreateInstallSession(context.WithoutCancel(ctx), sess)
	clear(sess.SecretCiphertext)
	if err != nil {
		ev.Detail["reason"] = "store failed"
		s.auditMutationError(r, ev, err)
		if errors.Is(err, registry.ErrNotFound) {
			writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "server vừa bị xóa")
			return
		}
		s.internal(w, err)
		return
	}
	ev.Detail["superseded"] = superseded
	// Never put the token (or the URL containing it) or the secret in audit or logs.
	_ = s.audit(r, ev)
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
	if s.rateLimited(w, s.lim.install, "install session", s.ipKey(r)) {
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
	// credential placeholders would burn the session.
	if !s.sessionTemplateOK(tmpl) {
		writeText(w, http.StatusInternalServerError, "CA cấu hình sai: script cài thiếu chỗ nhúng thông tin node; phiên chưa bị dùng\n")
		return
	}
	// Detached: once consumed, finish (audit) even if the client goes away;
	// the session is spent either way.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), keycloakOpTimeout)
	defer cancel()
	sess, err := s.Store.ConsumeInstallSession(ctx, installTokenHash(tok), s.clientIP(r), s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		writeText(w, http.StatusNotFound, installNotFoundMsg)
		return
	} else if err != nil {
		s.Log.Error("install session: consume failed", "err", err)
		writeText(w, http.StatusInternalServerError, "lỗi nội bộ của CA; hãy thử lại\n")
		return
	}
	sealed := sess.SecretCiphertext
	defer clear(sealed)
	ev := registry.AuditEvent{Action: api.ActionInstallSessionConsume, TargetType: "server", TargetID: sess.ServerID,
		Detail: map[string]any{"session_id": sess.ID, "node_client": sess.NodeClient}}
	fail := func(code int, msg, reason string, cause error) {
		ev.Result = registry.ResultError
		ev.Detail["reason"] = reason
		if cause != nil {
			ev.Detail["error"] = cause.Error() // never carries token or secret
		}
		_ = s.audit(r, ev)
		writeText(w, code, msg)
	}
	const spent = "; phiên này đã bị dùng — hãy tạo phiên mới trên admin portal\n"
	if len(sealed) == 0 {
		// Created before secrets were sealed at creation (migration 0007).
		fail(http.StatusNotFound, installNotFoundMsg, "session without sealed secret", nil)
		return
	}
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
	secret, err := openInstallSecret(tok, sess, sealed)
	if err != nil {
		s.Log.Error("install session: sealed secret does not open", "session", sess.ID, "err", err)
		fail(http.StatusInternalServerError, "lỗi nội bộ của CA"+spent, "sealed secret does not open", err)
		return
	}
	body, err := renderSessionScript(tmpl, n.PublicURL, n.TokenURL, ssh.FingerprintSHA256(s.Issuer.UserCAPublicKey()),
		sv.NodeClient, sv.Name, secret)
	if err != nil {
		// renderScript never puts the secret value into its error.
		s.Log.Error("install session: render failed", "server", sv.Name, "err", err)
		fail(http.StatusBadGateway, "giá trị không nhúng an toàn được vào script"+spent, "unsafe value", err)
		return
	}
	_ = s.audit(r, ev)
	h.Set("Content-Type", "text/x-shellscript; charset=utf-8")
	_, _ = io.WriteString(w, body)
}

// InstallSessionCleanupInterval: how often RunInstallSessionCleanup runs.
const InstallSessionCleanupInterval = 10 * time.Minute

// CleanupInstallSessions clears the sealed secrets of expired sessions and
// deletes sessions expired more than installSessionPurgeAfter ago. Both are
// idempotent time-bounded statements: replicas running it concurrently is
// harmless.
func CleanupInstallSessions(ctx context.Context, store registry.InstallSessionStore, now time.Time) (cleared, purged int64, err error) {
	cleared, err = store.ClearExpiredInstallSecrets(ctx, now)
	if err != nil {
		return 0, 0, err
	}
	purged, err = store.PurgeInstallSessions(ctx, now.Add(-installSessionPurgeAfter))
	return cleared, purged, err
}

// RunInstallSessionCleanup runs CleanupInstallSessions once at start, then
// every interval until ctx ends, so expired sessions do not keep a sealed
// secret until the next session creation (nor across a restart). Every
// replica runs it (stateless).
func RunInstallSessionCleanup(ctx context.Context, store registry.InstallSessionStore, interval time.Duration, now func() time.Time, log *slog.Logger) {
	if interval <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for first := true; ; first = false {
		if !first {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
		cleared, purged, err := CleanupInstallSessions(ctx, store, now())
		switch {
		case err != nil:
			log.Error("install session cleanup failed", "err", err)
		case cleared > 0 || purged > 0:
			log.Info("install session cleanup", "secrets_cleared", cleared, "sessions_purged", purged)
		}
	}
}
