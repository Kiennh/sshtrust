// Package server implements the SSHTrust CA HTTP API.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// TokenVerifier is satisfied by *authn.Verifier (and fakes in tests).
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (*authn.Identity, error)
}

// AttestationVerifier validates platform evidence (TPM, App Attest, Android
// Key Attestation). Phase 2; NoAttestation accepts nothing as attested.
type AttestationVerifier interface {
	Verify(ctx context.Context, platform registry.Platform, devicePub ssh.PublicKey, evidence string) (bool, error)
}

type NoAttestation struct{}

func (NoAttestation) Verify(context.Context, registry.Platform, ssh.PublicKey, string) (bool, error) {
	return false, nil
}

type Server struct {
	Tokens      TokenVerifier
	Issuer      ca.Issuer
	HostCA      ssh.PublicKey // optional, returned to clients for known_hosts
	Store       registry.Store
	Policy      *policy.Config
	Attestation AttestationVerifier
	AdminGroup  string // Keycloak group allowed to approve/revoke, e.g. "/sshtrust/admins"
	AutoApprove bool   // dev only: enrolled devices become active immediately
	// CORSOrigins: exact browser origins allowed to call the API (admin
	// portal). Empty = no CORS headers at all.
	CORSOrigins []string
	// AuditRetention: node events older than this are dropped (0 = keep all).
	AuditRetention time.Duration
	// NodeInstall: GET /install.sh and /dl/{name}; zero value = disabled (404).
	// With NodeClients also set it enables one-time install sessions
	// (POST /v1/admin/servers/{id}/install-sessions, GET /i/{token}).
	NodeInstall NodeInstall
	// Limits: per-replica rate limits (see Limits); zero value = defaults.
	Limits Limits
	// NodeClients creates/deletes/rotates Keycloak clients of sshtrust-node
	// with the requesting admin's own token (keycloak.admin_api). nil =
	// feature off: provision_node_client is rejected and deleting a server
	// never touches Keycloak.
	NodeClients NodeClientManager
	// Directory searches and looks up Keycloak users with the requesting
	// admin's own token (keycloak.admin_api; same client as NodeClients).
	// nil = feature off: GET /v1/admin/directory/users answers 409 and user
	// grants are only checked against usernameRe.
	Directory UserDirectory
	// AdminReauthMaxAge: maximum age of the admin's login (auth_time) for
	// the dangerous operations listed in reauth.go (admin_reauth_max_age).
	// 0 = 5 minutes.
	AdminReauthMaxAge time.Duration
	// AdminPortalClient (keycloak.admin_portal_client, required): admin
	// endpoints accept only tokens whose azp is this client or
	// AdminElevatedClient; tokens of any other client (e.g. the CLI) are
	// refused. Empty = misconfiguration: every admin request is refused
	// (fail closed), there is no "any client" mode.
	AdminPortalClient string
	// AdminElevatedClient (keycloak.admin_elevated_client): when set,
	// dangerous operations (reauth.go) need azp == this client in addition
	// to a recent auth_time. Empty = auth_time only (allowed only while
	// keycloak.admin_api is off; config.Validate requires it otherwise).
	AdminElevatedClient string
	// Workload (workload:, docs/vi/dev/plans/agent-clients.md) and
	// WorkloadTokens enable SSH for CI runners and AI agents: /v1/workload/*,
	// /v1/admin/workloads*, /v1/admin/exec-profiles* and
	// /v1/node/exec-profiles. nil, disabled or without a verifier = every one
	// of those routes answers 404 workload_disabled (fail closed).
	Workload       *policy.WorkloadConfig
	WorkloadTokens WorkloadTokenVerifier
	// OIDCIssuer (keycloak.issuer) and ClientID (keycloak.client_id, the
	// public PKCE client of the CLI/app): served unauthenticated at
	// GET /v1/client-config (clientconfig.go). Not secrets.
	OIDCIssuer string
	ClientID   string
	// IOSClientID (keycloak.ios_client_id) is the client_id served for
	// ?platform=ios (API 0.12.0); empty = ClientID.
	IOSClientID string
	// HideHostPattern omits host_pattern from GET /v1/client-config
	// (expose_host_pattern: false).
	HideHostPattern bool
	// TrustedProxies (http.trusted_proxies): reverse proxies whose
	// X-Forwarded-For is believed (see clientAddr). Empty = never read it.
	TrustedProxies []netip.Prefix
	Log            *slog.Logger
	Now            func() time.Time

	lim *limiters
	// hostPatterns caches the host_pattern of /v1/client-config for a few
	// seconds (see clientconfig.go).
	hostPatterns hostPatternCache
	// userKRL / hostKRLCache: the built KRLs of GET /v1/krl and /v1/krl/host.
	userKRL, hostKRLCache krlCache
}

func (s *Server) defaults() {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	if s.Attestation == nil {
		s.Attestation = NoAttestation{}
	}
	if s.lim == nil {
		if s.Limits.WorkloadPerMinute == 0 && s.Workload != nil {
			s.Limits.WorkloadPerMinute = s.Workload.RequestsPerMinute // workload.requests_per_minute
		}
		s.Limits.applyDefaults()
		s.lim = newLimiters(s.Limits)
	}
}

// rateLimited writes 429 when key exceeded l; logs once per window.
func (s *Server) rateLimited(w http.ResponseWriter, l *windowLimiter, what, key string) bool {
	ok, first := l.allow(key, s.Now())
	if ok {
		return false
	}
	if first {
		s.Log.Warn("rate limited", "what", what, "key", key)
	}
	retry := strconv.Itoa(int(l.window / time.Second))
	w.Header().Set("Retry-After", retry)
	writeErrParams(w, http.StatusTooManyRequests, api.ErrCodeTooManyRequests, "quá nhiều yêu cầu, hãy thử lại sau ít phút",
		map[string]string{"retry_after_seconds": retry})
	return true
}

// auditDenial stores a denial event unless the actor exceeded
// Limits.DenyAuditPerMinute; beyond that only the first suppression per
// window is logged, so a client hammering a denied endpoint cannot flood
// the audit table or the log.
func (s *Server) auditDenial(r *http.Request, key string, e registry.AuditEvent) {
	ok, first := s.lim.denyAudit.allow(key, s.Now())
	if !ok {
		if first {
			s.Log.Warn("audit: denial events suppressed for this minute", "key", key, "action", e.Action)
		}
		return
	}
	_ = s.audit(r, e)
}

func (s *Server) Handler() http.Handler {
	s.defaults()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /v1/ca/user.pub", s.userCA)
	// Public, unauthenticated: login parameters for a client that only knows
	// the CA URL (no secrets; see clientconfig.go).
	mux.HandleFunc("GET /v1/client-config", s.clientConfig)
	// Public KRLs (no secrets): cached and rate limited per IP (krl.go).
	mux.HandleFunc("GET /v1/krl", s.krl)
	mux.HandleFunc("GET /v1/krl/host", s.hostKRL)
	// Public, unauthenticated: node bootstrap (no secrets; see NodeInstall).
	mux.HandleFunc("GET /install.sh", s.installScript)
	mux.HandleFunc("GET /dl/{name}", s.download)
	// Public, unauthenticated: the one-time install session URL. The 256-bit
	// single-use token in the path is the credential (see installsession.go).
	mux.HandleFunc("GET /i/{token}", s.installSessionScript)
	// Every other method (HEAD included) gets 405 from the same handler and
	// never touches the session.
	mux.HandleFunc("/i/{token}", s.installSessionScript)

	// User endpoints refuse service-account tokens (s.human); node
	// endpoints below require them (policy checks in the handlers).
	mux.Handle("POST /v1/devices", s.auth(s.human(s.enroll)))
	mux.Handle("GET /v1/devices", s.auth(s.human(s.listDevices)))
	mux.Handle("POST /v1/devices/{id}/revoke", s.auth(s.human(s.revokeDevice)))
	mux.Handle("POST /v1/ssh/sign", s.auth(s.human(s.sign)))
	mux.Handle("POST /v1/hosts/sign", s.auth(s.hostSign))

	mux.Handle("GET /v1/servers", s.auth(s.human(s.myServers)))
	mux.Handle("GET /v1/node/principals", s.auth(s.nodePrincipals))
	mux.Handle("POST /v1/node/events", s.auth(s.nodeEvents))
	mux.Handle("GET /v1/audit/me", s.auth(s.human(s.myAudit)))

	mux.Handle("POST /v1/admin/devices/{id}/approve", s.auth(s.admin(s.fresh(opApproveDevice, s.approveDevice))))
	// Manual hardware attestation (attest.go): refusals by the admin chain
	// are audited too (auditedAdmin). DELETE only takes privilege away.
	mux.Handle("POST /v1/admin/devices/{id}/attest", s.auth(s.auditedAdmin(api.ActionDeviceAttest,
		s.admin(s.fresh(opAttestDevice, s.reached(s.attestDevice))))))
	mux.Handle("DELETE /v1/admin/devices/{id}/attest", s.auth(s.auditedAdmin(api.ActionDeviceUnattest,
		s.admin(s.reached(s.unattestDevice)))))
	// Hard delete (devicedelete.go): dangerous, refusals audited like attest.
	mux.Handle("DELETE /v1/admin/devices/{id}", s.auth(s.auditedAdmin(api.ActionDeviceDelete,
		s.admin(s.fresh(opDeleteDevice, s.reached(s.adminDeleteDevice))))))
	mux.Handle("POST /v1/admin/users/{sub}/revoke", s.auth(s.admin(s.revokeUser)))
	mux.Handle("GET /v1/admin/devices", s.auth(s.admin(s.adminListDevices)))
	mux.Handle("GET /v1/admin/users", s.auth(s.admin(s.adminListUsers)))
	mux.Handle("GET /v1/admin/users/{username}/access", s.auth(s.admin(s.adminUserAccess)))
	mux.Handle("GET /v1/admin/directory/users", s.auth(s.admin(s.adminDirectoryUsers)))
	mux.Handle("GET /v1/admin/features", s.auth(s.admin(s.adminFeatures)))
	mux.Handle("GET /v1/admin/servers", s.auth(s.admin(s.adminListServers)))
	mux.Handle("POST /v1/admin/servers", s.auth(s.admin(s.adminCreateServer)))
	mux.Handle("GET /v1/admin/servers/{id}", s.auth(s.admin(s.adminGetServer)))
	mux.Handle("PUT /v1/admin/servers/{id}", s.auth(s.admin(s.adminUpdateServer)))
	// s.fresh: dangerous operations needing a recent login (see reauth.go;
	// POST/PUT servers check it in the handler, only in some cases).
	mux.Handle("DELETE /v1/admin/servers/{id}", s.auth(s.admin(s.fresh(opDeleteServer, s.adminDeleteServer))))
	mux.Handle("POST /v1/admin/servers/{id}/install-sessions", s.auth(s.admin(s.fresh(opCreateInstallSession, s.adminCreateInstallSession))))
	mux.Handle("POST /v1/admin/servers/{id}/node-client/rotate-secret", s.auth(s.admin(s.fresh(opRotateNodeClientSecret, s.adminRotateNodeClientSecret))))
	mux.Handle("GET /v1/admin/grants", s.auth(s.admin(s.adminListGrants)))
	mux.Handle("POST /v1/admin/grants", s.auth(s.admin(s.fresh(opCreateGrant, s.adminCreateGrant))))
	mux.Handle("DELETE /v1/admin/grants/{id}", s.auth(s.admin(s.adminDeleteGrant)))
	// Server groups and tags (0.10.0, servergroups.go). Adding members or
	// tags grants access: recent login (members: route; tags: handler, only
	// when a tag is added).
	mux.Handle("GET /v1/admin/server-groups", s.auth(s.admin(s.adminListServerGroups)))
	mux.Handle("POST /v1/admin/server-groups", s.auth(s.admin(s.adminCreateServerGroup)))
	mux.Handle("GET /v1/admin/server-groups/{id}", s.auth(s.admin(s.adminGetServerGroup)))
	mux.Handle("PUT /v1/admin/server-groups/{id}", s.auth(s.admin(s.adminUpdateServerGroup)))
	mux.Handle("DELETE /v1/admin/server-groups/{id}", s.auth(s.admin(s.adminDeleteServerGroup)))
	mux.Handle("POST /v1/admin/server-groups/{id}/members", s.auth(s.admin(s.fresh(opAddServerGroupMembers, s.adminAddServerGroupMembers))))
	mux.Handle("DELETE /v1/admin/server-groups/{id}/members/{server_id}", s.auth(s.admin(s.adminRemoveServerGroupMember)))
	mux.Handle("PUT /v1/admin/servers/{id}/tags", s.auth(s.admin(s.adminSetServerTags)))
	mux.Handle("GET /v1/admin/tags", s.auth(s.admin(s.adminListTags)))
	// Admin-managed policy.host_allow (hostallow.go): writes are dangerous,
	// refusals by the admin chain are audited like attest.
	mux.Handle("GET /v1/admin/host-allow", s.auth(s.admin(s.adminListHostAllow)))
	mux.Handle("POST /v1/admin/host-allow", s.auth(s.auditedAdminTarget(api.ActionHostAllowAdd, "host_allow",
		s.admin(s.fresh(opAddHostAllow, s.reached(s.adminAddHostAllow))))))
	mux.Handle("DELETE /v1/admin/host-allow", s.auth(s.auditedAdminTarget(api.ActionHostAllowRemove, "host_allow",
		s.admin(s.fresh(opRemoveHostAllow, s.reached(s.adminRemoveHostAllow))))))
	mux.Handle("GET /v1/admin/audit", s.auth(s.admin(s.adminAudit)))
	mux.Handle("GET /v1/admin/certs", s.auth(s.admin(s.adminCerts)))
	s.workloadRoutes(mux)
	return s.cors(mux)
}

// cors answers preflight requests and adds CORS headers for the exact
// origins in CORSOrigins. Authentication is by bearer token only (no
// cookies), so credentials are never allowed. Requests from other origins
// get no CORS headers and the browser blocks them; their preflights get 403.
func (s *Server) cors(next http.Handler) http.Handler {
	if len(s.CORSOrigins) == 0 {
		return next
	}
	allowed := map[string]bool{}
	for _, o := range s.CORSOrigins {
		allowed[o] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin == "" {
			next.ServeHTTP(w, r)
			return
		}
		h := w.Header()
		h.Add("Vary", "Origin")
		preflight := r.Method == http.MethodOptions && r.Header.Get("Access-Control-Request-Method") != ""
		if !allowed[origin] {
			if preflight {
				writeErrCode(w, http.StatusForbidden, api.ErrCodeOriginNotAllowed, "origin không được phép")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		h.Set("Access-Control-Allow-Origin", origin)
		// Let the admin portal read pagination headers of the CSV export and
		// of GET /v1/admin/grants, and the re-authentication challenge
		// (reauth.go).
		h.Set("Access-Control-Expose-Headers", "X-SSHTrust-Truncated, X-SSHTrust-Next-Cursor, "+
			api.HeaderNextCursor+", "+api.HeaderTotalCount+", WWW-Authenticate")
		if preflight {
			h.Add("Vary", "Access-Control-Request-Method")
			h.Add("Vary", "Access-Control-Request-Headers")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
			h.Set("Access-Control-Max-Age", "600")
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// ---- middleware ----

func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := authn.BearerToken(r)
		if !ok {
			s.authFailed(w, r, slog.LevelDebug, "missing bearer token", "", api.ErrCodeTokenMissing, "thiếu bearer token")
			return
		}
		id, err := s.Tokens.Verify(r.Context(), raw)
		if err != nil {
			// Server-side only: the client gets a generic message. Logged
			// through the per-IP gate (R6-01a), 429 once the IP keeps failing.
			s.authFailed(w, r, slog.LevelWarn, "token rejected", tokenErrString(err, raw), api.ErrCodeTokenInvalid, "token không hợp lệ")
			return
		}
		// The raw token rides along only inside this request (s.admin hands
		// it to the Keycloak Admin API client); it is never logged or stored.
		ctx := authn.WithRawToken(authn.WithIdentity(r.Context(), id), raw)
		next(w, r.WithContext(ctx))
	})
}

// human refuses service-account (client-credentials) tokens: a node
// credential must never act as a user or admin.
func (s *Server) human(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := authn.FromContext(r.Context())
		if err := policy.CheckHumanIdentity(id); err != nil {
			writeErrCause(w, http.StatusForbidden, err)
			return
		}
		next(w, r)
	}
}

// admin requires a human token in AdminGroup issued to the admin portal's
// client (or its elevated client); see authorizeAdmin.
func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := authn.FromContext(r.Context())
		if !s.authorizeAdmin(w, r, id) {
			return
		}
		// Keycloak Admin API calls of this request act as this admin, with
		// this request's token only (keycloak.admin_api).
		if raw, ok := authn.RawTokenFromContext(r.Context()); ok {
			r = r.WithContext(keycloakadmin.WithToken(r.Context(), raw))
		}
		next(w, r)
	}
}

// inAdminGroup reports whether id is a member of AdminGroup (no client
// check: use authorizeAdmin before granting any admin power).
func (s *Server) inAdminGroup(id *authn.Identity) bool {
	return id != nil && s.AdminGroup != "" && slices.Contains(id.Groups, s.AdminGroup)
}

// authorizeAdmin is THE admin rule, shared by s.admin and every handler
// that grants admin power outside /v1/admin/* (revokeDevice): a human token
// in AdminGroup whose azp is AdminPortalClient or AdminElevatedClient, and
// (with an elevated client) a regular portal token without manage-clients.
// On refusal it writes 403 and returns false.
func (s *Server) authorizeAdmin(w http.ResponseWriter, r *http.Request, id *authn.Identity) bool {
	if err := policy.CheckHumanIdentity(id); err != nil {
		writeErrCause(w, http.StatusForbidden, err)
		return false
	}
	if !s.inAdminGroup(id) {
		writeErrCode(w, http.StatusForbidden, api.ErrCodeAdminOnly, "chỉ dành cho admin")
		return false
	}
	// Fail closed: without a configured portal client no token can be
	// proven to come from the admin portal. config.Validate requires
	// keycloak.admin_portal_client; this guards other constructions.
	// Checked after the group so non-admins learn nothing of the config.
	if s.AdminPortalClient == "" {
		s.Log.Error("admin request refused: keycloak.admin_portal_client is not configured", "path", r.URL.Path)
		writeErrCode(w, http.StatusForbidden, api.ErrCodeAdminPortalNotConfigured, "CA cấu hình sai: chưa đặt keycloak.admin_portal_client nên mọi chức năng admin bị từ chối; "+
			"chức năng admin chỉ dùng được qua admin portal — nhờ quản trị đặt client của admin portal trong cấu hình CA")
		return false
	}
	// M3: admin power only through the admin portal's clients, never
	// through another client's token of the same user (e.g. the CLI).
	if id.AuthorizedParty == "" || (id.AuthorizedParty != s.AdminPortalClient &&
		(s.AdminElevatedClient == "" || id.AuthorizedParty != s.AdminElevatedClient)) {
		s.Log.Warn("admin request refused: token not issued to the admin portal", "admin", id.PreferredUsername,
			"azp", id.AuthorizedParty, "path", r.URL.Path)
		writeErrParams(w, http.StatusForbidden, api.ErrCodeAdminPortalOnly, "chức năng admin chỉ dùng được qua admin portal: token này được cấp cho client "+
			strconv.Quote(id.AuthorizedParty)+", không phải client của admin portal; hãy đăng nhập admin portal",
			map[string]string{"client": id.AuthorizedParty})
		return false
	}
	// H1 guard: the regular portal token must never carry manage-clients
	// (only elevated tokens may); otherwise the split is void. Fail
	// closed on every admin request so the misconfiguration is fixed.
	if s.AdminElevatedClient != "" && id.AuthorizedParty == s.AdminPortalClient &&
		id.HasClientRole(realmManagementClient, roleManageClients) {
		s.Log.Error("keycloak misconfiguration: admin portal token carries realm-management/manage-clients; admin request refused",
			"admin", id.PreferredUsername, "azp", id.AuthorizedParty, "path", r.URL.Path)
		writeErrParams(w, http.StatusForbidden, api.ErrCodePortalTokenOverprivileged,
			"Keycloak cấu hình sai: token thường của admin portal (client "+s.AdminPortalClient+") đang mang role realm-management/manage-clients; "+
				"role này chỉ được nằm trong token của client nâng quyền ("+s.AdminElevatedClient+"). "+
				"Nhờ quản trị Keycloak bỏ manage-clients khỏi scope của client portal rồi đăng nhập lại",
			map[string]string{"portal_client": s.AdminPortalClient, "elevated_client": s.AdminElevatedClient})
		return false
	}
	return true
}

// ---- handlers ----

func (s *Server) userCA(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write(ssh.MarshalAuthorizedKey(s.Issuer.UserCAPublicKey()))
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	// Before reading the body (security review M3).
	if s.rateLimited(w, s.lim.enroll, "devices.enroll", id.Subject) {
		return
	}
	var req api.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	if err := validateEnrollText(&req); err != nil {
		badRequest(w, err)
		return
	}
	pub, err := parseP256Key(req.DevicePublicKey)
	if err != nil {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeInvalidPublicKey, "device_public_key không hợp lệ: cần đúng một khóa "+ssh.KeyAlgoECDSA256+
			" dạng authorized_keys (không nhận certificate hay loại khóa khác)", map[string]string{"field": "device_public_key"})
		return
	}
	if err := api.VerifyProof(pub, api.EnrollMessage(req.Timestamp, pub), req.Timestamp, req.Proof, s.Now()); err != nil {
		pc, pp := proofErrCode(err)
		writeErrParams(w, http.StatusBadRequest, pc, "proof: "+err.Error(), pp)
		return
	}
	platform := registry.Platform(req.Platform)
	if !validPlatform(platform) {
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeUnknownPlatform, "unknown platform")
		return
	}
	keyProt := registry.KeyProtection(req.KeyProtection)
	if !registry.ValidKeyProtection(keyProt) {
		writeErrCode(w, http.StatusBadRequest, api.ErrCodeInvalidKeyProtection, "key_protection không hợp lệ: cần là software | tpm | secure_enclave | android_keystore | fido2")
		return
	}
	// The declared key_protection is only a claim. Policy grants hardware
	// privileges solely to attested devices (policy.HardwareBacked).
	attested, err := s.Attestation.Verify(r.Context(), platform, pub, req.Attestation)
	if err != nil {
		attested = false // never trust a verdict that came with an error
		s.Log.Warn("attestation failed", "user", id.PreferredUsername, "err", err)
		if s.Policy.RequireAttestation == "enforce" {
			s.auditDenial(r, id.Subject, registry.AuditEvent{Action: api.ActionDeviceEnroll, Result: registry.ResultDenied,
				TargetType: "device", TargetID: registry.DeviceID(pub), DeviceID: registry.DeviceID(pub),
				User: id.PreferredUsername, UserSub: id.Subject, Detail: map[string]any{"reason": "attestation failed", "platform": platform}})
			writeErrCode(w, http.StatusForbidden, api.ErrCodeAttestationFailed, "attestation failed")
			return
		}
	}
	status := registry.StatusPending
	if s.AutoApprove {
		status = registry.StatusActive
	}
	method := registry.AttestNone
	if attested {
		method = registry.AttestPlatform
	}
	// A new device is never admin-attested: re-enrolling the same key is
	// refused (ErrExists, 409; ErrDeviceDeleted, 409 once an admin deleted
	// the device) and a new key is a new device ID, so an admin attestation
	// can never carry over to another key or declaration.
	d := &registry.Device{
		ID: registry.DeviceID(pub), OwnerSub: id.Subject, OwnerUsername: id.PreferredUsername,
		Name: req.Name, Platform: platform, OSVersion: req.OSVersion, Serial: req.Serial,
		PublicKey:     strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		KeyProtection: keyProt, Attested: attested, AttestationMethod: method,
		Status: status, CreatedAt: s.Now(), LastSeenAt: s.Now(),
	}
	if err := s.Store.CreateDeviceLimited(r.Context(), d, maxPendingDevicesPerOwner); err != nil {
		if errors.Is(err, registry.ErrExists) {
			writeErrCode(w, http.StatusConflict, api.ErrCodeDeviceExists, "device already enrolled")
			return
		}
		if errors.Is(err, registry.ErrDeviceDeleted) {
			s.auditDenial(r, id.Subject, registry.AuditEvent{Action: api.ActionDeviceEnroll, Result: registry.ResultDenied,
				TargetType: "device", TargetID: d.ID, DeviceID: d.ID, User: id.PreferredUsername, UserSub: id.Subject,
				Detail: map[string]any{"reason": "device key retired (device deleted)", "device_fingerprint": ssh.FingerprintSHA256(pub)}})
			writeErrCode(w, http.StatusConflict, api.ErrCodeDeviceDeleted,
				"khóa thiết bị này thuộc một thiết bị đã bị quản trị viên xoá nên không đăng ký lại được; "+
					"hãy xoá khóa cục bộ (sshtrust unenroll --local) rồi enroll lại để tạo khóa mới")
			return
		}
		if errors.Is(err, registry.ErrTooManyPending) {
			s.auditDenial(r, id.Subject, registry.AuditEvent{Action: api.ActionDeviceEnroll, Result: registry.ResultDenied,
				TargetType: "device", TargetID: d.ID, DeviceID: d.ID, User: id.PreferredUsername, UserSub: id.Subject,
				Detail: map[string]any{"reason": "too many pending devices", "max_pending": maxPendingDevicesPerOwner}})
			writeErrParams(w, http.StatusConflict, api.ErrCodeTooManyPendingDevices, "bạn đã có "+strconv.Itoa(maxPendingDevicesPerOwner)+
				" thiết bị đang chờ duyệt; hãy chờ admin duyệt hoặc tự thu hồi bớt thiết bị đang chờ rồi đăng ký lại",
				map[string]string{"max": strconv.Itoa(maxPendingDevicesPerOwner)})
			return
		}
		if errors.Is(err, registry.ErrInvalidDevice) {
			writeErr(w, http.StatusBadRequest, "thông tin thiết bị không hợp lệ (platform/key_protection)")
			return
		}
		s.internal(w, err)
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionDeviceEnroll, TargetType: "device", TargetID: d.ID, DeviceID: d.ID,
		User: id.PreferredUsername, UserSub: id.Subject, Detail: map[string]any{"name": d.Name, "platform": d.Platform,
			"key_protection": d.KeyProtection, "attested": d.Attested, "attestation_method": d.AttestationMethod, "status": d.Status}})
	writeJSON(w, http.StatusCreated, s.deviceResponse(d))
}

func (s *Server) listDevices(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	ds, err := s.Store.ListDevices(r.Context(), id.Subject)
	if err != nil {
		s.internal(w, err)
		return
	}
	out := make([]api.DeviceResponse, 0, len(ds))
	for _, d := range ds {
		out = append(out, s.deviceResponse(d))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	d, err := s.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found")
		return
	}
	// The owner may revoke their own device with any client (e.g. the CLI).
	// Anyone else needs admin power, under the same rule as /v1/admin/*
	// (admin group AND a token of the admin portal's clients).
	if d.OwnerSub != id.Subject {
		if !s.inAdminGroup(id) {
			writeErrCode(w, http.StatusForbidden, api.ErrCodeDeviceNotOwned, "not your device")
			return
		}
		if !s.authorizeAdmin(w, r, id) {
			return
		}
	}
	if err := s.Store.SetDeviceStatus(r.Context(), d.ID, registry.StatusRevoked); err != nil {
		s.internal(w, err)
		return
	}
	if err := s.Store.RevokeCertsForDevice(r.Context(), d.ID); err != nil {
		s.internal(w, err)
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionDeviceRevoke, TargetType: "device", TargetID: d.ID, DeviceID: d.ID,
		User: d.OwnerUsername, UserSub: d.OwnerSub, Detail: map[string]any{"by_admin": d.OwnerSub != id.Subject}})
	w.WriteHeader(http.StatusNoContent)
}

// approveDevice activates a pending device, only pending -> active, and
// atomically: a revoked (or already active) device answers 409, so a late
// or concurrent approval can never undo a revocation.
func (s *Server) approveDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found")
		return
	}
	switch err := s.Store.TransitionDeviceStatus(r.Context(), d.ID, registry.StatusPending, registry.StatusActive); {
	case errors.Is(err, registry.ErrWrongStatus):
		cur := d.Status
		if now, gerr := s.Store.GetDevice(r.Context(), d.ID); gerr == nil {
			cur = now.Status
		}
		writeErrParams(w, http.StatusConflict, api.ErrCodeDeviceNotPending,
			"chỉ duyệt được thiết bị đang chờ (pending); thiết bị này đang ở trạng thái "+string(cur), map[string]string{"status": string(cur)})
		return
	case errors.Is(err, registry.ErrNotFound):
		writeErrCode(w, http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found")
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	detail := map[string]any{"previous_status": d.Status}
	// The device is already active: a lookup failure must not turn the
	// approval into an error, but the audit says the grants were not shown.
	if err := s.deviceGrantSummary(r.Context(), d.ID, detail); err != nil {
		s.Log.Error("approve: device grant lookup failed", "device_id", d.ID, "err", err)
		detail["device_grants_error"] = "lookup failed"
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionDeviceApprove, TargetType: "device", TargetID: d.ID, DeviceID: d.ID,
		User: d.OwnerUsername, UserSub: d.OwnerSub, Detail: detail})
	w.WriteHeader(http.StatusNoContent)
}

// maxApproveGrantPrincipals caps device_grant_principals in the
// device.approve audit detail.
const maxApproveGrantPrincipals = 20

// deviceGrantSummary records in detail which device grants become effective
// now that deviceID is active (security review L1): device_grants = number of
// grants with subject_type device on deviceID not expired at s.Now(), and
// device_grant_principals = their sorted "<server>:<account>" principals, at
// most maxApproveGrantPrincipals, with device_grant_principals_truncated.
// Written even when zero so the audit shows the check happened. Grant IDs,
// reasons and creators are left out (GET /v1/admin/grants has them). Two
// queries (grants of the device, server names), no per-grant lookup. It is
// a snapshot just after the transition, not part of it.
func (s *Server) deviceGrantSummary(ctx context.Context, deviceID string, detail map[string]any) error {
	gs, err := s.Store.ListGrants(ctx, registry.GrantFilter{SubjectType: registry.SubjectDevice, Subject: deviceID})
	if err != nil {
		return err
	}
	now := s.Now()
	var active []*registry.Grant
	for _, g := range gs {
		if g.SubjectType == registry.SubjectDevice && g.Subject == deviceID && g.ActiveAt(now) {
			active = append(active, g)
		}
	}
	principals := []string{}
	if len(active) > 0 {
		names, err := s.serverNames(ctx)
		if err != nil {
			return err
		}
		for _, g := range active {
			name := names[g.ServerID]
			if name == "" {
				name = g.ServerID // server deleted concurrently (its grants go with it)
			}
			principals = append(principals, api.ServerPrincipal(name, g.Account))
		}
		slices.Sort(principals)
	}
	truncated := len(principals) > maxApproveGrantPrincipals
	if truncated {
		principals = principals[:maxApproveGrantPrincipals]
	}
	detail["device_grants"] = len(active)
	detail["device_grant_principals"] = principals
	detail["device_grant_principals_truncated"] = truncated
	return nil
}

// revokeUser revokes every device and certificate of a user (e.g. when the
// user is disabled). Meant for a Keycloak event listener, but none ships with
// this repo; like every /v1/admin/* route it requires an admin token whose
// azp is keycloak.admin_portal_client or keycloak.admin_elevated_client
// (always: there is no "any client" mode). An external listener must
// therefore use such a token (or a dedicated configuration added later).
// Not a dangerous operation: it only takes access away.
func (s *Server) revokeUser(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	ds, err := s.Store.ListDevices(r.Context(), sub)
	if err != nil {
		s.internal(w, err)
		return
	}
	// Cut access with every means available before reporting a failure: a
	// device that cannot be marked revoked must not keep the user's live
	// certificates alive, so the certificates are revoked whatever happens to
	// the statuses. A device deleted meanwhile (ErrNotFound) is already gone.
	failed := 0
	for _, d := range ds {
		if err := s.Store.SetDeviceStatus(r.Context(), d.ID, registry.StatusRevoked); err != nil && !errors.Is(err, registry.ErrNotFound) {
			failed++
			s.Log.Error("revoke user: set device status failed", "user_sub", sub, "device_id", d.ID, "err", err)
		}
	}
	certsErr := s.Store.RevokeCertsForOwner(r.Context(), sub)
	username := ""
	if len(ds) > 0 {
		username = ds[0].OwnerUsername
	}
	ev := registry.AuditEvent{Action: api.ActionUserRevoke, TargetType: "user", TargetID: sub,
		User: username, UserSub: sub, Detail: map[string]any{"devices": len(ds), "failed_devices": failed}}
	if failed > 0 || certsErr != nil {
		// The admin must see that the user is not fully revoked and retry.
		ev.Result = registry.ResultError
		ev.Detail["certs_revoked"] = certsErr == nil
		_ = s.audit(r, ev)
		if certsErr == nil {
			certsErr = fmt.Errorf("revoke user %s: %d of %d devices not marked revoked", sub, failed, len(ds))
		}
		s.internal(w, certsErr)
		return
	}
	_ = s.audit(r, ev)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	if s.rateLimited(w, s.lim.sign, "ssh.sign", id.Subject) {
		return
	}
	var req api.SignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxSignBody)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	// Bound attacker-controlled input before policy, audit or logging see it.
	if err := validateRequestedPrincipals(req.Principals); err != nil {
		badRequest(w, err)
		return
	}
	sshPub, err := parseP256Key(req.SSHPublicKey)
	if err != nil {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeInvalidPublicKey, "ssh_public_key không hợp lệ: cần đúng một khóa "+ssh.KeyAlgoECDSA256+
			" dạng authorized_keys (không nhận certificate hay loại khóa khác)", map[string]string{"field": "ssh_public_key"})
		return
	}
	deny := func(deviceID, reason string, detail map[string]any) {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["reason"] = reason
		if len(req.Principals) > 0 {
			detail["requested_principals"] = req.Principals // bounded by validateRequestedPrincipals
		}
		s.auditDenial(r, id.Subject, registry.AuditEvent{Action: api.ActionCertDeny, Result: registry.ResultDenied, TargetType: "cert",
			User: id.PreferredUsername, UserSub: id.Subject, DeviceID: deviceID, Detail: detail})
	}
	if len(req.DeviceID) > 64 {
		writeErr(w, http.StatusBadRequest, "bad device_id")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), req.DeviceID)
	if err != nil {
		deny("", "unknown device", map[string]any{"device_id": req.DeviceID})
		writeErrCode(w, http.StatusForbidden, api.ErrCodeUnknownDevice, "unknown device")
		return
	}
	devPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := api.VerifyProof(devPub, api.SignMessage(req.Timestamp, d.ID, sshPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		deny(d.ID, "proof: "+err.Error(), nil)
		pc, pp := proofErrCode(err)
		writeErrParams(w, http.StatusForbidden, pc, "proof: "+err.Error(), pp)
		return
	}
	now := s.Now()
	// "wl-" is reserved for workload certificates (KeyID wl-<name>@<fp16>): a
	// person named wl-x must not produce a KeyID that reads like a workload's
	// in the sshd log (L3).
	if strings.HasPrefix(id.PreferredUsername, api.WorkloadKeyIDPrefix) {
		deny(d.ID, "username uses the prefix reserved for workloads", nil)
		writeErrCode(w, http.StatusForbidden, api.ErrCodeForbidden, "tên đăng nhập bắt đầu bằng \"wl-\" được dành riêng cho workload; liên hệ admin để đổi")
		return
	}
	// Device grants count only for d.ID, whose key just proved possession.
	grants, err := s.Store.AccessFor(r.Context(), s.Policy.AccessSubjects(id, d.ID), now)
	if err != nil {
		s.internal(w, err)
		return
	}
	// Hardware-key privileges only for the attested device key itself
	// (security review M1); any other key is treated as a software key.
	keyIsDevice := policy.KeyIsDeviceKey(d, sshPub)
	dec, err := s.Policy.DecideCert(id, d, sshPub, req.Principals, grants, now)
	if err != nil {
		deny(d.ID, err.Error(), map[string]any{"device_status": d.Status, "key_protection": d.KeyProtection, "attested": s.Policy.EffectiveAttested(d),
			"attestation_method": attestationMethod(d), "key_is_device_key": keyIsDevice, "acr": id.ACR})
		writeErrCauseParams(w, http.StatusForbidden, err, signDenialParams(err, d, s.Policy.HardwareBackedCert(d, sshPub)))
		return
	}
	keyID := id.PreferredUsername + "@" + d.ID
	cert, err := s.Issuer.IssueUser(r.Context(), ca.UserCertRequest{
		PublicKey: sshPub, KeyID: keyID, Principals: dec.Principals, TTL: dec.TTL,
		// No agent forwarding when any principal is sensitive (docs/vi/dev/keys.md 3.4).
		Extensions: ca.UserExtensions(dec.Sensitive),
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	validUntil := time.Unix(int64(cert.ValidBefore), 0)
	if err := s.Store.RecordCert(r.Context(), &registry.IssuedCert{
		Serial: cert.Serial, KeyID: keyID, OwnerSub: id.Subject, DeviceID: d.ID,
		Principals: dec.Principals, ValidAfter: time.Unix(int64(cert.ValidAfter), 0),
		ValidUntil: validUntil, RemoteAddr: s.clientIP(r), CreatedAt: s.Now(),
	}); err != nil {
		s.internal(w, err)
		return
	}
	// Re-check after the cert is on record. A concurrent change may have
	// taken access away (grant/server/account deleted, env changed, device
	// revoked) after our first read but before RecordCert committed, so its
	// revocation could not see this cert. The re-check runs the full policy
	// again (DecideAccess on fresh grants + device) and reads grants under
	// the per-server lock shared with those mutations (see
	// registry.AccessStore.AccessForRecheck): any mutation is either visible
	// here or commits after and revokes the recorded cert itself.
	if why, err := s.recheckIssuance(r.Context(), id, d.ID, sshPub, dec, grants, now); err != nil {
		if rerr := s.Store.RevokeSerial(context.WithoutCancel(r.Context()), cert.Serial); rerr != nil {
			s.Log.Error("revoke unchecked cert failed", "serial", cert.Serial, "err", rerr)
		}
		s.internal(w, err)
		return
	} else if why != "" {
		if err := s.Store.RevokeSerial(context.WithoutCancel(r.Context()), cert.Serial); err != nil {
			s.internal(w, err)
			return
		}
		deny(d.ID, "access changed during issuance: "+why, map[string]any{"serial": strconv.FormatUint(cert.Serial, 10)})
		writeErrCode(w, http.StatusConflict, api.ErrCodeAccessChanged, "quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ; hãy xin lại")
		return
	}
	// Fail-closed: the certificate is returned only once its audit event is
	// stored. If that fails, revoke it too (belt and braces: it never left
	// the CA).
	issueDetail := certSourceDetail(dec)
	maps.Copy(issueDetail, map[string]any{"key_id": keyID, "principals": dec.Principals, "ttl": dec.TTL.String(),
		"valid_until": validUntil, "key_protection": d.KeyProtection, "attested": s.Policy.EffectiveAttested(d),
		"attestation_method": attestationMethod(d), "key_is_device_key": keyIsDevice,
		"hardware_backed": s.Policy.HardwareBackedCert(d, sshPub), "acr": id.ACR})
	if err := s.audit(r, registry.AuditEvent{Action: api.ActionCertIssue, TargetType: "cert",
		TargetID: strconv.FormatUint(cert.Serial, 10), Serial: serialPtr(cert.Serial),
		User: id.PreferredUsername, UserSub: id.Subject, DeviceID: d.ID,
		Detail: issueDetail}); err != nil {
		if rerr := s.Store.RevokeSerial(context.WithoutCancel(r.Context()), cert.Serial); rerr != nil {
			s.Log.Error("revoke unaudited cert failed", "serial", cert.Serial, "err", rerr)
		}
		s.internal(w, err)
		return
	}
	_ = s.Store.TouchDevice(r.Context(), d.ID, s.Now())

	resp := api.SignResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial:      cert.Serial, Principals: dec.Principals, ValidUntil: validUntil,
		UserCA: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.Issuer.UserCAPublicKey()))),
	}
	if s.HostCA != nil {
		resp.HostCA = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.HostCA)))
	}
	writeJSON(w, http.StatusOK, resp)
}

// hostSign issues a host certificate to sshtrust-node. Three independent
// checks must all pass: a Keycloak service-account token (s.auth + policy:
// username/client_id consistent with azp, and the pinned sub when one is
// recorded), proof of possession of the host private key, and an
// authorisation for every requested hostname (policy.DecideHostIn): either
// the node's own server in the registry (node_client = azp; exactly that
// server's hostname, within the effective host_allow: config ∪ admin
// patterns) or a static policy.hosts rule. The registry and the admin
// host_allow patterns are read on every request, so adding, editing or
// deleting a server or a pattern takes effect without restarting the CA.
//
// Proof of possession does not prove hostname ownership: the hostname scope
// of each node client is the only barrier against a compromised node minting
// certificates for other hosts, hence one client per node, and with the
// registry path exactly one hostname per node.
func (s *Server) hostSign(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	hostDeny := func(reason string, detail map[string]any) {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["reason"], detail["node_client"] = reason, id.AuthorizedParty
		server, _ := detail["server"].(string)
		s.auditDenial(r, id.Subject, registry.AuditEvent{Action: api.ActionHostCertDeny, Result: registry.ResultDenied,
			TargetType: "host_cert", Server: server, Detail: detail})
	}
	if s.rateLimited(w, s.lim.hostSign, "hosts.sign", id.Subject) {
		return
	}
	if !policy.IsServiceAccount(id) {
		// Refuse human tokens before touching the body.
		hostDeny(policy.ErrNotNodeIdentity.Error(), nil)
		writeErrCause(w, http.StatusForbidden, policy.ErrNotNodeIdentity)
		return
	}
	var req api.HostSignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON không hợp lệ")
		return
	}
	hostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.HostPublicKey))
	if err != nil {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeInvalidPublicKey, "host_public_key không hợp lệ", map[string]string{"field": "host_public_key"})
		return
	}
	// Uniform key type; also rejects certificates (their Type() differs).
	if hostPub.Type() != ssh.KeyAlgoECDSA256 {
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeKeyTypeNotAllowed, "host_public_key phải là "+ssh.KeyAlgoECDSA256,
			map[string]string{"field": "host_public_key"})
		return
	}
	if len(req.Hostnames) > policy.MaxHostnames {
		hostDeny(policy.ErrTooManyHostnames.Error(), map[string]any{"hostnames_count": len(req.Hostnames)})
		writeErrCause(w, http.StatusForbidden, policy.ErrTooManyHostnames)
		return
	}
	if err := api.VerifyProof(hostPub, api.HostSignMessage(req.Timestamp, req.Hostnames, hostPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		hostDeny("proof: "+err.Error(), map[string]any{"hostnames": req.Hostnames, "host_key": ssh.FingerprintSHA256(hostPub)})
		pc, pp := proofErrCode(err)
		writeErrParams(w, http.StatusForbidden, pc, "proof không hợp lệ: "+err.Error(), pp)
		return
	}
	svs, err := s.Store.ListServers(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	// Fail closed: without the admin patterns no decision is made.
	allow, _, err := s.effectiveHostAllow(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	dec, err := s.Policy.DecideHostIn(id, req.Hostnames, svs, allow)
	if err != nil {
		detail := map[string]any{"hostnames": req.Hostnames, "host_key": ssh.FingerprintSHA256(hostPub)}
		var he *policy.HostError
		if errors.As(err, &he) {
			detail["source"], detail["subject_pinned"] = he.Source, he.SubjectPinned
			if he.Server != "" {
				detail["server"] = he.Server
			}
		}
		hostDeny(err.Error(), detail)
		writeErrCause(w, http.StatusForbidden, err)
		return
	}
	cert, err := s.Issuer.IssueHost(r.Context(), ca.HostCertRequest{
		PublicKey: hostPub, Hostnames: dec.Hostnames, TTL: dec.TTL,
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	validUntil := time.Unix(int64(cert.ValidBefore), 0)
	fp := ssh.FingerprintSHA256(hostPub)
	if err := s.Store.RecordHostCert(r.Context(), &registry.HostCert{
		Serial: cert.Serial, KeyID: cert.KeyId, Hostnames: dec.Hostnames, HostKeyFP: fp,
		NodeClient: id.AuthorizedParty, NodeSub: id.Subject,
		ValidAfter: time.Unix(int64(cert.ValidAfter), 0), ValidUntil: validUntil,
		RemoteAddr: s.clientIP(r), CreatedAt: s.Now(),
	}); err != nil {
		s.internal(w, err)
		return
	}
	// Re-check after the cert is on record (R3-02): a concurrent delete or
	// change of the server, or a secret rotation, may have swept host certs
	// just before RecordHostCert committed, so its revocation could not see
	// this one. The servers row is read FOR SHARE, which every such change
	// updates first: the change is either visible here or commits after and
	// revokes the recorded cert itself.
	why, rerr := s.recheckHostSign(r.Context(), id, dec.Hostnames, svs)
	if rerr != nil || why != "" {
		// Fail closed: an unreadable server row revokes the cert as well.
		if err := s.Store.RevokeHostSerial(context.WithoutCancel(r.Context()), cert.Serial); err != nil {
			s.Log.Error("revoke host cert after failed re-check failed", "serial", cert.Serial, "err", err)
			s.internal(w, err)
			return
		}
		if rerr != nil {
			s.internal(w, rerr)
			return
		}
		hostDeny("server changed during issuance: "+why, map[string]any{"serial": strconv.FormatUint(cert.Serial, 10),
			"server": dec.Server, "hostnames": dec.Hostnames, "host_key": fp})
		writeErrCode(w, http.StatusConflict, api.ErrCodeServerChanged, "cấu hình server vừa thay đổi trong lúc cấp chứng chỉ host; hãy xin lại")
		return
	}
	// Fail-closed: no host certificate leaves the CA without its audit event.
	if err := s.audit(r, registry.AuditEvent{Action: api.ActionHostCertIssue, TargetType: "host_cert",
		TargetID: strconv.FormatUint(cert.Serial, 10), Serial: serialPtr(cert.Serial),
		Server: dec.Server,
		Detail: hostIssueDetail(id, dec, fp, validUntil)}); err != nil {
		// The cert never leaves the CA, but revoke it all the same (R4-04):
		// same as /v1/ssh/sign, no live cert without its audit event.
		if rerr := s.Store.RevokeHostSerial(context.WithoutCancel(r.Context()), cert.Serial); rerr != nil {
			s.Log.Error("revoke unaudited host cert failed", "serial", cert.Serial, "err", rerr)
		}
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.HostSignResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial:      cert.Serial, Hostnames: dec.Hostnames, ValidUntil: validUntil,
	})
}

// hostIssueDetail is the audit detail of host_cert.issue.
func hostIssueDetail(id *authn.Identity, dec *policy.HostDecision, fp string, validUntil time.Time) map[string]any {
	d := map[string]any{"node_client": id.AuthorizedParty, "hostnames": dec.Hostnames, "host_key": fp,
		"ttl": dec.TTL.String(), "valid_until": validUntil, "source": dec.Source, "subject_pinned": dec.SubjectPinned}
	if dec.Server != "" {
		d["server"] = dec.Server
	}
	return d
}

// ---- helpers ----

// recheckHostSign re-reads, FOR SHARE (Store.GetServerForRecheck), every
// server that took part in the decision of /v1/hosts/sign (R3-02): the one
// whose node_client is the token's azp and those whose hostname is among the
// certified ones (svs is the snapshot the decision used). It returns a
// non-empty reason when the certificate must not be handed out: the server
// is gone, its hostname or node_client changed, or the node no longer owns
// it or its token now predates a secret rotation. Each read is its own
// statement, so no lock is held across reads (no lock-order deadlocks).
func (s *Server) recheckHostSign(ctx context.Context, id *authn.Identity, hostnames []string, svs []*registry.Server) (string, error) {
	for _, old := range svs {
		if !policy.NodeOwnsServer(id, old) && !serverNamesHost(old, hostnames) {
			continue
		}
		cur, err := s.Store.GetServerForRecheck(ctx, old.ID)
		if errors.Is(err, registry.ErrNotFound) {
			return "server " + old.Name + " deleted", nil
		} else if err != nil {
			return "", err
		}
		switch {
		case !strings.EqualFold(cur.Hostname, old.Hostname):
			return "server " + old.Name + " hostname changed", nil
		case cur.NodeClient != old.NodeClient:
			return "server " + old.Name + " node_client changed", nil
		case policy.NodeOwnsServer(id, old) && !policy.NodeOwnsServer(id, cur):
			return "server " + old.Name + " no longer owned by this node", nil
		case policy.NodeOwnsServer(id, old) && policy.NodeTokenPredatesRotation(id, cur):
			return "node client secret rotated", nil
		}
	}
	return "", nil
}

// serverNamesHost reports whether sv's hostname is one of hostnames
// (case-insensitive, hostnames already normalised).
func serverNamesHost(sv *registry.Server, hostnames []string) bool {
	host, err := policy.NormalizeHostname(sv.Hostname)
	if err != nil {
		host = sv.Hostname // legacy row: as stored
	}
	return slices.ContainsFunc(hostnames, func(h string) bool { return strings.EqualFold(h, host) })
}

// recheckIssuance re-runs the policy for an issued decision and returns a
// non-empty reason if the certificate must not be handed out: the decision
// now fails, grants fewer principals, or a shorter TTL (e.g. the server just
// became prod). Expiry is evaluated at the original decision time: the TTL
// is already capped to grant expiry.
func (s *Server) recheckIssuance(ctx context.Context, id *authn.Identity, deviceID string, certKey ssh.PublicKey, dec *policy.Decision, grants []registry.Access, at time.Time) (string, error) {
	var lock []string
	for _, g := range grants {
		if slices.Contains(dec.Principals, api.ServerPrincipal(g.Server.Name, g.Grant.Account)) {
			lock = append(lock, g.Server.ID)
		}
	}
	fresh, err := s.Store.AccessForRecheck(ctx, s.Policy.AccessSubjects(id, deviceID), at, lock)
	if err != nil {
		return "", err
	}
	// Locking read (FOR SHARE on PostgreSQL): a plain read could still see an
	// admin attestation that a concurrent unattest is removing, whose
	// revocation sweep missed the cert recorded just before (R2-02).
	d, err := s.Store.GetDeviceForRecheck(ctx, deviceID)
	if err != nil {
		return "", err
	}
	again, err := s.Policy.DecideCert(id, d, certKey, dec.Principals, fresh, at)
	if err != nil {
		return err.Error(), nil
	}
	a, b := slices.Clone(again.Principals), slices.Clone(dec.Principals)
	slices.Sort(a)
	slices.Sort(b)
	if !slices.Equal(a, b) {
		return "principals changed", nil
	}
	if again.TTL < dec.TTL {
		return "ttl reduced", nil
	}
	return "", nil
}

func validPlatform(p registry.Platform) bool { return registry.ValidPlatform(p) }

// deviceResponse is the device as its owner sees it (and the base of the
// admin view, adminDeviceResponse): never the attestation note. Attested is
// the effective value under the current policy (platform attestation, or
// admin attestation while policy.admin_attestation is on).
func (s *Server) deviceResponse(d *registry.Device) api.DeviceResponse {
	resp := api.DeviceResponse{
		ID: d.ID, Name: d.Name, Platform: string(d.Platform), KeyProtection: string(d.KeyProtection),
		Attested: s.Policy.EffectiveAttested(d), Status: string(d.Status), CreatedAt: d.CreatedAt, LastSeenAt: d.LastSeenAt,
		AttestationMethod: attestationMethod(d),
	}
	if d.AttestationMethod == registry.AttestAdmin {
		resp.AttestedBy = d.AttestedBy
		if !d.AttestedAt.IsZero() {
			at := d.AttestedAt
			resp.AttestedAt = &at
		}
	}
	return resp
}

// maxTokenErrLog caps the logged verification error: parts of it (issuer,
// audience, alg) come from attacker-controlled token content.
const maxTokenErrLog = 512

// tokenErrString renders a token verification error for the server log.
// go-oidc errors do not embed the raw JWT, but redact it defensively in case
// a verifier implementation ever does, and truncate oversized messages.
func tokenErrString(err error, raw string) string {
	msg := err.Error()
	if raw != "" {
		msg = strings.ReplaceAll(msg, raw, "[redacted-token]")
	}
	if len(msg) > maxTokenErrLog {
		msg = strings.ToValidUTF8(msg[:maxTokenErrLog], "") + "...(truncated)"
	}
	return msg
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	if errors.Is(err, ca.ErrVaultTokenRejected) {
		// VaultIssuer already logs this at ERROR, at most once per minute;
		// one more ERROR per request would defeat that limit (review V1).
		s.Log.Debug("internal error", "err", err)
	} else {
		s.Log.Error("internal error", "err", err)
	}
	writeErr(w, http.StatusInternalServerError, "internal error")
}

// signDenialParams are the values a client needs to explain a refusal of
// POST /v1/ssh/sign: the device's status for device_not_active, and whether
// the CA treated the key as hardware-backed for no_principals (a software
// key is refused hardware-only principals, which is the usual reason).
func signDenialParams(err error, d *registry.Device, hardwareBacked bool) map[string]string {
	switch {
	case errors.Is(err, policy.ErrDeviceInactive):
		return map[string]string{"status": string(d.Status)}
	case errors.Is(err, policy.ErrNoPrincipals):
		return map[string]string{"hardware_backed": strconv.FormatBool(hardwareBacked)}
	}
	return nil
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeErrParams(w, code, "", msg, nil)
}

// Bounds of ErrorResponse.Params values: they are data, not text to trust, so
// the CA keeps them short and free of control characters; clients sanitize
// again before display.
const (
	maxErrParamLen = 256
	maxErrParams   = 8
)

// cleanParams copies params for the wire: at most maxErrParams entries,
// values cut at maxErrParamLen bytes (on a rune boundary) with control
// characters removed. It returns nil for an empty set so "params" is omitted.
// Callers must never pass secrets or tokens here; the response is stored by
// proxies and shown to users.
func cleanParams(params map[string]string) map[string]string {
	if len(params) == 0 {
		return nil
	}
	out := make(map[string]string, len(params))
	for k, v := range params {
		if len(out) == maxErrParams {
			break
		}
		v = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, strings.ToValidUTF8(v, ""))
		if len(v) > maxErrParamLen {
			v = strings.ToValidUTF8(v[:maxErrParamLen], "")
		}
		out[k] = v
	}
	return out
}

// writeErrParams writes the stable code and the optional values a client
// puts into its translated message. Values are kept apart from msg so
// clients never parse the Vietnamese compatibility diagnostic. An empty
// errCode falls back to the generic code of the HTTP status.
func writeErrParams(w http.ResponseWriter, code int, errCode, msg string, params map[string]string) {
	if errCode == "" {
		errCode = statusErrorCode(code)
	}
	writeJSON(w, code, api.ErrorResponse{Error: msg, Code: errCode, Params: cleanParams(params)})
}

func writeErrCode(w http.ResponseWriter, code int, errCode, msg string) {
	writeErrParams(w, code, errCode, msg, nil)
}

// writeErrCause writes err (a refusal of internal/policy or a chain wrapping
// one) with the code policy.ErrorCode gives it: the mapping is explicit,
// never read from the message. Errors it does not know get the generic code
// of the status.
func writeErrCause(w http.ResponseWriter, code int, err error) {
	writeErrCauseParams(w, code, err, nil)
}

// hostServerParamCodes are the host refusal codes that may carry the node's
// own server name: they describe that server's registry entry, not the
// caller's identity. An allowlist so a new code never leaks it by default.
var hostServerParamCodes = []string{
	api.ErrCodeHostAllowOff,
	api.ErrCodeServerHostnameInvalid,
	api.ErrCodeServerHostnameNotAllowed,
	api.ErrCodeServerHostnameShared,
}

// writeErrCauseParams is writeErrCause plus params the caller knows
// (device status...). It adds those every refusal of that code shares: max for
// too_many_hostnames and, for a host refusal about a registry server's own
// configuration (hostServerParamCodes), that server's name, but only when the
// token was verified against that server (HostError.ServerOwned). Refusals of
// identity (node_subject_mismatch, node_unknown, not_node_identity,
// node_token_rotated...) never carry it: a caller that has not proven its
// right to the server learns nothing about it (L7).
func writeErrCauseParams(w http.ResponseWriter, code int, err error, params map[string]string) {
	errCode, _ := policy.ErrorCode(err)
	merged := map[string]string{}
	maps.Copy(merged, params)
	if errors.Is(err, policy.ErrTooManyHostnames) {
		merged["max"] = strconv.Itoa(policy.MaxHostnames)
	}
	var he *policy.HostError
	if errors.As(err, &he) && he.Server != "" && he.ServerOwned && slices.Contains(hostServerParamCodes, errCode) {
		merged["server"] = he.Server
	}
	writeErrParams(w, code, errCode, err.Error(), merged)
}

// proofErrCode classifies a VerifyProof failure: a timestamp outside the
// allowed skew (a clock problem the user can fix) or any other bad proof.
func proofErrCode(err error) (string, map[string]string) {
	if errors.Is(err, api.ErrProofClockSkew) {
		return api.ErrCodeProofClockSkew, map[string]string{"max_skew_seconds": strconv.Itoa(int(api.MaxClockSkew / time.Second))}
	}
	return api.ErrCodeProofInvalid, nil
}

func statusErrorCode(status int) string {
	switch status {
	case http.StatusBadRequest:
		return api.ErrCodeBadRequest
	case http.StatusUnauthorized:
		return api.ErrCodeUnauthorized
	case http.StatusForbidden:
		return api.ErrCodeForbidden
	case http.StatusNotFound:
		return api.ErrCodeNotFound
	case http.StatusConflict:
		return api.ErrCodeConflict
	case http.StatusTooManyRequests:
		return api.ErrCodeTooManyRequests
	case http.StatusBadGateway:
		return api.ErrCodeBadGateway
	case http.StatusMethodNotAllowed:
		return api.ErrCodeMethodNotAllowed
	default:
		return api.ErrCodeInternal
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
