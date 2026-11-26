// Package server implements the SSHTrust CA HTTP API.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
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
	// NodeClients creates/deletes Keycloak clients of sshtrust-node
	// (keycloak.provisioner). nil = feature off: provision_node_client is
	// rejected and deleting a server never touches Keycloak.
	NodeClients NodeClientProvisioner
	// Directory searches and looks up Keycloak users (keycloak.directory).
	// nil = feature off: GET /v1/admin/directory/users answers 409 and user
	// grants are only checked against usernameRe.
	Directory UserDirectory
	Log       *slog.Logger
	Now       func() time.Time

	lim *limiters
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
	w.Header().Set("Retry-After", "60")
	writeErr(w, http.StatusTooManyRequests, "quá nhiều yêu cầu, hãy thử lại sau ít phút")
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
	mux.HandleFunc("GET /v1/krl", s.krl)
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

	mux.Handle("POST /v1/admin/devices/{id}/approve", s.auth(s.admin(s.approveDevice)))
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
	mux.Handle("DELETE /v1/admin/servers/{id}", s.auth(s.admin(s.adminDeleteServer)))
	mux.Handle("POST /v1/admin/servers/{id}/install-sessions", s.auth(s.admin(s.adminCreateInstallSession)))
	mux.Handle("GET /v1/admin/grants", s.auth(s.admin(s.adminListGrants)))
	mux.Handle("POST /v1/admin/grants", s.auth(s.admin(s.adminCreateGrant)))
	mux.Handle("DELETE /v1/admin/grants/{id}", s.auth(s.admin(s.adminDeleteGrant)))
	mux.Handle("GET /v1/admin/audit", s.auth(s.admin(s.adminAudit)))
	mux.Handle("GET /v1/admin/certs", s.auth(s.admin(s.adminCerts)))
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
				writeErr(w, http.StatusForbidden, "origin không được phép")
				return
			}
			next.ServeHTTP(w, r)
			return
		}
		h.Set("Access-Control-Allow-Origin", origin)
		// Let the admin portal read pagination headers of the CSV export.
		h.Set("Access-Control-Expose-Headers", "X-SSHTrust-Truncated, X-SSHTrust-Next-Cursor")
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
			s.Log.Debug("missing bearer token", "path", r.URL.Path, "method", r.Method, "remote", clientIP(r))
			writeErr(w, http.StatusUnauthorized, "thiếu bearer token")
			return
		}
		id, err := s.Tokens.Verify(r.Context(), raw)
		if err != nil {
			// Server-side only: the client gets a generic message.
			s.Log.Warn("token rejected", "err", tokenErrString(err, raw),
				"path", r.URL.Path, "method", r.Method, "remote", clientIP(r))
			writeErr(w, http.StatusUnauthorized, "token không hợp lệ")
			return
		}
		next(w, r.WithContext(authn.WithIdentity(r.Context(), id)))
	})
}

// human refuses service-account (client-credentials) tokens: a node
// credential must never act as a user or admin.
func (s *Server) human(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := authn.FromContext(r.Context())
		if err := policy.CheckHumanIdentity(id); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		next(w, r)
	}
}

// admin requires a human token in AdminGroup.
func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := authn.FromContext(r.Context())
		if err := policy.CheckHumanIdentity(id); err != nil {
			writeErr(w, http.StatusForbidden, err.Error())
			return
		}
		if s.AdminGroup == "" || !slices.Contains(id.Groups, s.AdminGroup) {
			writeErr(w, http.StatusForbidden, "chỉ dành cho admin")
			return
		}
		next(w, r)
	}
}

// ---- handlers ----

func (s *Server) userCA(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain")
	w.Write(ssh.MarshalAuthorizedKey(s.Issuer.UserCAPublicKey()))
}

func (s *Server) krl(w http.ResponseWriter, r *http.Request) {
	serials, err := s.Store.RevokedSerials(r.Context(), s.Now())
	if err != nil {
		s.internal(w, err)
		return
	}
	b, err := ca.BuildKRL(r.Context(), s.Issuer.UserCAPublicKey(), serials, ca.KRLVersion(s.Now()))
	if err != nil {
		s.internal(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(b)
}

func (s *Server) enroll(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	var req api.EnrollRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.DevicePublicKey))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad device_public_key")
		return
	}
	if err := api.VerifyProof(pub, api.EnrollMessage(req.Timestamp, pub), req.Timestamp, req.Proof, s.Now()); err != nil {
		writeErr(w, http.StatusBadRequest, "proof: "+err.Error())
		return
	}
	platform := registry.Platform(req.Platform)
	if !validPlatform(platform) {
		writeErr(w, http.StatusBadRequest, "unknown platform")
		return
	}
	keyProt := registry.KeyProtection(req.KeyProtection)
	if !registry.ValidKeyProtection(keyProt) {
		writeErr(w, http.StatusBadRequest, "key_protection không hợp lệ: cần là software | tpm | secure_enclave | android_keystore | fido2")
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
			writeErr(w, http.StatusForbidden, "attestation failed")
			return
		}
	}
	status := registry.StatusPending
	if s.AutoApprove {
		status = registry.StatusActive
	}
	d := &registry.Device{
		ID: registry.DeviceID(pub), OwnerSub: id.Subject, OwnerUsername: id.PreferredUsername,
		Name: req.Name, Platform: platform, OSVersion: req.OSVersion, Serial: req.Serial,
		PublicKey:     strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub))),
		KeyProtection: keyProt, Attested: attested,
		Status: status, CreatedAt: s.Now(), LastSeenAt: s.Now(),
	}
	if err := s.Store.CreateDevice(r.Context(), d); err != nil {
		if errors.Is(err, registry.ErrExists) {
			writeErr(w, http.StatusConflict, "device already enrolled")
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
			"key_protection": d.KeyProtection, "attested": d.Attested, "status": d.Status}})
	writeJSON(w, http.StatusCreated, toDeviceResponse(d))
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
		out = append(out, toDeviceResponse(d))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) revokeDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	d, err := s.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	isAdmin := s.AdminGroup != "" && slices.Contains(id.Groups, s.AdminGroup)
	if d.OwnerSub != id.Subject && !isAdmin {
		writeErr(w, http.StatusForbidden, "not your device")
		return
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

func (s *Server) approveDevice(w http.ResponseWriter, r *http.Request) {
	d, err := s.Store.GetDevice(r.Context(), r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	if err := s.Store.SetDeviceStatus(r.Context(), d.ID, registry.StatusActive); err != nil {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionDeviceApprove, TargetType: "device", TargetID: d.ID, DeviceID: d.ID,
		User: d.OwnerUsername, UserSub: d.OwnerSub, Detail: map[string]any{"previous_status": d.Status}})
	w.WriteHeader(http.StatusNoContent)
}

// revokeUser is called by the Keycloak event listener when a user is disabled.
func (s *Server) revokeUser(w http.ResponseWriter, r *http.Request) {
	sub := r.PathValue("sub")
	ds, err := s.Store.ListDevices(r.Context(), sub)
	if err != nil {
		s.internal(w, err)
		return
	}
	for _, d := range ds {
		_ = s.Store.SetDeviceStatus(r.Context(), d.ID, registry.StatusRevoked)
	}
	if err := s.Store.RevokeCertsForOwner(r.Context(), sub); err != nil {
		s.internal(w, err)
		return
	}
	username := ""
	if len(ds) > 0 {
		username = ds[0].OwnerUsername
	}
	_ = s.audit(r, registry.AuditEvent{Action: api.ActionUserRevoke, TargetType: "user", TargetID: sub,
		User: username, UserSub: sub, Detail: map[string]any{"devices": len(ds)}})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	if s.rateLimited(w, s.lim.sign, "ssh.sign", id.Subject) {
		return
	}
	var req api.SignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	// Bound attacker-controlled input before policy, audit or logging see it.
	if err := validateRequestedPrincipals(req.Principals); err != nil {
		badRequest(w, err)
		return
	}
	sshPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.SSHPublicKey))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad ssh_public_key")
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
		writeErr(w, http.StatusForbidden, "unknown device")
		return
	}
	devPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := api.VerifyProof(devPub, api.SignMessage(req.Timestamp, d.ID, sshPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		deny(d.ID, "proof: "+err.Error(), nil)
		writeErr(w, http.StatusForbidden, "proof: "+err.Error())
		return
	}
	now := s.Now()
	grants, err := s.Store.AccessFor(r.Context(), id.PreferredUsername, s.Policy.Roles(id), now)
	if err != nil {
		s.internal(w, err)
		return
	}
	dec, err := s.Policy.DecideAccess(id, d, req.Principals, grants, now)
	if err != nil {
		deny(d.ID, err.Error(), map[string]any{"device_status": d.Status, "key_protection": d.KeyProtection, "attested": d.Attested, "acr": id.ACR})
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	keyID := id.PreferredUsername + "@" + d.ID
	cert, err := s.Issuer.IssueUser(r.Context(), ca.UserCertRequest{
		PublicKey: sshPub, KeyID: keyID, Principals: dec.Principals, TTL: dec.TTL,
	})
	if err != nil {
		s.internal(w, err)
		return
	}
	validUntil := time.Unix(int64(cert.ValidBefore), 0)
	if err := s.Store.RecordCert(r.Context(), &registry.IssuedCert{
		Serial: cert.Serial, KeyID: keyID, OwnerSub: id.Subject, DeviceID: d.ID,
		Principals: dec.Principals, ValidAfter: time.Unix(int64(cert.ValidAfter), 0),
		ValidUntil: validUntil, RemoteAddr: clientIP(r), CreatedAt: s.Now(),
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
	if why, err := s.recheckIssuance(r.Context(), id, d.ID, dec, grants, now); err != nil {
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
		writeErr(w, http.StatusConflict, "quyền truy cập vừa thay đổi trong lúc cấp chứng chỉ; hãy xin lại")
		return
	}
	// Fail-closed: the certificate is returned only once its audit event is
	// stored. If that fails, revoke it too (belt and braces: it never left
	// the CA).
	if err := s.audit(r, registry.AuditEvent{Action: api.ActionCertIssue, TargetType: "cert",
		TargetID: strconv.FormatUint(cert.Serial, 10), Serial: serialPtr(cert.Serial),
		User: id.PreferredUsername, UserSub: id.Subject, DeviceID: d.ID,
		Detail: map[string]any{"key_id": keyID, "principals": dec.Principals, "ttl": dec.TTL.String(),
			"valid_until": validUntil, "key_protection": d.KeyProtection, "attested": d.Attested, "hardware_backed": policy.HardwareBacked(d), "acr": id.ACR}}); err != nil {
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
// username/client_id consistent with azp, and the pinned sub when the rule
// sets one), proof of possession of the host private key, and policy.hosts
// allowing every requested hostname for that node client.
//
// Proof of possession does not prove hostname ownership: the hostname scope
// of each node client is the only barrier against a compromised node minting
// certificates for other hosts, hence one client per node with exact names.
func (s *Server) hostSign(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	hostDeny := func(reason string, detail map[string]any) {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["reason"], detail["node_client"] = reason, id.AuthorizedParty
		s.auditDenial(r, id.Subject, registry.AuditEvent{Action: api.ActionHostCertDeny, Result: registry.ResultDenied,
			TargetType: "host_cert", Detail: detail})
	}
	if s.rateLimited(w, s.lim.hostSign, "hosts.sign", id.Subject) {
		return
	}
	if !policy.IsServiceAccount(id) {
		// Refuse human tokens before touching the body.
		hostDeny(policy.ErrNotNodeIdentity.Error(), nil)
		writeErr(w, http.StatusForbidden, policy.ErrNotNodeIdentity.Error())
		return
	}
	var req api.HostSignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "JSON không hợp lệ")
		return
	}
	hostPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.HostPublicKey))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "host_public_key không hợp lệ")
		return
	}
	// Uniform key type; also rejects certificates (their Type() differs).
	if hostPub.Type() != ssh.KeyAlgoECDSA256 {
		writeErr(w, http.StatusBadRequest, "host_public_key phải là "+ssh.KeyAlgoECDSA256)
		return
	}
	if len(req.Hostnames) > policy.MaxHostnames {
		hostDeny(policy.ErrTooManyHostnames.Error(), map[string]any{"hostnames_count": len(req.Hostnames)})
		writeErr(w, http.StatusForbidden, policy.ErrTooManyHostnames.Error())
		return
	}
	if err := api.VerifyProof(hostPub, api.HostSignMessage(req.Timestamp, req.Hostnames, hostPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		hostDeny("proof: "+err.Error(), map[string]any{"hostnames": req.Hostnames, "host_key": ssh.FingerprintSHA256(hostPub)})
		writeErr(w, http.StatusForbidden, "proof không hợp lệ: "+err.Error())
		return
	}
	dec, err := s.Policy.DecideHost(id, req.Hostnames)
	if err != nil {
		hostDeny(err.Error(), map[string]any{"hostnames": req.Hostnames, "host_key": ssh.FingerprintSHA256(hostPub)})
		writeErr(w, http.StatusForbidden, err.Error())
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
		RemoteAddr: clientIP(r), CreatedAt: s.Now(),
	}); err != nil {
		s.internal(w, err)
		return
	}
	// Fail-closed: no host certificate leaves the CA without its audit event.
	if err := s.audit(r, registry.AuditEvent{Action: api.ActionHostCertIssue, TargetType: "host_cert",
		TargetID: strconv.FormatUint(cert.Serial, 10), Serial: serialPtr(cert.Serial),
		Detail: map[string]any{"node_client": id.AuthorizedParty, "hostnames": dec.Hostnames, "host_key": fp,
			"ttl": dec.TTL.String(), "valid_until": validUntil}}); err != nil {
		s.internal(w, err)
		return
	}
	writeJSON(w, http.StatusOK, api.HostSignResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial:      cert.Serial, Hostnames: dec.Hostnames, ValidUntil: validUntil,
	})
}

// ---- helpers ----

// recheckIssuance re-runs the policy for an issued decision and returns a
// non-empty reason if the certificate must not be handed out: the decision
// now fails, grants fewer principals, or a shorter TTL (e.g. the server just
// became prod). Expiry is evaluated at the original decision time: the TTL
// is already capped to grant expiry.
func (s *Server) recheckIssuance(ctx context.Context, id *authn.Identity, deviceID string, dec *policy.Decision, grants []registry.Access, at time.Time) (string, error) {
	var lock []string
	for _, g := range grants {
		if slices.Contains(dec.Principals, api.ServerPrincipal(g.Server.Name, g.Grant.Account)) {
			lock = append(lock, g.Server.ID)
		}
	}
	fresh, err := s.Store.AccessForRecheck(ctx, id.PreferredUsername, s.Policy.Roles(id), at, lock)
	if err != nil {
		return "", err
	}
	d, err := s.Store.GetDevice(ctx, deviceID)
	if err != nil {
		return "", err
	}
	again, err := s.Policy.DecideAccess(id, d, dec.Principals, fresh, at)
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

func toDeviceResponse(d *registry.Device) api.DeviceResponse {
	return api.DeviceResponse{
		ID: d.ID, Name: d.Name, Platform: string(d.Platform), KeyProtection: string(d.KeyProtection),
		Attested: d.Attested, Status: string(d.Status), CreatedAt: d.CreatedAt, LastSeenAt: d.LastSeenAt,
	}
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

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) internal(w http.ResponseWriter, err error) {
	s.Log.Error("internal error", "err", err)
	writeErr(w, http.StatusInternalServerError, "internal error")
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, api.ErrorResponse{Error: msg})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
