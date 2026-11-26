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
	Log         *slog.Logger
	Now         func() time.Time
}

func (s *Server) Handler() http.Handler {
	if s.Now == nil {
		s.Now = time.Now
	}
	if s.Log == nil {
		s.Log = slog.Default()
	}
	if s.Attestation == nil {
		s.Attestation = NoAttestation{}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("ok")) })
	mux.HandleFunc("GET /v1/ca/user.pub", s.userCA)
	mux.HandleFunc("GET /v1/krl", s.krl)

	mux.Handle("POST /v1/devices", s.auth(s.enroll))
	mux.Handle("GET /v1/devices", s.auth(s.listDevices))
	mux.Handle("POST /v1/devices/{id}/revoke", s.auth(s.revokeDevice))
	mux.Handle("POST /v1/ssh/sign", s.auth(s.sign))
	mux.Handle("POST /v1/hosts/sign", s.auth(s.hostSign))

	mux.Handle("POST /v1/admin/devices/{id}/approve", s.auth(s.admin(s.approveDevice)))
	mux.Handle("POST /v1/admin/users/{sub}/revoke", s.auth(s.admin(s.revokeUser)))
	return mux
}

// ---- middleware ----

func (s *Server) auth(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, ok := authn.BearerToken(r)
		if !ok {
			writeErr(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		id, err := s.Tokens.Verify(r.Context(), raw)
		if err != nil {
			writeErr(w, http.StatusUnauthorized, "invalid token")
			return
		}
		next(w, r.WithContext(authn.WithIdentity(r.Context(), id)))
	})
}

func (s *Server) admin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, _ := authn.FromContext(r.Context())
		if s.AdminGroup == "" || !slices.Contains(id.Groups, s.AdminGroup) {
			writeErr(w, http.StatusForbidden, "admin only")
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
	attested, err := s.Attestation.Verify(r.Context(), platform, pub, req.Attestation)
	if err != nil {
		s.Log.Warn("attestation failed", "user", id.PreferredUsername, "err", err)
		if s.Policy.RequireAttestation == "enforce" {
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
		KeyProtection: registry.KeyProtection(req.KeyProtection), Attested: attested,
		Status: status, CreatedAt: s.Now(), LastSeenAt: s.Now(),
	}
	if err := s.Store.CreateDevice(r.Context(), d); err != nil {
		if errors.Is(err, registry.ErrExists) {
			writeErr(w, http.StatusConflict, "device already enrolled")
			return
		}
		s.internal(w, err)
		return
	}
	s.Log.Info("device enrolled", "user", id.PreferredUsername, "device", d.ID, "platform", d.Platform, "status", d.Status)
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
	s.Log.Info("device revoked", "by", id.PreferredUsername, "device", d.ID)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) approveDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	if err := s.Store.SetDeviceStatus(r.Context(), r.PathValue("id"), registry.StatusActive); err != nil {
		writeErr(w, http.StatusNotFound, "device not found")
		return
	}
	s.Log.Info("device approved", "by", id.PreferredUsername, "device", r.PathValue("id"))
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
	s.Log.Info("user revoked", "sub", sub, "devices", len(ds))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) sign(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	var req api.SignRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json")
		return
	}
	sshPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.SSHPublicKey))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad ssh_public_key")
		return
	}
	d, err := s.Store.GetDevice(r.Context(), req.DeviceID)
	if err != nil {
		writeErr(w, http.StatusForbidden, "unknown device")
		return
	}
	devPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
	if err != nil {
		s.internal(w, err)
		return
	}
	if err := api.VerifyProof(devPub, api.SignMessage(req.Timestamp, d.ID, sshPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		writeErr(w, http.StatusForbidden, "proof: "+err.Error())
		return
	}
	dec, err := s.Policy.Decide(id, d, req.Principals)
	if err != nil {
		s.Log.Info("sign denied", "user", id.PreferredUsername, "device", d.ID, "reason", err)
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
	_ = s.Store.TouchDevice(r.Context(), d.ID, s.Now())
	s.Log.Info("cert issued", "key_id", keyID, "serial", cert.Serial, "principals", dec.Principals, "ttl", dec.TTL)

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
	if !policy.IsServiceAccount(id) {
		// Refuse human tokens before touching the body.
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
		writeErr(w, http.StatusForbidden, policy.ErrTooManyHostnames.Error())
		return
	}
	if err := api.VerifyProof(hostPub, api.HostSignMessage(req.Timestamp, req.Hostnames, hostPub), req.Timestamp, req.Proof, s.Now()); err != nil {
		s.Log.Info("host sign denied", "node", id.AuthorizedParty, "reason", "proof", "err", err)
		writeErr(w, http.StatusForbidden, "proof không hợp lệ: "+err.Error())
		return
	}
	dec, err := s.Policy.DecideHost(id, req.Hostnames)
	if err != nil {
		s.Log.Info("host sign denied", "node", id.AuthorizedParty, "hostnames", req.Hostnames, "reason", err)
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
	s.Log.Info("host cert issued", "node", id.AuthorizedParty, "serial", cert.Serial,
		"hostnames", dec.Hostnames, "host_key", fp, "ttl", dec.TTL)
	writeJSON(w, http.StatusOK, api.HostSignResponse{
		Certificate: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert))),
		Serial:      cert.Serial, Hostnames: dec.Hostnames, ValidUntil: validUntil,
	})
}

// ---- helpers ----

func validPlatform(p registry.Platform) bool {
	switch p {
	case registry.Windows, registry.MacOS, registry.Linux, registry.Android, registry.IOS:
		return true
	}
	return false
}

func toDeviceResponse(d *registry.Device) api.DeviceResponse {
	return api.DeviceResponse{
		ID: d.ID, Name: d.Name, Platform: string(d.Platform), KeyProtection: string(d.KeyProtection),
		Attested: d.Attested, Status: string(d.Status), CreatedAt: d.CreatedAt, LastSeenAt: d.LastSeenAt,
	}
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
