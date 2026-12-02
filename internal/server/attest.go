package server

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Manual hardware attestation by an administrator (docs/vi/dev/keys.md 3.1):
//
//	POST   /v1/admin/devices/{id}/attest  {"note": "..."}  s.admin + s.fresh(opAttestDevice)
//	DELETE /v1/admin/devices/{id}/attest                    s.admin (takes privilege away: no re-login)
//
// The CA trusts the administrator instead of hardware evidence. Every
// condition (device active, hardware key_protection, not platform-attested,
// not the administrator's own device) is decided by one atomic store write
// (registry.DeviceStore.AdminAttestDevice); the handler only validates input,
// maps refusals and audits. Policy honours admin attestations only while
// policy.admin_attestation is on (policy.Config.AdminAttestation), so the
// flag is also the kill switch; DELETE therefore works whatever the flag.

// reachedKey marks, in the request context, that the admin middleware chain
// let the request through to the handler (see auditedAdmin).
type reachedKey struct{}

type reachedFlag struct{ ok bool }

// statusWriter records the status code written by a handler chain.
type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	if w.status == 0 {
		w.status = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.status == 0 {
		w.status = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// auditedAdmin wraps an admin chain (s.admin(...)) so that a 403 written by
// the chain before the handler ran (not an admin, service account, wrong
// client, auth_time missing) is audited as a denial of action, like the
// handler's own refusals. 401 (missing token, re-login challenge) is not
// audited: it is the normal re-authentication flow. next must end with
// s.reached(handler).
func (s *Server) auditedAdmin(action string, next http.HandlerFunc) http.HandlerFunc {
	return s.auditedAdminTarget(action, "device", next)
}

// auditedAdminTarget is auditedAdmin for events of targetType: the {id}
// path value is recorded as device ID only for "device" targets.
func (s *Server) auditedAdminTarget(action, targetType string, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		flag := &reachedFlag{}
		sw := &statusWriter{ResponseWriter: w}
		next(sw, r.WithContext(context.WithValue(r.Context(), reachedKey{}, flag)))
		if flag.ok || sw.status != http.StatusForbidden {
			return
		}
		id, _ := authn.FromContext(r.Context())
		key := ""
		if id != nil {
			key = id.Subject
		}
		e := registry.AuditEvent{Action: action, Result: registry.ResultDenied, TargetType: targetType,
			Detail: map[string]any{"reason": "admin authorization failed"}}
		if devID := r.PathValue("id"); targetType == "device" && deviceIDRe.MatchString(devID) {
			e.TargetID, e.DeviceID = devID, devID
		}
		s.auditDenial(r, key, e)
	}
}

// reached marks the request as having passed the admin middleware chain.
func (s *Server) reached(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if f, ok := r.Context().Value(reachedKey{}).(*reachedFlag); ok {
			f.ok = true
		}
		next(w, r)
	}
}

// validateAttestNote trims the note and checks it: required,
// AttestationNoteMin..AttestationNoteMax characters, one line, no control
// or invisible format characters (validLabel).
func validateAttestNote(raw string) (string, error) {
	note := strings.TrimSpace(raw)
	if !validLabel(note, 4*api.AttestationNoteMax) {
		return "", bad("note không hợp lệ: chỉ một dòng, không chứa ký tự điều khiển (kể cả xuống dòng, tab) hay ký tự định dạng ẩn (bidi, zero-width)")
	}
	n := utf8.RuneCountInString(note)
	if n > api.AttestationNoteMax {
		return "", bad("note quá dài: tối đa %d ký tự", api.AttestationNoteMax)
	}
	// Security review L2: blank-looking notes (Hangul fillers, braille
	// blank, stacks of combining marks) pass the length rule; require
	// visible letters or digits.
	if n < api.AttestationNoteMin || registry.NoteMeaningfulRunes(note) < api.AttestationNoteMin {
		return "", bad("note bắt buộc: ghi rõ đã kiểm khóa phần cứng của thiết bị bằng cách nào (vd xem trực tiếp máy, đối chiếu MDM), "+
			"tối thiểu %d chữ cái hoặc chữ số", api.AttestationNoteMin)
	}
	return note, nil
}

// deviceFingerprint is the SHA-256 fingerprint ("SHA256:...") of d's device
// key, "" if the stored key does not parse.
func deviceFingerprint(d *registry.Device) string {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(d.PublicKey))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

// attestEvent builds a device.attest / device.unattest event about devID
// (d may be nil when unknown).
func attestEvent(action, devID string, d *registry.Device, detail map[string]any) registry.AuditEvent {
	e := registry.AuditEvent{Action: action, TargetType: "device", Detail: detail}
	if deviceIDRe.MatchString(devID) {
		e.TargetID, e.DeviceID = devID, devID
	}
	if d != nil {
		e.TargetID, e.DeviceID, e.User, e.UserSub = d.ID, d.ID, d.OwnerUsername, d.OwnerSub
		detail["device_fingerprint"] = deviceFingerprint(d)
		detail["key_protection"] = d.KeyProtection
		detail["attestation_method"] = attestationMethod(d)
	}
	return e
}

func (s *Server) attestDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	devID := r.PathValue("id")
	var dev *registry.Device
	// params of the refusal being written (device_not_active: status).
	var params map[string]string
	deny := func(code int, errCode, msg, reason string, detail map[string]any) {
		if detail == nil {
			detail = map[string]any{}
		}
		detail["reason"] = reason
		e := attestEvent(api.ActionDeviceAttest, devID, dev, detail)
		e.Result = registry.ResultDenied
		s.auditDenial(r, id.Subject, e)
		writeErrParams(w, code, errCode, msg, params)
	}
	if !s.Policy.AdminAttestation {
		deny(http.StatusForbidden, api.ErrCodeAdminAttestationDisabled,
			"CA chưa bật xác nhận phần cứng thủ công (policy.admin_attestation: false): quản trị viên không xác nhận được thiết bị; "+
				"chỉ chủ hệ thống bật được trong cấu hình CA sau khi chấp nhận rủi ro (docs/vi/dev/keys.md mục 3.1)", "admin attestation disabled", nil)
		return
	}
	var req api.AttestRequest
	if err := decodeStrict(w, r, &req); err != nil {
		deny(http.StatusBadRequest, "", err.Error(), "invalid body", nil)
		return
	}
	note, err := validateAttestNote(req.Note)
	if err != nil {
		// The rejected note itself is not stored (unbounded, may hold
		// control characters); its length is enough to explain.
		deny(http.StatusBadRequest, "", err.Error(), "invalid note", map[string]any{"note_bytes": len(req.Note)})
		return
	}
	d, err := s.getDeviceForAdmin(r, devID)
	if errors.Is(err, registry.ErrNotFound) {
		deny(http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found", "device not found", map[string]any{"note": note})
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	dev = d
	upd, err := s.Store.AdminAttestDevice(r.Context(), d.ID, id.Subject, note, s.Now())
	refused := func(code int, errCode, msg, reason string) {
		deny(code, errCode, msg, reason, map[string]any{"note": note})
	}
	switch {
	case errors.Is(err, registry.ErrSelfAttest):
		refused(http.StatusForbidden, api.ErrCodeSelfAttest,
			"quản trị viên không được xác nhận thiết bị của chính mình (tách nhiệm vụ); nhờ một quản trị viên khác", "own device")
		return
	case errors.Is(err, registry.ErrWrongStatus):
		cur := d.Status
		if now, gerr := s.Store.GetDevice(r.Context(), d.ID); gerr == nil {
			cur = now.Status
		}
		params = map[string]string{"status": string(cur)}
		refused(http.StatusConflict, api.ErrCodeDeviceNotActive,
			"chỉ xác nhận được thiết bị đang hoạt động (active); thiết bị này đang ở trạng thái "+string(cur), "device not active")
		return
	case errors.Is(err, registry.ErrSoftwareKey):
		refused(http.StatusConflict, api.ErrCodeSoftwareKey,
			"thiết bị khai khóa phần mềm (key_protection software) nên không xác nhận phần cứng được; "+
				"người dùng cần enroll lại bằng khóa phần cứng (TPM, Secure Enclave, ...)", "software key")
		return
	case errors.Is(err, registry.ErrPlatformAttested):
		refused(http.StatusConflict, api.ErrCodePlatformAttested,
			"thiết bị đã được xác minh attestation thật của nền tảng; xác nhận thủ công không ghi đè bằng chứng thật", "platform attested")
		return
	case errors.Is(err, registry.ErrNotFound):
		refused(http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found", "device not found")
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	detail := map[string]any{"note": note, "previous_attestation_method": attestationMethod(d)}
	if d.AttestationMethod == registry.AttestAdmin {
		detail["previous_attested_by"] = d.AttestedBy
	}
	e := attestEvent(api.ActionDeviceAttest, upd.ID, upd, detail)
	_ = s.audit(r, e)
	writeJSON(w, http.StatusOK, s.adminDeviceResponse(upd))
}

func (s *Server) unattestDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	devID := r.PathValue("id")
	deny := func(d *registry.Device, code int, errCode, msg, reason string) {
		e := attestEvent(api.ActionDeviceUnattest, devID, d, map[string]any{"reason": reason})
		e.Result = registry.ResultDenied
		s.auditDenial(r, id.Subject, e)
		writeErrParams(w, code, errCode, msg, nil)
	}
	d, err := s.getDeviceForAdmin(r, devID)
	if errors.Is(err, registry.ErrNotFound) {
		deny(nil, http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found", "device not found")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	upd, n, err := s.Store.AdminUnattestDevice(r.Context(), d.ID, s.Now())
	switch {
	case errors.Is(err, registry.ErrNotAdminAttested):
		cur := d
		if now, gerr := s.Store.GetDevice(r.Context(), d.ID); gerr == nil {
			cur = now
		}
		deny(cur, http.StatusConflict, api.ErrCodeNotAdminAttested,
			"thiết bị không có xác nhận phần cứng thủ công nào để gỡ (attestation_method hiện là "+attestationMethod(cur)+")", "not admin attested")
		return
	case errors.Is(err, registry.ErrNotFound):
		deny(nil, http.StatusNotFound, api.ErrCodeDeviceNotFound, "device not found", "device not found")
		return
	case err != nil:
		s.internal(w, err)
		return
	}
	// d was read just before the atomic withdrawal: its attestation is the
	// one withdrawn unless another admin replaced it in between (the audit
	// of that attest shows it).
	detail := map[string]any{"revoked_certs": n, "previous_attested_by": d.AttestedBy,
		"previous_attestation_note": d.AttestationNote}
	if !d.AttestedAt.IsZero() {
		detail["previous_attested_at"] = d.AttestedAt.UTC().Format(time.RFC3339)
	}
	_ = s.audit(r, attestEvent(api.ActionDeviceUnattest, upd.ID, upd, detail))
	writeJSON(w, http.StatusOK, s.adminDeviceResponse(upd))
}

// RevokeAdminAttestedCerts is run once at startup when
// policy.admin_attestation is off (security review L1): turning the flag off
// must not leave certificates issued under an admin attestation usable until
// they expire. It revokes, in one idempotent store write, every live cert of
// an admin-attested device (they go on the KRL) and records one summary
// audit event (device.attest_revoked_policy) when anything was revoked.
// Every replica may run it; replicas after the first find nothing left.
// The admin attestations themselves are kept (they count again if the flag
// is turned back on; DELETE .../attest withdraws them).
func (s *Server) RevokeAdminAttestedCerts(ctx context.Context) (devices, certs int64, err error) {
	s.defaults()
	if s.Policy != nil && s.Policy.AdminAttestation {
		return 0, 0, nil
	}
	devices, certs, err = s.Store.RevokeCertsOfAdminAttested(ctx, s.Now())
	if err != nil || certs == 0 {
		return devices, certs, err
	}
	e := registry.AuditEvent{Action: api.ActionDeviceAttestRevokedPolicy, Source: registry.SourceCA, At: s.Now(),
		Result: registry.ResultOK, TargetType: "device",
		Detail: map[string]any{"reason": "policy.admin_attestation is off", "devices": devices, "revoked_certs": certs}}
	attrs := []any{"action", e.Action, "devices", devices, "revoked_certs", certs}
	if _, aerr := s.Store.AppendAudit(ctx, &e); aerr != nil {
		s.Log.Error("audit write failed", append(attrs, "err", aerr)...)
	}
	s.Log.Warn("policy.admin_attestation is off: revoked live certificates of admin-attested devices", attrs...)
	return devices, certs, nil
}

// getDeviceForAdmin looks up the device of path value id (ErrNotFound for a
// malformed id, without a store lookup).
func (s *Server) getDeviceForAdmin(r *http.Request, id string) (*registry.Device, error) {
	if !deviceIDRe.MatchString(id) {
		return nil, registry.ErrNotFound
	}
	return s.Store.GetDevice(r.Context(), id)
}

// attestationMethod is d's method as sent on the wire (rows written before
// the method existed: derived from Attested).
func attestationMethod(d *registry.Device) string {
	switch {
	case d.AttestationMethod != "":
		return string(d.AttestationMethod)
	case d.Attested:
		return api.AttestationPlatform
	}
	return api.AttestationNone
}

// adminDeviceResponse is the admin view of d: owner fields, attestation
// note, serial and device key fingerprint included (the portal shows the
// last two so the administrator can compare before attesting).
func (s *Server) adminDeviceResponse(d *registry.Device) api.DeviceResponse {
	resp := s.deviceResponse(d)
	resp.OwnerUsername, resp.OwnerSub = d.OwnerUsername, d.OwnerSub
	resp.AttestationNote = d.AttestationNote
	resp.Serial, resp.DeviceFingerprint = d.Serial, deviceFingerprint(d)
	return resp
}
