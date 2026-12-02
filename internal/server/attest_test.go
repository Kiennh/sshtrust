package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

const goodNote = "đã xem trực tiếp máy, đối chiếu serial với MDM"

// newAttestFixture: admin attestation on, a second admin ("admin2") and an
// admin whose token comes from the CLI ("admin-cli"); denial audit not
// throttled so every refusal is visible.
func newAttestFixture(t *testing.T) *accessFixture {
	t.Helper()
	f := newAccessFixture(t)
	f.srv.Policy.AdminAttestation = true
	toks := f.srv.Tokens.(fakeTokens)
	toks["admin2"] = &authn.Identity{Subject: "a2", PreferredUsername: "admin2", AuthorizedParty: "sshtrust-admin",
		Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	toks["admin-cli"] = &authn.Identity{Subject: "a3", PreferredUsername: "admin3", AuthorizedParty: "sshtrust-client",
		Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	f.srv.lim = nil
	f.srv.Limits = Limits{DenyAuditPerMinute: 10000}
	f.h = f.srv.Handler()
	return f
}

func attestPath(id string) string { return "/v1/admin/devices/" + id + "/attest" }

func (f *accessFixture) attest(t *testing.T, token, id, note string) *httptest.ResponseRecorder {
	t.Helper()
	return do(t, f.h, "POST", attestPath(id), token, api.AttestRequest{Note: note})
}

// lastAudit returns the newest audit event of action.
func (f *accessFixture) lastAudit(t *testing.T, action string) api.AuditEvent {
	t.Helper()
	p := f.audit(t, "admin", "action="+action+"&limit=1")
	if len(p.Events) == 0 {
		t.Fatalf("no %s audit event", action)
	}
	return p.Events[0]
}

func (f *accessFixture) countAudit(t *testing.T, action string) int {
	t.Helper()
	return len(f.audit(t, "admin", "action="+action+"&limit=500").Events)
}

func fingerprintOf(s ssh.Signer) string { return ssh.FingerprintSHA256(s.PublicKey()) }

func TestAdminAttestSuccessAndProdAccess(t *testing.T) {
	f := newAttestFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	device, devID := f.enrollActive(t, "kien", registry.KeySecureEnclave)

	// Before: software-key treatment, prod refused even on the device key.
	if rec := f.signKey(t, "kien", device, devID, device.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("prod before attestation: %d %s", rec.Code, rec.Body)
	}

	rec := f.attest(t, "admin", devID, "  "+goodNote+"  ")
	if rec.Code != http.StatusOK {
		t.Fatalf("attest: %d %s", rec.Code, rec.Body)
	}
	resp := decode[api.DeviceResponse](t, rec)
	if !resp.Attested || resp.AttestationMethod != api.AttestationAdmin || resp.AttestedBy != "a1" || resp.AttestedAt == nil ||
		!resp.AttestedAt.Equal(f.now) || resp.AttestationNote != goodNote || resp.OwnerUsername != "kien" || resp.OwnerSub != "u1" ||
		resp.DeviceFingerprint != fingerprintOf(device) {
		t.Fatalf("response: %+v", resp)
	}
	// Stored: attested (platform only) stays false (review M1).
	if d, _ := f.store.GetDevice(context.Background(), devID); d.Attested || d.AttestationMethod != registry.AttestAdmin {
		t.Fatalf("stored: %+v", d)
	}
	ev := f.lastAudit(t, api.ActionDeviceAttest)
	if ev.Result != "ok" || ev.ActorSub != "a1" || ev.ActorUsername != "admin" || ev.TargetType != "device" ||
		ev.TargetID != devID || ev.DeviceID != devID || ev.User != "kien" || ev.UserSub != "u1" ||
		ev.Detail["note"] != goodNote || ev.Detail["device_fingerprint"] != fingerprintOf(device) ||
		ev.Detail["key_protection"] != "secure_enclave" || ev.Detail["attestation_method"] != "admin" ||
		ev.Detail["previous_attestation_method"] != "none" {
		t.Fatalf("audit: %+v", ev)
	}

	// Owner view: method, attested_by/at, never the note.
	mine := decode[[]api.DeviceResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/devices", "kien", nil))
	if len(mine) != 1 || !mine[0].Attested || mine[0].AttestationMethod != "admin" || mine[0].AttestedBy != "a1" || mine[0].AttestedAt == nil ||
		mine[0].AttestationNote != "" || mine[0].OwnerSub != "" || mine[0].DeviceFingerprint != "" || mine[0].Serial != "" {
		t.Fatalf("owner view: %+v", mine)
	}
	if body := f.mustDo(t, http.StatusOK, "GET", "/v1/devices", "kien", nil).Body.String(); strings.Contains(body, "attestation_note") ||
		strings.Contains(body, "device_fingerprint") {
		t.Fatal("owner view leaks admin-only fields")
	}
	// Admin list: note included.
	all := decode[[]api.DeviceResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices", "admin", nil))
	if len(all) != 1 || all[0].AttestationNote != goodNote || all[0].AttestationMethod != "admin" || !all[0].Attested ||
		all[0].DeviceFingerprint != fingerprintOf(device) {
		t.Fatalf("admin list: %+v", all)
	}

	// Prod on the device key itself, with the MFA ACR: issued, sensitive TTL.
	rec2 := f.signKey(t, "kien", device, devID, device.PublicKey(), []string{"db1:app"})
	if rec2.Code != http.StatusOK {
		t.Fatalf("prod after attestation: %d %s", rec2.Code, rec2.Body)
	}
	sr := decode[api.SignResponse](t, rec2)
	// TTL is measured from the issuance instant the cert records, not f.now:
	// LocalIssuer signs at the real clock, which may run past f.now under load.
	if !slices.Equal(sr.Principals, []string{"db1:app"}) || sr.ValidUntil.Sub(issuedAt(t, sr.Certificate)) > f.srv.Policy.SensitiveTTL {
		t.Fatalf("sign: %+v", sr)
	}
	if ev := f.lastAudit(t, api.ActionCertIssue); ev.Detail["hardware_backed"] != true || ev.Detail["attestation_method"] != "admin" {
		t.Fatalf("cert.issue detail: %+v", ev.Detail)
	}
	// Another key of the same device: still a software key.
	if rec := f.sign(t, "kien", device, devID, []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("other key prod: %d %s", rec.Code, rec.Body)
	}
	// Without the MFA ACR: step-up required.
	f.srv.Tokens.(fakeTokens)["kien"].ACR = "1"
	if rec := f.signKey(t, "kien", device, devID, device.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "step-up") {
		t.Fatalf("prod without MFA: %d %s", rec.Code, rec.Body)
	}
	f.srv.Tokens.(fakeTokens)["kien"].ACR = "2"

	// Kill switch: flag off ⇒ the admin attestation no longer counts.
	f.srv.Policy.AdminAttestation = false
	if rec := f.signKey(t, "kien", device, devID, device.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("prod with admin_attestation off: %d %s", rec.Code, rec.Body)
	}
	// attested in responses is the effective value: false while off.
	if mine := decode[[]api.DeviceResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/devices", "kien", nil)); mine[0].Attested ||
		mine[0].AttestationMethod != "admin" {
		t.Fatalf("owner view while off: %+v", mine[0])
	}
	f.srv.Policy.AdminAttestation = true

	// Unattest: device back to none, live certs of the device revoked.
	before := len(f.revoked(t))
	rec3 := f.mustDo(t, http.StatusOK, "DELETE", attestPath(devID), "admin2", nil)
	un := decode[api.DeviceResponse](t, rec3)
	if un.Attested || un.AttestationMethod != "none" || un.AttestedBy != "" || un.AttestedAt != nil || un.AttestationNote != "" {
		t.Fatalf("unattest response: %+v", un)
	}
	// One live cert: the prod cert on the device key.
	if got := len(f.revoked(t)); got != before+1 {
		t.Fatalf("revoked certs %d -> %d, want +1", before, got)
	}
	ev = f.lastAudit(t, api.ActionDeviceUnattest)
	if ev.Result != "ok" || ev.ActorSub != "a2" || ev.TargetID != devID || ev.UserSub != "u1" ||
		ev.Detail["device_fingerprint"] != fingerprintOf(device) || ev.Detail["previous_attested_by"] != "a1" ||
		ev.Detail["previous_attestation_note"] != goodNote || ev.Detail["revoked_certs"] != float64(1) ||
		ev.Detail["attestation_method"] != "none" || ev.Detail["previous_attested_at"] == nil {
		t.Fatalf("unattest audit: %+v", ev)
	}
	if rec := f.signKey(t, "kien", device, devID, device.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("prod after unattest: %d %s", rec.Code, rec.Body)
	}
}

func TestAdminAttestRefusals(t *testing.T) {
	f := newAttestFixture(t)
	_, active := f.enrollActive(t, "kien", registry.KeyTPM)
	_, soft := f.enrollActive(t, "kien", registry.KeySoftware)
	_, platform := f.enrollAttested(t, "kien", registry.KeyTPM)
	adminDev, own := f.enrollActive(t, "admin", registry.KeyTPM)
	pendingSigner := signer(t)
	pending := registry.DeviceID(pendingSigner.PublicKey())
	if err := f.store.CreateDevice(context.Background(), &registry.Device{ID: pending, OwnerSub: "u1", OwnerUsername: "kien",
		Name: "p", Platform: registry.Linux, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pendingSigner.PublicKey()))),
		KeyProtection: registry.KeyTPM, Status: registry.StatusPending, CreatedAt: f.now, LastSeenAt: f.now}); err != nil {
		t.Fatal(err)
	}
	_, revoked := f.enrollActive(t, "kien", registry.KeyTPM)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+revoked+"/revoke", "kien", nil)

	type want struct {
		code    int
		errCode string
		reason  string
	}
	cases := []struct {
		name, token, id string
		body            any
		want            want
		devKnown        bool
	}{
		{"own device", "admin", own, api.AttestRequest{Note: goodNote}, want{403, api.ErrCodeSelfAttest, "own device"}, true},
		{"pending", "admin", pending, api.AttestRequest{Note: goodNote}, want{409, api.ErrCodeDeviceNotActive, "device not active"}, true},
		{"revoked", "admin", revoked, api.AttestRequest{Note: goodNote}, want{409, api.ErrCodeDeviceNotActive, "device not active"}, true},
		{"software", "admin", soft, api.AttestRequest{Note: goodNote}, want{409, api.ErrCodeSoftwareKey, "software key"}, true},
		{"platform", "admin", platform, api.AttestRequest{Note: goodNote}, want{409, api.ErrCodePlatformAttested, "platform attested"}, true},
		{"unknown", "admin", strings.Repeat("ab", 16), api.AttestRequest{Note: goodNote}, want{404, api.ErrCodeDeviceNotFound, "device not found"}, false},
		{"malformed id", "admin", "not-a-device", api.AttestRequest{Note: goodNote}, want{404, api.ErrCodeDeviceNotFound, "device not found"}, false},
		{"empty note", "admin", active, api.AttestRequest{Note: ""}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"short note", "admin", active, api.AttestRequest{Note: "  ngắn quá  "}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"9 chars", "admin", active, api.AttestRequest{Note: "123456789"}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"long note", "admin", active, api.AttestRequest{Note: strings.Repeat("ữ", 501)}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"newline", "admin", active, api.AttestRequest{Note: "đã kiểm\ntrực tiếp máy"}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"tab", "admin", active, api.AttestRequest{Note: "đã kiểm\ttrực tiếp máy"}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"nul", "admin", active, api.AttestRequest{Note: "đã kiểm\x00trực tiếp máy"}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"bidi", "admin", active, api.AttestRequest{Note: "đã kiểm ‮trực tiếp máy"}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		// Review L2: blank-looking notes that pass the length rule.
		{"hangul filler", "admin", active, api.AttestRequest{Note: strings.Repeat("\u3164", 12)}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"halfwidth filler", "admin", active, api.AttestRequest{Note: strings.Repeat("\uFFA0", 12)}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"braille blank", "admin", active, api.AttestRequest{Note: strings.Repeat("\u2800", 12)}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"combining marks", "admin", active, api.AttestRequest{Note: "a" + strings.Repeat("\u0301", 30)}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"punctuation", "admin", active, api.AttestRequest{Note: "ok - - - - - - - - ."}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"9 letters + fillers", "admin", active, api.AttestRequest{Note: "abcdefghi" + strings.Repeat("\u3164", 5)}, want{400, api.ErrCodeBadRequest, "invalid note"}, false},
		{"unknown field", "admin", active, map[string]string{"note": goodNote, "method": "platform"}, want{400, api.ErrCodeBadRequest, "invalid body"}, false},
		{"not admin", "kien", active, api.AttestRequest{Note: goodNote}, want{403, api.ErrCodeAdminOnly, "admin authorization failed"}, false},
		{"admin via CLI", "admin-cli", active, api.AttestRequest{Note: goodNote}, want{403, api.ErrCodeAdminPortalOnly, "admin authorization failed"}, false},
		{"node token", "node", active, api.AttestRequest{Note: goodNote}, want{403, api.ErrCodeServiceAccountToken, "admin authorization failed"}, false},
	}
	for _, c := range cases {
		n := f.countAudit(t, api.ActionDeviceAttest)
		rec := do(t, f.h, "POST", attestPath(c.id), c.token, c.body)
		if rec.Code != c.want.code {
			t.Fatalf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
		e := decode[api.ErrorResponse](t, rec)
		if e.Code != c.want.errCode || e.Error == "" {
			t.Errorf("%s: error %+v", c.name, e)
		}
		if f.countAudit(t, api.ActionDeviceAttest) != n+1 {
			t.Fatalf("%s: refusal not audited", c.name)
		}
		ev := f.lastAudit(t, api.ActionDeviceAttest)
		if ev.Result != "denied" || ev.Detail["reason"] != c.want.reason || ev.TargetType != "device" {
			t.Errorf("%s: audit %+v", c.name, ev)
		}
		if c.devKnown {
			if ev.TargetID != c.id || ev.DeviceID != c.id || ev.UserSub == "" || ev.Detail["device_fingerprint"] == "" ||
				ev.Detail["note"] != goodNote {
				t.Errorf("%s: audit lacks device/note: %+v", c.name, ev)
			}
		}
		if c.want.reason == "invalid note" && ev.Detail["note"] != nil {
			t.Errorf("%s: rejected note stored in audit: %+v", c.name, ev.Detail)
		}
	}
	if fp := f.lastAudit(t, api.ActionDeviceAttest); fp.ActorSub != "sa1" {
		// last case: the node token is the actor of the denial
		t.Errorf("denial actor: %+v", fp)
	}
	// Nothing was attested by any refusal.
	ds, _ := f.store.ListDevices(context.Background(), "")
	for _, d := range ds {
		if d.AttestationMethod == registry.AttestAdmin {
			t.Fatalf("refusal attested %s: %+v", d.ID, d)
		}
	}
	// The other admin may attest the first admin's device.
	if rec := f.attest(t, "admin2", own, goodNote); rec.Code != http.StatusOK {
		t.Fatalf("admin2 on admin's device: %d %s", rec.Code, rec.Body)
	}
	_ = adminDev
	// Exactly 10 and 500 characters (after trimming) are accepted.
	if rec := f.attest(t, "admin", active, " 1234567890 "); rec.Code != http.StatusOK {
		t.Fatalf("10 chars: %d %s", rec.Code, rec.Body)
	}
	// Decomposed Vietnamese (base letter + combining mark) counts its letters.
	if rec := f.attest(t, "admin", active, "da\u0303 kie\u0302\u0309m tru\u031b\u0323c tie\u0302\u0301p"); rec.Code != http.StatusOK {
		t.Fatalf("decomposed note: %d %s", rec.Code, rec.Body)
	}
	if rec := f.attest(t, "admin2", active, strings.Repeat("ữ", 500)); rec.Code != http.StatusOK {
		t.Fatalf("500 chars: %d %s", rec.Code, rec.Body)
	}
	if ev := f.lastAudit(t, api.ActionDeviceAttest); ev.Detail["previous_attestation_method"] != "admin" || ev.Detail["previous_attested_by"] != "a1" {
		t.Fatalf("re-attest audit: %+v", ev.Detail)
	}
}

func TestAdminAttestDisabled(t *testing.T) {
	f := newAttestFixture(t)
	f.srv.Policy.AdminAttestation = false
	_, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	feat := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil))
	if feat.AdminAttestation {
		t.Fatal("features.admin_attestation must be false")
	}
	rec := do(t, f.h, "POST", attestPath(devID), "admin", api.AttestRequest{Note: goodNote})
	if e := decode[api.ErrorResponse](t, rec); rec.Code != http.StatusForbidden || e.Code != api.ErrCodeAdminAttestationDisabled ||
		!strings.Contains(e.Error, "policy.admin_attestation") {
		t.Fatalf("disabled: %d %+v", rec.Code, e)
	}
	if ev := f.lastAudit(t, api.ActionDeviceAttest); ev.Result != "denied" || ev.Detail["reason"] != "admin attestation disabled" || ev.TargetID != devID {
		t.Fatalf("audit: %+v", ev)
	}
	if d, _ := f.store.GetDevice(context.Background(), devID); d.Attested {
		t.Fatal("device attested while disabled")
	}
	// DELETE works whatever the flag (it only takes privilege away).
	f.srv.Policy.AdminAttestation = true
	f.attest(t, "admin", devID, goodNote)
	f.srv.Policy.AdminAttestation = false
	f.mustDo(t, http.StatusOK, "DELETE", attestPath(devID), "admin", nil)
	f.srv.Policy.AdminAttestation = true
	if feat := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); !feat.AdminAttestation {
		t.Fatal("features.admin_attestation must be true")
	}
}

func TestAdminUnattestRefusals(t *testing.T) {
	f := newAttestFixture(t)
	_, plain := f.enrollActive(t, "kien", registry.KeyTPM)
	_, platform := f.enrollAttested(t, "kien", registry.KeyTPM)
	for _, c := range []struct {
		name, token, id string
		code            int
		errCode, reason string
	}{
		{"plain", "admin", plain, 409, api.ErrCodeNotAdminAttested, "not admin attested"},
		{"platform", "admin", platform, 409, api.ErrCodeNotAdminAttested, "not admin attested"},
		{"unknown", "admin", strings.Repeat("cd", 16), 404, api.ErrCodeDeviceNotFound, "device not found"},
		{"not admin", "kien", plain, 403, api.ErrCodeAdminOnly, "admin authorization failed"},
		{"admin via CLI", "admin-cli", plain, 403, api.ErrCodeAdminPortalOnly, "admin authorization failed"},
	} {
		n := f.countAudit(t, api.ActionDeviceUnattest)
		rec := do(t, f.h, "DELETE", attestPath(c.id), c.token, nil)
		if e := decode[api.ErrorResponse](t, rec); rec.Code != c.code || e.Code != c.errCode {
			t.Fatalf("%s: %d %+v", c.name, rec.Code, e)
		}
		if f.countAudit(t, api.ActionDeviceUnattest) != n+1 {
			t.Fatalf("%s: refusal not audited", c.name)
		}
		if ev := f.lastAudit(t, api.ActionDeviceUnattest); ev.Result != "denied" || ev.Detail["reason"] != c.reason {
			t.Fatalf("%s: audit %+v", c.name, ev)
		}
	}
	if d, _ := f.store.GetDevice(context.Background(), platform); d.AttestationMethod != registry.AttestPlatform || !d.Attested {
		t.Fatalf("platform attestation touched: %+v", d)
	}
}

// Re-enrolling the same device key is refused (409), so an admin
// attestation never survives into a record with another declaration.
func TestReenrollKeepsAttestationBoundToRecord(t *testing.T) {
	f := newAttestFixture(t)
	device, rec := f.enrollHTTP(t, "kien", "macos", "secure_enclave")
	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	d := decode[api.DeviceResponse](t, rec)
	if d.AttestationMethod != "none" || d.Attested {
		t.Fatalf("enroll response: %+v", d)
	}
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+d.ID+"/approve", "admin", nil)
	f.mustDo(t, http.StatusOK, "POST", attestPath(d.ID), "admin", api.AttestRequest{Note: goodNote})
	// Same key, declaring tpm this time.
	ts := f.now.Unix()
	proof, _ := api.Prove(device, api.EnrollMessage(ts, device.PublicKey()))
	again := do(t, f.h, "POST", "/v1/devices", "kien", api.EnrollRequest{Name: "x", Platform: "linux",
		DevicePublicKey: string(ssh.MarshalAuthorizedKey(device.PublicKey())), KeyProtection: "tpm", Timestamp: ts, Proof: proof})
	if again.Code != http.StatusConflict {
		t.Fatalf("re-enroll: %d %s", again.Code, again.Body)
	}
	got, _ := f.store.GetDevice(context.Background(), d.ID)
	if got.KeyProtection != registry.KeySecureEnclave || got.AttestationMethod != registry.AttestAdmin {
		t.Fatalf("record changed: %+v", got)
	}
	// Platform verifier verdict at enrollment: method platform.
	f.srv.Attestation = fakeAttestation{ok: true}
	_, rec = f.enrollHTTP(t, "kien", "linux", "tpm")
	if d := decode[api.DeviceResponse](t, rec); d.AttestationMethod != "platform" || !d.Attested {
		t.Fatalf("platform enroll: %+v", d)
	}
}

func TestOpenAPIDocumentsAttest(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b := string(raw)
	for _, s := range []string{"/v1/admin/devices/{id}/attest", "AttestRequest", "attestation_method", "attested_by", "attested_at",
		"attestation_note", api.ActionDeviceAttest, api.ActionDeviceUnattest, api.ErrCodeAdminAttestationDisabled,
		api.ErrCodeSelfAttest, api.ErrCodeDeviceNotActive, api.ErrCodeSoftwareKey, api.ErrCodePlatformAttested,
		api.ErrCodeNotAdminAttested, "admin_attestation", "device_fingerprint", api.ActionDeviceAttestRevokedPolicy} {
		if !strings.Contains(b, s) {
			t.Errorf("openapi.yaml lacks %q", s)
		}
	}
	if api.AttestationNoteMin != registry.MinAttestationNote || api.AttestationNoteMax != registry.MaxAttestationNote {
		t.Fatal("note bounds of api and registry differ")
	}
}

// Review L1: at startup with policy.admin_attestation off, live certs of
// admin-attested devices are revoked once, with one summary audit event.
func TestRevokeAdminAttestedCertsAtStartup(t *testing.T) {
	f := newAttestFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	other, otherID := f.enrollActive(t, "kien", registry.KeyTPM) // not attested
	f.mustDo(t, http.StatusOK, "POST", attestPath(devID), "admin", api.AttestRequest{Note: goodNote})
	sr := decode[api.SignResponse](t, f.mustDo(t, http.StatusOK, "POST", "/v1/ssh/sign", "kien", signReq(t, f, device, devID, device.PublicKey(), "db1:app")))
	f.sign(t, "kien", other, otherID, nil)

	// Flag on: nothing happens.
	if d, n, err := f.srv.RevokeAdminAttestedCerts(context.Background()); err != nil || d != 0 || n != 0 {
		t.Fatalf("flag on: %d %d %v", d, n, err)
	}
	f.srv.Policy.AdminAttestation = false
	d, n, err := f.srv.RevokeAdminAttestedCerts(context.Background())
	if err != nil || d != 1 || n != 1 {
		t.Fatalf("flag off: devices %d certs %d %v", d, n, err)
	}
	if rs := f.revoked(t); len(rs) != 1 || rs[0] != sr.Serial {
		t.Fatalf("revoked %v, want only %d", rs, sr.Serial)
	}
	ev := f.lastAudit(t, api.ActionDeviceAttestRevokedPolicy)
	if ev.Source != "ca" || ev.ActorSub != "" || ev.Detail["devices"] != float64(1) || ev.Detail["revoked_certs"] != float64(1) {
		t.Fatalf("audit: %+v", ev)
	}
	// Idempotent: a second replica finds nothing and writes no event.
	if d, n, err := f.srv.RevokeAdminAttestedCerts(context.Background()); err != nil || d != 0 || n != 0 {
		t.Fatalf("second run: %d %d %v", d, n, err)
	}
	if c := f.countAudit(t, api.ActionDeviceAttestRevokedPolicy); c != 1 {
		t.Fatalf("summary events %d, want 1", c)
	}
}

func signReq(t *testing.T, f *accessFixture, device ssh.Signer, deviceID string, key ssh.PublicKey, principals ...string) api.SignRequest {
	t.Helper()
	ts := f.now.Unix()
	p, _ := api.Prove(device, api.SignMessage(ts, deviceID, key))
	return api.SignRequest{DeviceID: deviceID, SSHPublicKey: string(ssh.MarshalAuthorizedKey(key)), Principals: principals, Timestamp: ts, Proof: p}
}
