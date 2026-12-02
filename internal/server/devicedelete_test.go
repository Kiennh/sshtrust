package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func devicePath(id string) string { return "/v1/admin/devices/" + id }

// reenroll enrolls device's own key again over HTTP as token.
func (f *accessFixture) reenroll(t *testing.T, token string, device ssh.Signer) *httptest.ResponseRecorder {
	t.Helper()
	ts := f.now.Unix()
	proof, _ := api.Prove(device, api.EnrollMessage(ts, device.PublicKey()))
	return do(t, f.h, "POST", "/v1/devices", token, api.EnrollRequest{Name: "again", Platform: "linux",
		DevicePublicKey: string(ssh.MarshalAuthorizedKey(device.PublicKey())), KeyProtection: "software", Timestamp: ts, Proof: proof})
}

func TestAdminDeleteDevice(t *testing.T) {
	f := newAttestFixture(t)
	ctx := context.Background()
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: "user", Subject: "kien"})
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	_, otherID := f.enrollActive(t, "kien", registry.KeyTPM)
	dg := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: devID})
	og := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: api.SubjectDevice, Subject: otherID})
	sr := decode[api.SignResponse](t, f.mustDo(t, http.StatusOK, "POST", "/v1/ssh/sign", "kien",
		signReq(t, f, device, devID, signer(t).PublicKey(), "sshd-1:deploy", "sshd-1:ubuntu-dev")))
	issued := f.countAudit(t, api.ActionCertIssue)

	f.mustDo(t, http.StatusNoContent, "DELETE", devicePath(devID), "admin", nil)

	// Row gone, tombstone kept, other device untouched.
	if _, err := f.store.GetDevice(ctx, devID); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("device still there: %v", err)
	}
	if tomb, ok := f.store.Tombstone(devID); !ok || tomb.DeletedBy != "a1" || tomb.OwnerSub != "u1" ||
		tomb.DeviceFingerprint != fingerprintOf(device) {
		t.Fatalf("tombstone: %+v %v", tomb, ok)
	}
	if _, err := f.store.GetDevice(ctx, otherID); err != nil {
		t.Fatalf("other device: %v", err)
	}
	// The live cert is on the KRL, and stays there although its device is gone.
	if rs := f.revoked(t); !slices.Equal(rs, []uint64{sr.Serial}) {
		t.Fatalf("KRL serials %v, want [%d]", rs, sr.Serial)
	}
	if rec := f.mustDo(t, http.StatusOK, "GET", "/v1/krl", "", nil); rec.Body.Len() == 0 {
		t.Fatal("empty KRL")
	}
	// Device grant deleted with it; other grants kept.
	if _, err := f.store.GetGrant(ctx, dg.ID); !errors.Is(err, registry.ErrNotFound) {
		t.Fatalf("device grant survived: %v", err)
	}
	if _, err := f.store.GetGrant(ctx, og.ID); err != nil {
		t.Fatalf("other device's grant deleted: %v", err)
	}
	if gs, _ := f.store.ListGrants(ctx, registry.GrantFilter{SubjectType: registry.SubjectUser, Subject: "kien"}); len(gs) != 1 {
		t.Fatalf("user grant: %+v", gs)
	}
	// Audit: earlier events untouched, one device.delete with the details.
	if n := f.countAudit(t, api.ActionCertIssue); n != issued {
		t.Fatalf("cert.issue events %d -> %d", issued, n)
	}
	ev := f.lastAudit(t, api.ActionDeviceDelete)
	if ev.Result != "ok" || ev.ActorSub != "a1" || ev.ActorUsername != "admin" || ev.TargetType != "device" ||
		ev.TargetID != devID || ev.DeviceID != devID || ev.User != "kien" || ev.UserSub != "u1" ||
		ev.Detail["owner_username"] != "kien" || ev.Detail["owner_sub"] != "u1" || ev.Detail["name"] != "laptop" ||
		ev.Detail["previously_revoked"] != false || ev.Detail["previous_status"] != "active" ||
		ev.Detail["revoked_certs"] != float64(1) || ev.Detail["deleted_grants"] != float64(1) ||
		ev.Detail["device_fingerprint"] != fingerprintOf(device) || ev.Detail["post_delete_sweep_error"] != nil {
		t.Fatalf("audit: %+v", ev)
	}
	if ids, _ := ev.Detail["deleted_grant_ids"].([]any); len(ids) != 1 || ids[0] != dg.ID {
		t.Fatalf("deleted_grant_ids: %+v", ev.Detail)
	}
	// Gone for the owner and for /v1/ssh/sign.
	mine := decode[[]api.DeviceResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/devices", "kien", nil))
	if len(mine) != 1 || mine[0].ID != otherID {
		t.Fatalf("owner list: %+v", mine)
	}
	if rec := f.sign(t, "kien", device, devID, nil); rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "unknown device") {
		t.Fatalf("sign on deleted device: %d %s", rec.Code, rec.Body)
	}
	// Idempotent: a second delete is 404 and changes nothing.
	before := f.revoked(t)
	f.mustDo(t, http.StatusNotFound, "DELETE", devicePath(devID), "admin", nil)
	if ev := f.lastAudit(t, api.ActionDeviceDelete); ev.Result != "denied" || ev.Detail["reason"] != "device not found" || ev.TargetID != devID {
		t.Fatalf("second delete audit: %+v", ev)
	}
	if !slices.Equal(f.revoked(t), before) || f.countAudit(t, api.ActionDeviceDelete) != 2 {
		t.Fatal("second delete changed state")
	}

	// Same key again: refused for good (409 device_deleted), audited, nothing created.
	rec := f.reenroll(t, "kien", device)
	if e := decode[api.ErrorResponse](t, rec); rec.Code != http.StatusConflict || e.Code != api.ErrCodeDeviceDeleted ||
		!strings.Contains(e.Error, "khóa mới") {
		t.Fatalf("re-enroll deleted key: %d %+v", rec.Code, e)
	}
	if ev := f.lastAudit(t, api.ActionDeviceEnroll); ev.Result != "denied" || ev.DeviceID != devID ||
		!strings.Contains(ev.Detail["reason"].(string), "deleted") {
		t.Fatalf("enroll denial audit: %+v", ev)
	}
	if _, err := f.store.GetDevice(ctx, devID); !errors.Is(err, registry.ErrNotFound) {
		t.Fatal("deleted key re-created")
	}
	// Nor by another user holding the key.
	if rec := f.reenroll(t, "lan", device); rec.Code != http.StatusConflict {
		t.Fatalf("re-enroll by another user: %d", rec.Code)
	}
	// A new key enrolls normally (pending, needs approval) and inherits nothing.
	_, nrec := f.enrollHTTP(t, "kien", "linux", "tpm")
	if nrec.Code != http.StatusCreated {
		t.Fatalf("enroll new key: %d %s", nrec.Code, nrec.Body)
	}
	nd := decode[api.DeviceResponse](t, nrec)
	if nd.Status != "pending" || nd.ID == devID || nd.AttestationMethod != "none" {
		t.Fatalf("new device: %+v", nd)
	}
	if gs, _ := f.store.ListGrants(ctx, registry.GrantFilter{SubjectType: registry.SubjectDevice, Subject: nd.ID}); len(gs) != 0 {
		t.Fatalf("new device inherited grants: %+v", gs)
	}
	// The revoked serial stays on the KRL until it expires.
	f.now = f.now.Add(time.Until(sr.ValidUntil) / 2)
	if !slices.Contains(f.revoked(t), sr.Serial) {
		t.Fatal("serial left the KRL before expiry")
	}
	f.now = sr.ValidUntil.Add(time.Second)
	if slices.Contains(f.revoked(t), sr.Serial) {
		t.Fatal("expired serial still on the KRL")
	}
}

// Deleting revoked and pending devices: already-revoked certs stay on the KRL,
// the audit says the device was revoked before.
func TestAdminDeleteRevokedAndPendingDevice(t *testing.T) {
	f := newAttestFixture(t)
	f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: f.mustServerID(t, "sshd-1"), Account: "deploy", SubjectType: "user", Subject: "kien"})
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	sr := decode[api.SignResponse](t, f.mustDo(t, http.StatusOK, "POST", "/v1/ssh/sign", "kien",
		signReq(t, f, device, devID, signer(t).PublicKey(), "sshd-1:deploy")))
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/devices/"+devID+"/revoke", "kien", nil)
	f.mustDo(t, http.StatusNoContent, "DELETE", devicePath(devID), "admin2", nil)
	if !slices.Equal(f.revoked(t), []uint64{sr.Serial}) {
		t.Fatalf("KRL %v", f.revoked(t))
	}
	ev := f.lastAudit(t, api.ActionDeviceDelete)
	if ev.ActorSub != "a2" || ev.Detail["previously_revoked"] != true || ev.Detail["previous_status"] != "revoked" ||
		ev.Detail["revoked_certs"] != float64(0) || ev.Detail["deleted_grants"] != float64(0) {
		t.Fatalf("audit: %+v", ev)
	}

	_, prec := f.enrollHTTP(t, "lan", "linux", "software")
	pd := decode[api.DeviceResponse](t, prec)
	f.mustDo(t, http.StatusNoContent, "DELETE", devicePath(pd.ID), "admin", nil)
	if ev := f.lastAudit(t, api.ActionDeviceDelete); ev.Detail["previous_status"] != "pending" || ev.User != "lan" {
		t.Fatalf("pending audit: %+v", ev)
	}
	// Approving the deleted device: 404, never resurrected.
	f.mustDo(t, http.StatusNotFound, "POST", "/v1/admin/devices/"+pd.ID+"/approve", "admin", nil)
	if _, err := f.store.GetDevice(context.Background(), pd.ID); !errors.Is(err, registry.ErrNotFound) {
		t.Fatal("approve resurrected a deleted device")
	}
}

func (f *accessFixture) mustServerID(t *testing.T, name string) string {
	t.Helper()
	svs, _ := f.store.ListServers(context.Background())
	for _, sv := range svs {
		if sv.Name == name {
			return sv.ID
		}
	}
	t.Fatalf("no server %s", name)
	return ""
}

func TestAdminDeleteDeviceRefusals(t *testing.T) {
	f := newAttestFixture(t)
	_, victim := f.enrollActive(t, "kien", registry.KeyTPM)
	_, own := f.enrollActive(t, "admin", registry.KeyTPM)
	cases := []struct {
		name, token, id string
		code            int
		errCode, reason string
		devKnown        bool
	}{
		{"own device", "admin", own, 403, api.ErrCodeSelfDelete, "own device", true},
		{"unknown", "admin", strings.Repeat("ab", 16), 404, api.ErrCodeDeviceNotFound, "device not found", false},
		{"malformed id", "admin", "not-a-device", 404, api.ErrCodeDeviceNotFound, "device not found", false},
		{"owner (not admin)", "kien", victim, 403, api.ErrCodeAdminOnly, "admin authorization failed", false},
		{"other user", "lan", victim, 403, api.ErrCodeAdminOnly, "admin authorization failed", false},
		{"admin via CLI", "admin-cli", victim, 403, api.ErrCodeAdminPortalOnly, "admin authorization failed", false},
		{"node token", "node", victim, 403, api.ErrCodeServiceAccountToken, "admin authorization failed", false},
	}
	for _, c := range cases {
		n := f.countAudit(t, api.ActionDeviceDelete)
		rec := do(t, f.h, "DELETE", devicePath(c.id), c.token, nil)
		if e := decode[api.ErrorResponse](t, rec); rec.Code != c.code || e.Code != c.errCode || e.Error == "" {
			t.Fatalf("%s: %d %+v", c.name, rec.Code, e)
		}
		if f.countAudit(t, api.ActionDeviceDelete) != n+1 {
			t.Fatalf("%s: refusal not audited", c.name)
		}
		ev := f.lastAudit(t, api.ActionDeviceDelete)
		if ev.Result != "denied" || ev.Detail["reason"] != c.reason || ev.TargetType != "device" {
			t.Errorf("%s: audit %+v", c.name, ev)
		}
		if c.devKnown && (ev.TargetID != c.id || ev.UserSub == "" || ev.Detail["device_fingerprint"] == "") {
			t.Errorf("%s: audit lacks device: %+v", c.name, ev)
		}
	}
	for _, id := range []string{victim, own} {
		if _, err := f.store.GetDevice(context.Background(), id); err != nil {
			t.Fatalf("refusal deleted %s: %v", id, err)
		}
		if _, ok := f.store.Tombstone(id); ok {
			t.Fatalf("refusal left a tombstone for %s", id)
		}
	}
	// Without a recent login: 401 reauth_required, nothing deleted.
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = f.now.Add(-time.Hour).Unix()
	rec := f.mustDo(t, http.StatusUnauthorized, "DELETE", devicePath(victim), "admin", nil)
	if e := decode[api.ErrorResponse](t, rec); e.Code != api.ErrCodeReauthRequired {
		t.Fatalf("stale login: %+v", e)
	}
	if _, err := f.store.GetDevice(context.Background(), victim); err != nil {
		t.Fatal("stale login deleted the device")
	}
	f.relogin("admin")
	// Another admin may delete the first admin's device.
	f.mustDo(t, http.StatusNoContent, "DELETE", devicePath(own), "admin2", nil)
}

// sweepRaceStore simulates /v1/ssh/sign recording a cert between the delete
// transaction's revocation and its commit (Postgres READ COMMITTED window).
type sweepRaceStore struct {
	*registry.MemoryStore
	serial uint64
	now    time.Time
}

func (s *sweepRaceStore) DeleteDevice(ctx context.Context, id, adminSub string, now time.Time, audit registry.DeviceDeleteAudit) (*registry.DeviceDeletion, error) {
	res, err := s.MemoryStore.DeleteDevice(ctx, id, adminSub, now, audit)
	if err == nil {
		_ = s.MemoryStore.RecordCert(ctx, &registry.IssuedCert{Serial: s.serial, KeyID: "kien@" + id, OwnerSub: "u1", DeviceID: id,
			Principals: []string{"sshd-1:deploy"}, ValidAfter: s.now, ValidUntil: s.now.Add(time.Hour), CreatedAt: s.now})
	}
	return res, err
}

func TestAdminDeleteDeviceSweepsRacingCert(t *testing.T) {
	f := newAttestFixture(t)
	race := &sweepRaceStore{MemoryStore: f.store, serial: 4242, now: f.now}
	f.srv.Store = race
	f.h = f.srv.Handler()
	_, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.mustDo(t, http.StatusNoContent, "DELETE", devicePath(devID), "admin", nil)
	if !slices.Contains(f.revoked(t), 4242) {
		t.Fatalf("racing cert not revoked after delete: %v", f.revoked(t))
	}
}

func TestOpenAPIDocumentsDeviceDelete(t *testing.T) {
	raw, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{api.ActionDeviceDelete, api.ErrCodeSelfDelete, api.ErrCodeDeviceDeleted, "previously_revoked"} {
		if !strings.Contains(string(raw), s) {
			t.Errorf("openapi.yaml lacks %q", s)
		}
	}
	var doc struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var op struct {
		Responses map[string]struct {
			Ref string `yaml:"$ref"`
		} `yaml:"responses"`
	}
	n := doc.Paths["/v1/admin/devices/{id}"]["delete"]
	if err := n.Decode(&op); err != nil {
		t.Fatal(err)
	}
	rs := op.Responses
	if rs["401"].Ref != "#/components/responses/ReauthRequired" || rs["404"].Ref != "#/components/responses/NotFound" {
		t.Fatalf("responses: %+v", rs)
	}
	for _, code := range []string{"204", "403"} {
		if _, ok := rs[code]; !ok {
			t.Errorf("response %s missing", code)
		}
	}
}

// sweepFailStore is sweepRaceStore whose post-commit sweep fails.
type sweepFailStore struct{ *sweepRaceStore }

func (s sweepFailStore) RevokeCertsForDevice(context.Context, string) error {
	return errors.New("database unavailable")
}

// Without the sweep, the racing cert is on the KRL anyway: its device has a
// tombstone (effective revocation).
func TestAdminDeleteDeviceRacingCertRevokedWithoutSweep(t *testing.T) {
	f := newAttestFixture(t)
	f.srv.Store = sweepFailStore{&sweepRaceStore{MemoryStore: f.store, serial: 4343, now: f.now}}
	f.h = f.srv.Handler()
	_, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.mustDo(t, http.StatusNoContent, "DELETE", devicePath(devID), "admin", nil)
	if !slices.Contains(f.revoked(t), 4343) {
		t.Fatalf("racing cert not on the KRL: %v", f.revoked(t))
	}
	if c, err := f.store.GetCert(context.Background(), 4343); err != nil || !c.Revoked {
		t.Fatalf("GetCert: %+v %v", c, err)
	}
	if ev := f.lastAudit(t, api.ActionDeviceDelete); ev.Result != "ok" || ev.TargetID != devID {
		t.Fatalf("audit: %+v", ev)
	}
}

// failingDeleteAuditStore fails to store the device.delete event inside the
// delete transaction.
type failingDeleteAuditStore struct{ *registry.MemoryStore }

func (s failingDeleteAuditStore) DeleteDevice(ctx context.Context, id, adminSub string, now time.Time, audit registry.DeviceDeleteAudit) (*registry.DeviceDeletion, error) {
	return s.MemoryStore.DeleteDevice(ctx, id, adminSub, now, func(res *registry.DeviceDeletion) (*registry.AuditEvent, error) {
		if _, err := audit(res); err != nil {
			return nil, err
		}
		return nil, errors.New("audit write failed")
	})
}

// A delete whose audit event cannot be stored does not happen (500).
func TestAdminDeleteDeviceAuditFailureRollsBack(t *testing.T) {
	f := newAttestFixture(t)
	ctx := context.Background()
	f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: f.mustServerID(t, "sshd-1"), Account: "deploy", SubjectType: "user", Subject: "kien"})
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	sr := decode[api.SignResponse](t, f.mustDo(t, http.StatusOK, "POST", "/v1/ssh/sign", "kien",
		signReq(t, f, device, devID, signer(t).PublicKey(), "sshd-1:deploy")))
	f.srv.Store = failingDeleteAuditStore{f.store}
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusInternalServerError, "DELETE", devicePath(devID), "admin", nil)
	if _, err := f.store.GetDevice(ctx, devID); err != nil {
		t.Fatalf("device deleted without audit: %v", err)
	}
	if _, ok := f.store.Tombstone(devID); ok {
		t.Fatal("tombstone without audit")
	}
	if slices.Contains(f.revoked(t), sr.Serial) {
		t.Fatal("cert revoked by a rolled-back delete")
	}
	if ev := f.lastAudit(t, api.ActionDeviceDelete); ev.Result != "error" || ev.TargetID != devID {
		t.Fatalf("error audit: %+v", ev)
	}
}
