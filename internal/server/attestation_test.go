package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// fakeAttestation returns a fixed verdict for every device.
type fakeAttestation struct {
	ok  bool
	err error
}

func (f fakeAttestation) Verify(context.Context, registry.Platform, ssh.PublicKey, string) (bool, error) {
	return f.ok, f.err
}

// enrollHTTP enrolls a fresh device through POST /v1/devices.
func (f *accessFixture) enrollHTTP(t *testing.T, token, platform, prot string) (ssh.Signer, *httptest.ResponseRecorder) {
	t.Helper()
	device := signer(t)
	ts := f.now.Unix()
	proof, _ := api.Prove(device, api.EnrollMessage(ts, device.PublicKey()))
	rec := do(t, f.h, "POST", "/v1/devices", token, api.EnrollRequest{
		Name: "laptop", Platform: platform, DevicePublicKey: string(ssh.MarshalAuthorizedKey(device.PublicKey())),
		KeyProtection: prot, Attestation: "ZXZpZGVuY2U=", Timestamp: ts, Proof: proof,
	})
	return device, rec
}

func TestEnrollRejectsUnknownKeyProtection(t *testing.T) {
	f := newAccessFixture(t)
	for _, prot := range []string{"", "hsm", "TPM", "secure_enclave ", "software'); DROP TABLE devices;--"} {
		_, rec := f.enrollHTTP(t, "kien", "linux", prot)
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "key_protection") {
			t.Fatalf("key_protection %q: %d %s", prot, rec.Code, rec.Body)
		}
	}
	if ds, _ := f.store.ListDevices(context.Background(), ""); len(ds) != 0 {
		t.Fatalf("rejected enrollments were stored: %d", len(ds))
	}
}

func TestMemoryStoreRejectsUnknownKeyProtection(t *testing.T) {
	s := registry.NewMemoryStore()
	d := &registry.Device{ID: strings.Repeat("a", 32), OwnerSub: "u1", Platform: registry.Linux, KeyProtection: "hsm", Status: registry.StatusActive}
	if err := s.CreateDevice(context.Background(), d); !errors.Is(err, registry.ErrInvalidDevice) {
		t.Fatalf("want ErrInvalidDevice, got %v", err)
	}
	d.KeyProtection, d.Platform = registry.KeyTPM, "beos"
	if err := s.CreateDevice(context.Background(), d); !errors.Is(err, registry.ErrInvalidDevice) {
		t.Fatalf("platform: want ErrInvalidDevice, got %v", err)
	}
}

// signProdAfterEnroll enrolls via HTTP with the given verifier, approves the
// device and asks for the prod principal.
func signProdAfterEnroll(t *testing.T, verifier AttestationVerifier, prot string) (api.DeviceResponse, int, time.Duration) {
	t.Helper()
	f := newAccessFixture(t)
	f.srv.Attestation = verifier
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})

	device, rec := f.enrollHTTP(t, "kien", "macos", prot)
	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	dev := decode[api.DeviceResponse](t, rec)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+dev.ID+"/approve", "admin", nil)

	// Certificates on the device key itself: the only key whose protection
	// the attestation vouches for (M1).
	rec2 := f.signKey(t, "kien", device, dev.ID, device.PublicKey(), []string{"db1:app"})
	var ttl time.Duration
	if rec2.Code == http.StatusOK {
		ttl = decode[api.SignResponse](t, rec2).ValidUntil.Sub(f.now)
	}
	// Non-prod principal: always allowed, TTL shows how the key is treated.
	rec3 := f.signKey(t, "kien", device, dev.ID, device.PublicKey(), []string{"dev-team"})
	if rec3.Code != http.StatusOK {
		t.Fatalf("dev-team: %d %s", rec3.Code, rec3.Body)
	}
	devTTL := decode[api.SignResponse](t, rec3).ValidUntil.Sub(f.now)
	if dev.Attested && prot != "software" {
		if devTTL < 8*time.Hour-time.Minute {
			t.Fatalf("attested device dev-team TTL %v, want default 8h", devTTL)
		}
	} else if devTTL > time.Hour+time.Minute {
		t.Fatalf("unattested device dev-team TTL %v, want software cap 1h", devTTL)
	}
	return dev, rec2.Code, ttl
}

// Without a real verifier (NoAttestation) a client claiming secure_enclave
// must not get prod principals.
func TestEnrollClaimedHardwareWithoutAttestation(t *testing.T) {
	for _, prot := range []string{"secure_enclave", "tpm", "fido2"} {
		dev, code, _ := signProdAfterEnroll(t, NoAttestation{}, prot)
		if dev.Attested || dev.KeyProtection != prot {
			t.Fatalf("%s: device %+v", prot, dev)
		}
		if code != http.StatusForbidden {
			t.Fatalf("%s unattested got prod principal: %d", prot, code)
		}
	}
}

// A device whose attestation the verifier accepts keeps hardware privileges.
func TestEnrollAttestedHardwareGetsProd(t *testing.T) {
	dev, code, ttl := signProdAfterEnroll(t, fakeAttestation{ok: true}, "secure_enclave")
	if !dev.Attested {
		t.Fatalf("device not attested: %+v", dev)
	}
	if code != http.StatusOK {
		t.Fatalf("attested secure_enclave refused prod: %d", code)
	}
	if ttl > time.Hour+time.Minute {
		t.Fatalf("prod TTL %v exceeds sensitive_ttl", ttl)
	}
}

// A verifier that errors must never mark the device attested, even if it
// also returned true (record mode keeps the enrollment).
func TestEnrollAttestationErrorNotAttested(t *testing.T) {
	dev, code, _ := signProdAfterEnroll(t, fakeAttestation{ok: true, err: errors.New("bad chain")}, "tpm")
	if dev.Attested || code != http.StatusForbidden {
		t.Fatalf("attested=%v prod code=%d", dev.Attested, code)
	}
}

// An attested device that declares software stays a software key.
func TestEnrollAttestedSoftwareStaysSoftware(t *testing.T) {
	_, code, _ := signProdAfterEnroll(t, fakeAttestation{ok: true}, "software")
	if code != http.StatusForbidden {
		t.Fatalf("software key got prod principal: %d", code)
	}
}
