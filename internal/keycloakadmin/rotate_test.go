package keycloakadmin_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
)

func TestRotateNodeClientSecretOnlyManaged(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	hand := kc.Add("hand-made", nil)
	other := kc.Add("other-server", map[string]string{keycloakadmin.ManagedAttribute: "srv2"})
	old, err := c.CreateNodeClient(ctx, "mine", "srv1")
	if err != nil {
		t.Fatal(err)
	}
	handSecret, otherSecret := hand.Secret, other.Secret

	for _, client := range []string{"hand-made", "other-server", "absent"} {
		if ok, err := c.IsManagedNodeClient(ctx, client, "srv1"); ok || err != nil {
			t.Errorf("IsManagedNodeClient(%s) = %v, %v; want false, nil", client, ok, err)
		}
		if s, err := c.RotateNodeClientSecret(ctx, client, "srv1"); !errors.Is(err, keycloakadmin.ErrNotManaged) || s != "" {
			t.Errorf("RotateNodeClientSecret(%s) = %q, %v; want ErrNotManaged", client, s, err)
		}
	}
	if kc.RotateCalls != 0 || kc.ByClientID("hand-made").Secret != handSecret || kc.ByClientID("other-server").Secret != otherSecret {
		t.Fatalf("unmanaged client touched: rotate calls %d", kc.RotateCalls)
	}
	// Right client, wrong server: still refused.
	if _, err := c.RotateNodeClientSecret(ctx, "mine", "srv2"); !errors.Is(err, keycloakadmin.ErrNotManaged) {
		t.Errorf("rotate with another server id: %v", err)
	}
	if ok, err := c.IsManagedNodeClient(ctx, "mine", "srv1"); !ok || err != nil {
		t.Fatalf("IsManagedNodeClient(mine) = %v, %v", ok, err)
	}
	s, err := c.RotateNodeClientSecret(ctx, "mine", "srv1")
	if err != nil || s == "" || s == old || s != kc.ByClientID("mine").Secret {
		t.Fatalf("rotate: %q (old %q) %v", s, old, err)
	}
	if kc.RotateCalls != 1 {
		t.Errorf("rotate calls = %d", kc.RotateCalls)
	}
	for _, bad := range [][2]string{{"", "srv1"}, {"mine", ""}, {"../x", "srv1"}} {
		if _, err := c.RotateNodeClientSecret(ctx, bad[0], bad[1]); err == nil {
			t.Errorf("rotate(%q, %q) accepted", bad[0], bad[1])
		}
		if _, err := c.IsManagedNodeClient(ctx, bad[0], bad[1]); err == nil {
			t.Errorf("IsManagedNodeClient(%q, %q) accepted", bad[0], bad[1])
		}
	}
}

func TestRotateNodeClientSecretErrors(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	if _, err := c.CreateNodeClient(ctx, "mine", "srv1"); err != nil {
		t.Fatal(err)
	}
	kc.Set(func(f *kctest.Fake) { f.FailRotate = true })
	if _, err := c.RotateNodeClientSecret(ctx, "mine", "srv1"); err == nil || errors.Is(err, keycloakadmin.ErrNotManaged) {
		t.Errorf("rotate failure: %v", err)
	}
	kc.Set(func(f *kctest.Fake) { f.FailRotate, f.FailFind = false, true })
	if _, err := c.RotateNodeClientSecret(ctx, "mine", "srv1"); err == nil {
		t.Error("lookup failure must be an error")
	}
	if _, err := c.IsManagedNodeClient(ctx, "mine", "srv1"); err == nil {
		t.Error("IsManagedNodeClient: lookup failure must be an error")
	}
	// A non-printable secret from Keycloak is refused and never echoed.
	kc.Set(func(f *kctest.Fake) { f.FailFind, f.RotatedSecret = false, "bad secret\x01value" })
	s, err := c.RotateNodeClientSecret(ctx, "mine", "srv1")
	if err == nil || s != "" || strings.Contains(err.Error(), "secret\x01value") {
		t.Errorf("invalid secret accepted: %q %v", s, err)
	}
}

// ReadNodeClientSecret reads (never rotates) and only managed clients.
func TestReadNodeClientSecretOnlyManaged(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	kc.Add("hand-made", nil)
	kc.Add("other-server", map[string]string{keycloakadmin.ManagedAttribute: "srv2"})
	secret, err := c.CreateNodeClient(ctx, "mine", "srv1")
	if err != nil {
		t.Fatal(err)
	}
	for _, client := range []string{"hand-made", "other-server", "absent"} {
		if s, err := c.ReadNodeClientSecret(ctx, client, "srv1"); !errors.Is(err, keycloakadmin.ErrNotManaged) || s != "" {
			t.Errorf("%s: %q %v", client, s, err)
		}
	}
	reads := kc.SecretCalls
	got, err := c.ReadNodeClientSecret(ctx, "mine", "srv1")
	if err != nil || got != secret || kc.RotateCalls != 0 || kc.SecretCalls != reads+1 || kc.ByClientID("mine").Secret != secret {
		t.Fatalf("read: %q %v, rotations %d", got, err, kc.RotateCalls)
	}
	kc.Set(func(f *kctest.Fake) { f.FailSecret = true })
	if _, err := c.ReadNodeClientSecret(ctx, "mine", "srv1"); err == nil {
		t.Error("read failure must be an error")
	}
}

// R3-03: with the secret-rotation client policy the old secret stays valid
// after a rotation until its "rotated secret" is deleted.
func TestPurgeRotatedSecret(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	kc.Set(func(f *kctest.Fake) { f.SecretRotationPolicy = true })
	kc.Add("hand-made", nil)
	old, err := c.CreateNodeClient(ctx, "mine", "srv1")
	if err != nil {
		t.Fatal(err)
	}
	fresh, err := c.RotateNodeClientSecret(ctx, "mine", "srv1")
	if err != nil || fresh == old {
		t.Fatalf("rotate: %q %v", fresh, err)
	}
	if !kc.SecretValid("mine", old) {
		t.Fatal("fake: the old secret should survive the rotation under the secret-rotation policy")
	}
	if skipped, err := c.PurgeRotatedSecret(ctx, "mine", "srv1"); err != nil || skipped != 0 {
		t.Fatalf("purge: skipped %d, %v", skipped, err)
	}
	if kc.SecretValid("mine", old) || !kc.SecretValid("mine", fresh) {
		t.Fatalf("after purge: old valid=%v new valid=%v", kc.SecretValid("mine", old), kc.SecretValid("mine", fresh))
	}

	// Only managed clients, and the right server.
	before := kc.PurgeCalls
	for _, tc := range [][2]string{{"hand-made", "srv1"}, {"absent", "srv1"}, {"mine", "srv2"}} {
		if _, err := c.PurgeRotatedSecret(ctx, tc[0], tc[1]); !errors.Is(err, keycloakadmin.ErrNotManaged) {
			t.Errorf("PurgeRotatedSecret(%q, %q) = %v, want ErrNotManaged", tc[0], tc[1], err)
		}
	}
	if kc.PurgeCalls != before {
		t.Errorf("an unmanaged client reached the purge endpoint: %d calls", kc.PurgeCalls-before)
	}
	for _, bad := range [][2]string{{"", "srv1"}, {"mine", ""}, {"../x", "srv1"}} {
		if _, err := c.PurgeRotatedSecret(ctx, bad[0], bad[1]); err == nil {
			t.Errorf("PurgeRotatedSecret(%q, %q) accepted", bad[0], bad[1])
		}
	}
}

// No endpoint (404, 405) is not an error; any other failure is, and never
// carries the Keycloak body.
func TestPurgeRotatedSecretStatuses(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	if _, err := c.CreateNodeClient(ctx, "mine", "srv1"); err != nil {
		t.Fatal(err)
	}
	for _, st := range []int{http.StatusNotFound, http.StatusMethodNotAllowed} {
		kc.Set(func(f *kctest.Fake) { f.PurgeStatus = st })
		// Not an error, but the status is reported so the server can audit it (R4-01).
		if skipped, err := c.PurgeRotatedSecret(ctx, "mine", "srv1"); err != nil || skipped != st {
			t.Errorf("status %d: skipped %d, err %v", st, skipped, err)
		}
	}
	for _, st := range []int{http.StatusBadRequest, http.StatusInternalServerError, http.StatusBadGateway} {
		kc.Set(func(f *kctest.Fake) { f.PurgeStatus = st })
		if skipped, err := c.PurgeRotatedSecret(ctx, "mine", "srv1"); err == nil || skipped != 0 || strings.Contains(err.Error(), "no such endpoint") {
			t.Errorf("status %d: %v", st, err)
		}
	}
	kc.Set(func(f *kctest.Fake) { f.PurgeStatus, f.FailPurge = 0, true })
	if _, err := c.PurgeRotatedSecret(ctx, "mine", "srv1"); err == nil {
		t.Error("500 treated as success")
	}
	kc.Set(func(f *kctest.Fake) { f.FailPurge, f.FailFind = false, true })
	if _, err := c.PurgeRotatedSecret(ctx, "mine", "srv1"); err == nil || errors.Is(err, keycloakadmin.ErrNotManaged) {
		t.Errorf("lookup failure: %v", err)
	}
}
