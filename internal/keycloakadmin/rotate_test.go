package keycloakadmin_test

import (
	"errors"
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
