package keycloakadmin_test

import (
	"context"
	"errors"
	"testing"

	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
)

func TestServiceAccountSubject(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	if _, err := c.CreateNodeClient(ctx, "Node-DB1", "srv1"); err != nil {
		t.Fatal(err)
	}
	sub, err := c.ServiceAccountSubject(ctx, "Node-DB1", "srv1")
	if err != nil || sub == "" || sub != kc.ByClientID("Node-DB1").ServiceAccountUserID {
		t.Fatalf("sub %q, %v", sub, err)
	}

	// Only clients SSHTrust created for this very server.
	kc.Add("hand-made", nil)
	for _, tc := range [][2]string{{"hand-made", "srv1"}, {"Node-DB1", "srv2"}, {"absent", "srv1"}} {
		if s, err := c.ServiceAccountSubject(ctx, tc[0], tc[1]); !errors.Is(err, keycloakadmin.ErrNotManaged) || s != "" {
			t.Errorf("%v: %q %v", tc, s, err)
		}
	}
	for _, bad := range [][2]string{{"", "srv1"}, {"Node-DB1", ""}, {"../x", "srv1"}} {
		if _, err := c.ServiceAccountSubject(ctx, bad[0], bad[1]); err == nil {
			t.Errorf("%v accepted", bad)
		}
	}

	// A user that is not the client's service account is never trusted.
	kc.Set(func(f *kctest.Fake) { f.ServiceAccountUsername = "kien" })
	if s, err := c.ServiceAccountSubject(ctx, "Node-DB1", "srv1"); err == nil || s != "" {
		t.Errorf("foreign username accepted: %q", s)
	}
	kc.Set(func(f *kctest.Fake) { f.ServiceAccountUsername = ""; f.FailServiceAccount = true })
	if s, err := c.ServiceAccountSubject(ctx, "Node-DB1", "srv1"); err == nil || s != "" {
		t.Errorf("500 accepted: %q", s)
	}

	// Keycloak's refusal and a missing admin token are auth errors.
	kc.Allow("view-only", kctest.Roles{ViewUsers: true})
	if _, err := c.ServiceAccountSubject(keycloakadmin.WithToken(context.Background(), "view-only"), "Node-DB1", "srv1"); !errors.Is(err, keycloakadmin.ErrForbidden) {
		t.Errorf("view-only: %v", err)
	}
	if _, err := c.ServiceAccountSubject(context.Background(), "Node-DB1", "srv1"); !errors.Is(err, keycloakadmin.ErrNoToken) {
		t.Errorf("no token: %v", err)
	}
}
