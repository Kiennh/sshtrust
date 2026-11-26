package keycloakadmin_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
)

func TestAdminBaseURL(t *testing.T) {
	ok := map[string]string{
		"https://sso.example.test/realms/corp":       "https://sso.example.test/admin/realms/corp",
		"https://sso.example.test/realms/corp/":      "https://sso.example.test/admin/realms/corp",
		"https://sso.example.test/auth/realms/corp":  "https://sso.example.test/auth/admin/realms/corp",
		"https://sso.example.test:8443/realms/a-b.c": "https://sso.example.test:8443/admin/realms/a-b.c",
		"http://localhost:8080/realms/dev":           "http://localhost:8080/admin/realms/dev",
		"http://127.0.0.1:8080/realms/dev":           "http://127.0.0.1:8080/admin/realms/dev",
	}
	for in, want := range ok {
		got, err := keycloakadmin.AdminBaseURL(in)
		if err != nil || got != want {
			t.Errorf("AdminBaseURL(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, in := range []string{
		"", "sso.example.test/realms/corp", "http://keycloak:8080/realms/dev", "ftp://sso/realms/x",
		"https://user:pw@sso.example.test/realms/corp", "https://sso.example.test/realms/corp?x=1",
		"https://sso.example.test/realms/corp#f", "https://sso.example.test/", "https://sso.example.test/realms/",
		"https://sso.example.test/realms/corp/extra",
	} {
		if got, err := keycloakadmin.AdminBaseURL(in); err == nil {
			t.Errorf("AdminBaseURL(%q) = %q, want error", in, got)
		}
	}
}

func newClient(t *testing.T, kc *kctest.Fake, secret string) *keycloakadmin.Client {
	t.Helper()
	p := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(p, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := keycloakadmin.New(keycloakadmin.Config{
		Issuer: kc.Issuer(), TokenURL: kc.TokenURL(), ClientID: kctest.ProvisionerID,
		ClientSecretFile: p, Audience: "sshtrust-ca",
	})
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCreateNodeClientSettings(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, kctest.ProvisionerKey)
	secret, err := c.CreateNodeClient(context.Background(), "sshtrust-node-db1", "srv1")
	if err != nil {
		t.Fatal(err)
	}
	got := kc.ByClientID("sshtrust-node-db1")
	if got == nil || got.Secret != secret || secret == "" {
		t.Fatalf("client %+v, secret %q", got, secret)
	}
	if !got.Enabled || got.PublicClient || !got.ServiceAccountsEnabled || got.StandardFlowEnabled ||
		got.ImplicitFlowEnabled || got.DirectAccessGrantsEnabled || got.Protocol != "openid-connect" {
		t.Errorf("unsafe client settings: %+v", got)
	}
	if got.Attributes[keycloakadmin.ManagedAttribute] != "srv1" {
		t.Errorf("attributes = %v", got.Attributes)
	}
	if len(got.ProtocolMappers) != 1 || got.ProtocolMappers[0].ProtocolMapper != "oidc-audience-mapper" ||
		got.ProtocolMappers[0].Config["included.client.audience"] != "sshtrust-ca" ||
		got.ProtocolMappers[0].Config["access.token.claim"] != "true" {
		t.Errorf("mappers = %+v", got.ProtocolMappers)
	}
	// Token is cached across calls.
	if _, err := c.CreateNodeClient(context.Background(), "sshtrust-node-db2", "srv2"); err != nil {
		t.Fatal(err)
	}
	if kc.TokenCalls != 1 {
		t.Errorf("token fetched %d times, want 1", kc.TokenCalls)
	}
}

func TestCreateNodeClientNeverAdopts(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	existing := kc.Add("sshtrust-node-db1", nil)
	c := newClient(t, kc, kctest.ProvisionerKey)
	_, err := c.CreateNodeClient(context.Background(), "sshtrust-node-db1", "srv1")
	if !errors.Is(err, keycloakadmin.ErrClientExists) {
		t.Fatalf("err = %v, want ErrClientExists", err)
	}
	if kc.SecretCalls != 0 || len(kc.Clients) != 1 || kc.Clients[existing.ID].Attributes != nil {
		t.Error("existing client must not be read or changed")
	}
}

func TestCreateNodeClientSecretFailureDeletesNewClient(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	kc.Set(func(f *kctest.Fake) { f.FailSecret = true })
	c := newClient(t, kc, kctest.ProvisionerKey)
	if _, err := c.CreateNodeClient(context.Background(), "sshtrust-node-db1", "srv1"); err == nil {
		t.Fatal("want error")
	}
	if kc.ByClientID("sshtrust-node-db1") != nil {
		t.Error("half-created client must be deleted")
	}
}

func TestErrorsNeverContainSecrets(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, "wrong-provisioner-secret")
	_, err := c.CreateNodeClient(context.Background(), "sshtrust-node-db1", "srv1")
	if err == nil {
		t.Fatal("want error with wrong provisioner secret")
	}
	if strings.Contains(err.Error(), "wrong-provisioner-secret") || strings.Contains(err.Error(), "unauthorized_client") {
		t.Errorf("error leaks secret or response body: %v", err)
	}
	// Missing / empty secret file.
	bad, _ := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), TokenURL: kc.TokenURL(),
		ClientID: kctest.ProvisionerID, ClientSecretFile: filepath.Join(t.TempDir(), "nope"), Audience: "sshtrust-ca"})
	if _, err := bad.CreateNodeClient(context.Background(), "x", "srv1"); err == nil {
		t.Error("missing secret file: want error")
	}
	empty := newClient(t, kc, "  ")
	if _, err := empty.CreateNodeClient(context.Background(), "x", "srv1"); err == nil {
		t.Error("empty secret file: want error")
	}
}

func TestSecretFileReadOnEveryTokenFetch(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	p := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(p, []byte("old"), 0o600)
	c, _ := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), TokenURL: kc.TokenURL(),
		ClientID: kctest.ProvisionerID, ClientSecretFile: p, Audience: "sshtrust-ca"})
	if _, err := c.CreateNodeClient(context.Background(), "a", "srv1"); err == nil {
		t.Fatal("old secret must fail")
	}
	os.WriteFile(p, []byte(kctest.ProvisionerKey), 0o600)
	if _, err := c.CreateNodeClient(context.Background(), "a", "srv1"); err != nil {
		t.Fatalf("rotated secret: %v", err)
	}
}

func TestDeleteNodeClientOnlyManaged(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, kctest.ProvisionerKey)
	ctx := context.Background()
	kc.Add("hand-made", nil)
	kc.Add("other-server", map[string]string{keycloakadmin.ManagedAttribute: "srv2"})
	if _, err := c.CreateNodeClient(ctx, "mine", "srv1"); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		client string
		want   keycloakadmin.DeleteOutcome
	}{
		{"hand-made", keycloakadmin.NotManaged},
		{"other-server", keycloakadmin.NotManaged},
		{"absent", keycloakadmin.NotFound},
		{"mine", keycloakadmin.Removed},
	} {
		got, err := c.DeleteNodeClient(ctx, tc.client, "srv1")
		if err != nil || got != tc.want {
			t.Errorf("DeleteNodeClient(%s) = %v, %v; want %v", tc.client, got, err, tc.want)
		}
	}
	if kc.ByClientID("hand-made") == nil || kc.ByClientID("other-server") == nil || kc.ByClientID("mine") != nil {
		t.Errorf("deleted = %v", kc.Deleted)
	}
	kc.Set(func(f *kctest.Fake) { f.FailFind = true })
	if _, err := c.DeleteNodeClient(ctx, "other-server", "srv2"); err == nil {
		t.Error("lookup failure must be an error")
	}
}

func TestNewRejectsInsecureURLs(t *testing.T) {
	for _, cfg := range []keycloakadmin.Config{
		{Issuer: "http://keycloak:8080/realms/dev", TokenURL: "http://keycloak:8080/realms/dev/protocol/openid-connect/token"},
		{Issuer: "https://sso/realms/dev", TokenURL: "http://sso/realms/dev/protocol/openid-connect/token"},
	} {
		cfg.ClientID, cfg.ClientSecretFile, cfg.Audience = "p", "/s", "sshtrust-ca"
		if _, err := keycloakadmin.New(cfg); err == nil {
			t.Errorf("New(%+v): want error", cfg)
		}
	}
}

func TestCreateCleansUpAfterServerError(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, kctest.ProvisionerKey)
	kc.Set(func(f *kctest.Fake) { f.FailAfterCreate = true })
	_, err := c.CreateNodeClient(context.Background(), "n1", "srv1")
	if err == nil || errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v, want plain error", err)
	}
	if kc.ByClientID("n1") != nil {
		t.Error("client committed before the 5xx must be removed")
	}
	// Cleanup failing too: reported as orphaned.
	kc.Set(func(f *kctest.Fake) { f.FailDelete = true })
	if _, err := c.CreateNodeClient(context.Background(), "n2", "srv2"); !errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v, want ErrOrphanedClient", err)
	}
}

func TestCreateWithoutLocation(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, kctest.ProvisionerKey)
	kc.Set(func(f *kctest.Fake) { f.NoLocation = true })
	if s, err := c.CreateNodeClient(context.Background(), "n1", "srv1"); err != nil || s == "" {
		t.Fatalf("lookup fallback: %q, %v", s, err)
	}
	// UUID unresolvable and cleanup impossible (lookup fails): orphaned.
	kc.Set(func(f *kctest.Fake) { f.FailFind = true })
	if _, err := c.CreateNodeClient(context.Background(), "n2", "srv2"); !errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v, want ErrOrphanedClient", err)
	}
}

func TestCreateCleansUpAfterTimeout(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	p := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(p, []byte(kctest.ProvisionerKey), 0o600)
	c, err := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), TokenURL: kc.TokenURL(),
		ClientID: kctest.ProvisionerID, ClientSecretFile: p, Audience: "sshtrust-ca",
		HTTPClient: &http.Client{Timeout: 500 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	slept := false
	kc.Set(func(f *kctest.Fake) {
		f.OnCreate = func(string) {
			if !slept {
				slept = true
				time.Sleep(700 * time.Millisecond) // client committed, response lost
			}
		}
	})
	if _, err := c.CreateNodeClient(context.Background(), "n1", "srv1"); err == nil || errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v", err)
	}
	if kc.ByClientID("n1") != nil {
		t.Error("client created before the timeout must be removed")
	}
}

func TestCheckSecretFile(t *testing.T) {
	dir := t.TempDir()
	strict := filepath.Join(dir, "strict")
	loose := filepath.Join(dir, "loose")
	os.WriteFile(strict, []byte("s"), 0o600)
	os.WriteFile(loose, []byte("s"), 0o644)
	os.Chmod(loose, 0o644)
	link := filepath.Join(dir, "link")
	os.Symlink(strict, link)
	for path, wantWarn := range map[string]bool{strict: false, loose: true, link: false} {
		warn, err := keycloakadmin.CheckSecretFile(path)
		if err != nil || (warn != "") != wantWarn {
			t.Errorf("%s: warn=%q err=%v", path, warn, err)
		}
	}
	for _, bad := range []string{dir, filepath.Join(dir, "missing")} {
		if _, err := keycloakadmin.CheckSecretFile(bad); err == nil {
			t.Errorf("%s: want error", bad)
		}
	}
	// Loose permissions warn on every read but still work (dev bind mounts).
	kc := kctest.New()
	defer kc.Close()
	os.WriteFile(loose, []byte(kctest.ProvisionerKey), 0o644)
	var logs bytes.Buffer
	c, _ := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), TokenURL: kc.TokenURL(),
		ClientID: kctest.ProvisionerID, ClientSecretFile: loose, Audience: "sshtrust-ca",
		Log: slog.New(slog.NewTextHandler(&logs, nil))})
	if _, err := c.CreateNodeClient(context.Background(), "n1", "srv1"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(logs.String(), "group/others") || strings.Contains(logs.String(), kctest.ProvisionerKey) {
		t.Errorf("log: %s", logs.String())
	}
}
