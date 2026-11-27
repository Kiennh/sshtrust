package keycloakadmin_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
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

// adminTok is the token the fake Keycloak accepts with every role.
const adminTok = "eyJhbGciOiJSUzI1NiJ9.admin-token-value.sig"

func newClient(t *testing.T, kc *kctest.Fake, log *bytes.Buffer) *keycloakadmin.Client {
	t.Helper()
	cfg := keycloakadmin.Config{Issuer: kc.Issuer(), Audience: "sshtrust-ca"}
	if log != nil {
		cfg.Log = slog.New(slog.NewTextHandler(log, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	c, err := keycloakadmin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	kc.Allow(adminTok, kctest.AllRoles)
	return c
}

// adminCtx carries the admin token, as the CA server does for admin requests.
func adminCtx() context.Context { return keycloakadmin.WithToken(context.Background(), adminTok) }

func TestCreateNodeClientSettings(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	secret, err := c.CreateNodeClient(adminCtx(), "sshtrust-node-db1", "srv1")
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
}

// Every request carries exactly the admin token of the context: no other
// credential exists, and two admins never share one.
func TestAdminTokenForwarded(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	kc.Allow("other-admin-token", kctest.AllRoles)
	if _, err := c.CreateNodeClient(adminCtx(), "n1", "srv1"); err != nil {
		t.Fatal(err)
	}
	other := keycloakadmin.WithToken(context.Background(), "other-admin-token")
	if _, err := c.DeleteNodeClient(other, "n1", "srv1"); err != nil {
		t.Fatal(err)
	}
	seen := kc.SeenTokens()
	if len(seen) < 4 {
		t.Fatalf("seen = %v", seen)
	}
	for i, tok := range seen {
		want := adminTok
		if i >= len(seen)-2 { // find + delete of the second admin
			want = "other-admin-token"
		}
		if tok != want {
			t.Errorf("request %d sent token %q, want %q", i, tok, want)
		}
	}
	if !keycloakadmin.HasToken(adminCtx()) || keycloakadmin.HasToken(context.Background()) ||
		keycloakadmin.HasToken(keycloakadmin.WithToken(context.Background(), "a b")) ||
		keycloakadmin.HasToken(keycloakadmin.WithToken(context.Background(), "a\r\nX-Evil: 1")) {
		t.Error("HasToken")
	}
	// The token never shows when a context is printed.
	if s := fmt.Sprintf("%v %+v %#v", adminCtx(), adminCtx(), adminCtx()); strings.Contains(s, "admin-token-value") {
		t.Errorf("context print leaks the token: %s", s)
	}
}

func TestMissingTokenSendsNothing(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	kc.Add("mine", map[string]string{keycloakadmin.ManagedAttribute: "srv1"})
	for _, ctx := range []context.Context{context.Background(), keycloakadmin.WithToken(context.Background(), "")} {
		_, err1 := c.CreateNodeClient(ctx, "n1", "srv1")
		_, err2 := c.DeleteNodeClient(ctx, "mine", "srv1")
		_, err3 := c.RotateNodeClientSecret(ctx, "mine", "srv1")
		_, err4 := c.IsManagedNodeClient(ctx, "mine", "srv1")
		_, err5 := c.SearchUsers(ctx, "kien", 5)
		_, _, err6 := c.LookupUser(ctx, "kien")
		for i, err := range []error{err1, err2, err3, err4, err5, err6} {
			if !errors.Is(err, keycloakadmin.ErrNoToken) {
				t.Errorf("call %d: err = %v, want ErrNoToken", i+1, err)
			}
		}
	}
	if n := kc.Requests(); n != 0 {
		t.Fatalf("%d requests sent without a token", n)
	}
}

func TestKeycloak401And403(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	var logs bytes.Buffer
	c := newClient(t, kc, &logs)
	kc.Allow("view-only", kctest.Roles{ViewUsers: true})
	kc.Allow("clients-only", kctest.Roles{ManageClients: true})
	kc.Add("mine", map[string]string{keycloakadmin.ManagedAttribute: "srv1"})
	ctx := func(tok string) context.Context { return keycloakadmin.WithToken(context.Background(), tok) }

	// 403: the admin lacks the role; nothing created, no cleanup attempted.
	before := kc.Requests()
	_, err := c.CreateNodeClient(ctx("view-only"), "n1", "srv1")
	if !errors.Is(err, keycloakadmin.ErrForbidden) || errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("create as view-only: %v", err)
	}
	if kc.Requests()-before != 1 || kc.ByClientID("n1") != nil {
		t.Errorf("a 403 on create must not trigger cleanup calls (%d requests)", kc.Requests()-before)
	}
	for name, err := range map[string]error{
		"delete": func() error { _, e := c.DeleteNodeClient(ctx("view-only"), "mine", "srv1"); return e }(),
		"rotate": func() error { _, e := c.RotateNodeClientSecret(ctx("view-only"), "mine", "srv1"); return e }(),
		"check":  func() error { _, e := c.IsManagedNodeClient(ctx("view-only"), "mine", "srv1"); return e }(),
		"search": func() error { _, e := c.SearchUsers(ctx("clients-only"), "kien", 5); return e }(),
		"lookup": func() error { _, _, e := c.LookupUser(ctx("clients-only"), "kien"); return e }(),
	} {
		if !errors.Is(err, keycloakadmin.ErrForbidden) || !keycloakadmin.IsAuthError(err) {
			t.Errorf("%s: err = %v, want ErrForbidden", name, err)
		}
	}
	// 401: token not accepted (unknown, or revoked session); never retried.
	before = kc.Requests()
	if _, err := c.CreateNodeClient(ctx("unknown-token-value"), "n1", "srv1"); !errors.Is(err, keycloakadmin.ErrUnauthorized) {
		t.Fatalf("create with unknown token: %v", err)
	}
	if kc.Requests()-before != 1 {
		t.Errorf("401 retried or cleaned up: %d requests", kc.Requests()-before)
	}
	kc.Set(func(f *kctest.Fake) { f.Reject401 = true })
	if _, err := c.SearchUsers(adminCtx(), "kien", 5); !errors.Is(err, keycloakadmin.ErrUnauthorized) {
		t.Fatalf("search with revoked token: %v", err)
	}
	if kc.ByClientID("mine") == nil {
		t.Error("managed client removed by a refused call")
	}
	// Neither the token nor the response body ever appears in errors or logs.
	for _, e := range []error{err, keycloakadmin.ErrForbidden, keycloakadmin.ErrUnauthorized} {
		if strings.Contains(e.Error(), "leaky-detail") || strings.Contains(e.Error(), "token-value") {
			t.Errorf("error leaks: %v", e)
		}
	}
	if strings.Contains(logs.String(), "token-value") || strings.Contains(logs.String(), "leaky-detail") ||
		strings.Contains(logs.String(), "view-only") {
		t.Errorf("log leaks: %s", logs.String())
	}
}

func TestCreateNodeClientNeverAdopts(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	existing := kc.Add("sshtrust-node-db1", nil)
	c := newClient(t, kc, nil)
	_, err := c.CreateNodeClient(adminCtx(), "sshtrust-node-db1", "srv1")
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
	c := newClient(t, kc, nil)
	if _, err := c.CreateNodeClient(adminCtx(), "sshtrust-node-db1", "srv1"); err == nil {
		t.Fatal("want error")
	}
	if kc.ByClientID("sshtrust-node-db1") != nil {
		t.Error("half-created client must be deleted")
	}
}

func TestDeleteNodeClientOnlyManaged(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	ctx := adminCtx()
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
		{Issuer: "http://keycloak:8080/realms/dev", Audience: "sshtrust-ca"},
		{Issuer: "https://sso/realms/dev"}, // no audience
		{Issuer: "https://sso/", Audience: "sshtrust-ca"},
	} {
		if _, err := keycloakadmin.New(cfg); err == nil {
			t.Errorf("New(%+v): want error", cfg)
		}
	}
}

func TestCreateCleansUpAfterServerError(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	kc.Set(func(f *kctest.Fake) { f.FailAfterCreate = true })
	_, err := c.CreateNodeClient(adminCtx(), "n1", "srv1")
	if err == nil || errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v, want plain error", err)
	}
	if kc.ByClientID("n1") != nil {
		t.Error("client committed before the 5xx must be removed")
	}
	// Cleanup failing too: reported as orphaned.
	kc.Set(func(f *kctest.Fake) { f.FailDelete = true })
	if _, err := c.CreateNodeClient(adminCtx(), "n2", "srv2"); !errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v, want ErrOrphanedClient", err)
	}
}

func TestCreateWithoutLocation(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	kc.Set(func(f *kctest.Fake) { f.NoLocation = true })
	if s, err := c.CreateNodeClient(adminCtx(), "n1", "srv1"); err != nil || s == "" {
		t.Fatalf("lookup fallback: %q, %v", s, err)
	}
	// UUID unresolvable and cleanup impossible (lookup fails): orphaned.
	kc.Set(func(f *kctest.Fake) { f.FailFind = true })
	if _, err := c.CreateNodeClient(adminCtx(), "n2", "srv2"); !errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v, want ErrOrphanedClient", err)
	}
}

func TestCreateCleansUpAfterTimeout(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c, err := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), Audience: "sshtrust-ca",
		HTTPClient: &http.Client{Timeout: 500 * time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	kc.Allow(adminTok, kctest.AllRoles)
	slept := false
	kc.Set(func(f *kctest.Fake) {
		f.OnCreate = func(string) {
			if !slept {
				slept = true
				time.Sleep(700 * time.Millisecond) // client committed, response lost
			}
		}
	})
	if _, err := c.CreateNodeClient(adminCtx(), "n1", "srv1"); err == nil || errors.Is(err, keycloakadmin.ErrOrphanedClient) {
		t.Fatalf("err = %v", err)
	}
	if kc.ByClientID("n1") != nil {
		t.Error("client created before the timeout must be removed")
	}
}
