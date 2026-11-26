package server

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
	"github.com/evgcorp/sshtrust/internal/registry"
)

type dirFixture struct {
	*accessFixture
	kc  *kctest.Fake
	log *bytes.Buffer
}

// newDirFixture is newAccessFixture with keycloak.directory against a fake
// Keycloak holding kien, lan (enabled) and ghost (disabled).
func newDirFixture(t *testing.T, limits Limits) *dirFixture {
	t.Helper()
	f := newAccessFixture(t)
	kc := kctest.New()
	t.Cleanup(kc.Close)
	kc.AddUser(kctest.User{Username: "lan", FirstName: "Lan", LastName: "Tran", Email: "lan@evgcorp.net", Enabled: true})
	kc.AddUser(kctest.User{Username: "kien", FirstName: "Kien", LastName: "Nguyen", Email: "kien@evgcorp.net", Enabled: true})
	kc.AddUser(kctest.User{Username: "kienghost", FirstName: "Kien", LastName: "Ghost", Enabled: false})
	kc.AddUser(kctest.User{Username: "ghost", Enabled: false})
	kc.AddUser(kctest.User{Username: "kien Space", FirstName: "Kien", Enabled: true}) // not a valid grant subject
	p := filepath.Join(t.TempDir(), "directory-secret")
	if err := os.WriteFile(p, []byte(kctest.DirectoryKey), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), TokenURL: kc.TokenURL(),
		ClientID: kctest.DirectoryID, ClientSecretFile: p, Audience: "sshtrust-ca", Label: keycloakadmin.LabelDirectory})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	f.srv.Directory = c
	f.srv.Limits = limits
	f.srv.lim = nil // rebuilt from Limits by Handler
	f.srv.Log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.h = f.srv.Handler()
	return &dirFixture{accessFixture: f, kc: kc, log: &buf}
}

func (f *dirFixture) grantCount(t *testing.T) int {
	t.Helper()
	gs, err := f.store.ListGrants(context.Background(), registry.GrantFilter{})
	if err != nil {
		t.Fatal(err)
	}
	return len(gs)
}

func TestFeaturesUserDirectory(t *testing.T) {
	off := newAccessFixture(t)
	if got := decode[api.FeaturesResponse](t, off.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.UserDirectory {
		t.Error("user_directory must be off without keycloak.directory")
	}
	if raw := off.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil).Body.String(); !strings.Contains(raw, `"user_directory":false`) {
		t.Errorf("user_directory must always be present: %s", raw)
	}
	on := newDirFixture(t, Limits{})
	if got := decode[api.FeaturesResponse](t, on.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); !got.UserDirectory || got.NodeClientProvisioning {
		t.Errorf("features = %+v", got)
	}
}

func TestDirectoryUsersSearch(t *testing.T) {
	f := newDirFixture(t, Limits{})
	rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kie", "admin", nil)
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	got := decode[[]api.DirectoryUser](t, rec)
	// Enabled only, valid grant subjects only, sorted by username.
	if len(got) != 1 || got[0] != (api.DirectoryUser{Username: "kien", DisplayName: "Kien Nguyen", Email: "kien@evgcorp.net"}) {
		t.Fatalf("got %+v", got)
	}
	// Name / e-mail prefix also match; result sorted.
	f.kc.AddUser(kctest.User{Username: "an", FirstName: "Tran", Enabled: true})
	got = decode[[]api.DirectoryUser](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=tran", "admin", nil))
	if len(got) != 2 || got[0].Username != "an" || got[1].Username != "lan" {
		t.Fatalf("sorted search: %+v", got)
	}
	// limit is honoured.
	got = decode[[]api.DirectoryUser](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=tran&limit=1", "admin", nil))
	if len(got) != 1 || got[0].Username != "an" {
		t.Fatalf("limit=1: %+v", got)
	}
	// Empty result is [] not null.
	if raw := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=zz", "admin", nil).Body.String(); strings.TrimSpace(raw) != "[]" {
		t.Errorf("empty result = %s", raw)
	}
	before := len(f.kc.UserQueries)
	for _, q := range []string{"", "q=", "q=k", "q=%20k%20", "q=" + strings.Repeat("a", api.DirectoryMaxQueryLen+1),
		"q=ki*", "q=*", "q=%22kien%22", "q=ki%0Aen",
		"q=%25%25", "q=k%25", "q=__", "q=k_en", "q=k%5C", "q=ki%E2%80%8Ben", "q=%E2%80%AEkien", "q=kien&limit=0", "q=kien&limit=21", "q=kien&limit=x"} {
		f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/directory/users?"+q, "admin", nil)
	}
	if len(f.kc.UserQueries) != before {
		t.Error("invalid search reached Keycloak")
	}
	// Keycloak receives at most 2*limit, never more than the API max allows.
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien&limit=20", "admin", nil)
	if q := f.kc.UserQueries[len(f.kc.UserQueries)-1]; !strings.Contains(q, "max=40") {
		t.Errorf("keycloak query = %s", q)
	}
}

func TestDirectoryUsersAccess(t *testing.T) {
	f := newDirFixture(t, Limits{})
	for _, tok := range []string{"kien", "node"} {
		f.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/directory/users?q=kien", tok, nil)
	}
	f.mustDo(t, http.StatusUnauthorized, "GET", "/v1/admin/directory/users?q=kien", "", nil)
	f.mustDo(t, http.StatusUnauthorized, "GET", "/v1/admin/directory/users?q=kien", "forged", nil)
	if len(f.kc.UserQueries) != 0 {
		t.Error("non-admin request reached Keycloak")
	}
	off := newAccessFixture(t)
	e := decode[api.ErrorResponse](t, off.mustDo(t, http.StatusConflict, "GET", "/v1/admin/directory/users?q=kien", "admin", nil))
	if !strings.Contains(e.Error, "keycloak.directory") {
		t.Errorf("409 message %q", e.Error)
	}
	off.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/directory/users?q=kien", "kien", nil)
}

func TestDirectoryUsersKeycloakError(t *testing.T) {
	f := newDirFixture(t, Limits{})
	f.kc.Set(func(k *kctest.Fake) { k.FailUsers = true })
	rec := f.mustDo(t, http.StatusBadGateway, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
	if b := rec.Body.String(); strings.Contains(b, "leaky-detail") || strings.Contains(b, "HTTP 500") {
		t.Errorf("502 body leaks Keycloak details: %s", b)
	}
	for _, s := range []string{"leaky-detail", kctest.DirectoryKey, "fake-directory-token"} {
		if strings.Contains(f.log.String(), s) {
			t.Errorf("log contains %q", s)
		}
	}
	// Token endpoint refusing the directory client (fresh fixture: no
	// cached token): same answer.
	g := newDirFixture(t, Limits{})
	g.kc.Set(func(k *kctest.Fake) { k.FailToken = true })
	g.mustDo(t, http.StatusBadGateway, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
}

func TestDirectoryUsersRateLimited(t *testing.T) {
	f := newDirFixture(t, Limits{DirectorySearchPerMinute: 3})
	for range 3 {
		f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
	}
	rec := f.mustDo(t, http.StatusTooManyRequests, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
	if rec.Header().Get("Retry-After") == "" {
		t.Error("429 without Retry-After")
	}
	if n := len(f.kc.UserQueries); n != 3 {
		t.Errorf("Keycloak saw %d searches, want 3", n)
	}
	// Invalid input does not consume the budget (checked first), and the
	// budget is per admin.
	f.now = f.now.Add(61e9)
	f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/directory/users?q=k", "admin", nil)
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
	// Grant lookups are not rate limited by the search budget.
	sv := f.createServer(t, sshd1)
	for range 2 {
		f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
	}
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
}

func TestGrantUserMustExistInDirectory(t *testing.T) {
	f := newDirFixture(t, Limits{})
	sv := f.createServer(t, sshd1)
	user := func(name string) api.GrantRequest {
		return api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: name}
	}
	g := f.createGrant(t, user("kien"))
	if g.Subject != "kien" {
		t.Fatalf("got %+v", g)
	}
	q := f.kc.UserQueries[len(f.kc.UserQueries)-1]
	if !strings.Contains(q, "username=kien") || !strings.Contains(q, "exact=true") {
		t.Errorf("lookup query = %s", q)
	}
	e := decode[api.ErrorResponse](t, f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", user("kien2")))
	if !strings.Contains(e.Error, "không có trên Keycloak") {
		t.Errorf("unknown user message %q", e.Error)
	}
	e = decode[api.ErrorResponse](t, f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", user("ghost")))
	if !strings.Contains(e.Error, "vô hiệu hóa") {
		t.Errorf("disabled user message %q", e.Error)
	}
	// A prefix of an existing user is not that user.
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", user("kie"))
	// Service accounts never count as users.
	f.kc.AddUser(kctest.User{Username: "service-account-sshtrust-node-dev", Enabled: true})
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", user("service-account-sshtrust-node-dev"))
	if n := f.grantCount(t); n != 1 {
		t.Fatalf("grants = %d, want 1", n)
	}

	// Keycloak failing: fail closed, nothing created, no detail leaked.
	f.kc.Set(func(k *kctest.Fake) { k.FailUsers = true })
	rec := f.mustDo(t, http.StatusBadGateway, "POST", "/v1/admin/grants", "admin", user("lan"))
	if strings.Contains(rec.Body.String(), "leaky-detail") || strings.Contains(f.log.String(), "leaky-detail") {
		t.Errorf("Keycloak body leaked: %s", rec.Body)
	}
	if n := f.grantCount(t); n != 1 {
		t.Fatalf("grant created while Keycloak failed: %d", n)
	}
	// Directory credentials refused (fresh fixture, no cached token).
	g2 := newDirFixture(t, Limits{})
	sv2 := g2.createServer(t, sshd1)
	g2.kc.Set(func(k *kctest.Fake) { k.FailToken = true })
	g2.mustDo(t, http.StatusBadGateway, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv2.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	if n := g2.grantCount(t); n != 0 {
		t.Fatalf("grant created while token endpoint failed: %d", n)
	}

	// Group grants never consult the directory (Keycloak still failing).
	before := len(f.kc.UserQueries)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "group", Subject: "dev-team"})
	if len(f.kc.UserQueries) != before {
		t.Error("group grant queried the directory")
	}
	// Input errors are reported before any Keycloak call.
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin", user("Kien"))
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "root", SubjectType: "user", Subject: "lan"})
	if len(f.kc.UserQueries) != before {
		t.Error("invalid grant reached Keycloak")
	}
	// Deleting a grant does not need Keycloak.
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil)
}

// Without keycloak.directory, user grants keep the old behaviour: any
// username matching the regex is accepted.
func TestGrantUserDirectoryOff(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "nobody-in-keycloak"})
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "Bad Name"})
}

// Seed grants (dev only) are not checked against the directory: the CA must
// start even when Keycloak is down.
func TestSeedIgnoresDirectory(t *testing.T) {
	f := newDirFixture(t, Limits{})
	f.kc.Set(func(k *kctest.Fake) { k.FailUsers = true })
	err := f.srv.ApplySeed(context.Background(), config.Seed{Enabled: true,
		Servers: []config.SeedServer{{Name: "sshd-1", Hostname: "localhost", Env: "dev", Accounts: []string{"deploy"}}},
		Grants:  []config.SeedGrant{{Server: "sshd-1", Account: "deploy", SubjectType: "user", Subject: "not-in-keycloak"}}})
	if err != nil {
		t.Fatal(err)
	}
	if n := f.grantCount(t); n != 1 {
		t.Fatalf("grants = %d", n)
	}
	if len(f.kc.UserQueries) != 0 {
		t.Error("seed queried the directory")
	}
}
