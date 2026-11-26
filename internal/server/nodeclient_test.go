package server

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

type provFixture struct {
	*accessFixture
	kc  *kctest.Fake
	log *bytes.Buffer
}

// newProvFixture is newAccessFixture with node client provisioning against
// a fake Keycloak, and the server log captured.
func newProvFixture(t *testing.T) *provFixture {
	t.Helper()
	f := newAccessFixture(t)
	kc := kctest.New()
	t.Cleanup(kc.Close)
	p := filepath.Join(t.TempDir(), "provisioner-secret")
	if err := os.WriteFile(p, []byte(kctest.ProvisionerKey), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := keycloakadmin.New(keycloakadmin.Config{Issuer: kc.Issuer(), TokenURL: kc.TokenURL(),
		ClientID: kctest.ProvisionerID, ClientSecretFile: p, Audience: "sshtrust-ca"})
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	f.srv.NodeClients = c
	f.srv.Log = slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	f.h = f.srv.Handler()
	return &provFixture{accessFixture: f, kc: kc, log: &buf}
}

func provReq(name, client string) api.ServerRequest {
	return api.ServerRequest{Name: name, Hostname: name + ".evg.internal", Env: "dev",
		Accounts: []string{"deploy"}, NodeClient: client, ProvisionNodeClient: true}
}

// assertNoSecret fails if secret appears in the server log or any audit row.
func (f *provFixture) assertNoSecret(t *testing.T, secret string) {
	t.Helper()
	if secret == "" {
		return
	}
	if strings.Contains(f.log.String(), secret) {
		t.Error("node client secret found in server log")
	}
	evs, err := f.store.QueryAudit(context.Background(), registry.AuditFilter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(evs)
	if strings.Contains(string(b), secret) {
		t.Error("node client secret found in audit rows")
	}
	if rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/audit", "admin", nil); strings.Contains(rec.Body.String(), secret) {
		t.Error("node client secret found in GET /v1/admin/audit")
	}
}

func (f *provFixture) serverCount(t *testing.T) int {
	t.Helper()
	svs, err := f.store.ListServers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return len(svs)
}

func TestFeaturesEndpoint(t *testing.T) {
	off := newAccessFixture(t)
	if got := decode[api.FeaturesResponse](t, off.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.NodeClientProvisioning {
		t.Error("feature must be off without provisioner")
	}
	on := newProvFixture(t)
	if got := decode[api.FeaturesResponse](t, on.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); !got.NodeClientProvisioning {
		t.Error("feature must be on with provisioner")
	}
	// public_url: absent while node install is off, the configured value when on.
	if raw := off.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil).Body.String(); strings.Contains(raw, "public_url") {
		t.Errorf("public_url must be omitted when node install is off: %s", raw)
	}
	off.srv.NodeInstall = NodeInstall{PublicURL: "https://ca.evgcorp.net", TokenURL: "https://sso/token", DistDir: t.TempDir()}
	if got := decode[api.FeaturesResponse](t, off.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.PublicURL != "https://ca.evgcorp.net" {
		t.Errorf("public_url = %q, want configured value", got.PublicURL)
	}
	on.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/features", "kien", nil)
	on.mustDo(t, http.StatusUnauthorized, "GET", "/v1/admin/features", "", nil)
	on.mustDo(t, http.StatusUnauthorized, "GET", "/v1/admin/features", "bogus", nil)
}

func TestProvisionNodeClientCreate(t *testing.T) {
	f := newProvFixture(t)
	rec := f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", cc)
	}
	resp := decode[api.ServerCreateResponse](t, rec)
	kc := f.kc.ByClientID("sshtrust-node-db1")
	if kc == nil || resp.NodeClientSecret == "" || resp.NodeClientSecret != kc.Secret {
		t.Fatalf("secret %q, client %+v", resp.NodeClientSecret, kc)
	}
	if kc.Attributes[keycloakadmin.ManagedAttribute] != resp.ID {
		t.Errorf("managed attribute = %v, want server id %s", kc.Attributes, resp.ID)
	}
	// Secret only in the create response: never again via GET/list.
	for _, p := range []string{"/v1/admin/servers", "/v1/admin/servers/" + resp.ID} {
		if body := f.mustDo(t, http.StatusOK, "GET", p, "admin", nil).Body.String(); strings.Contains(body, resp.NodeClientSecret) || strings.Contains(body, "node_client_secret") {
			t.Errorf("GET %s returns the secret: %s", p, body)
		}
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerCreate}, Limit: 100})
	if len(evs) != 1 || evs[0].Detail["provisioned_node_client"] != true {
		t.Errorf("audit = %+v", evs)
	}
	f.assertNoSecret(t, resp.NodeClientSecret)

	// Plain create (no provisioning) is unchanged: no secret, no Keycloak call.
	before := len(f.kc.Clients)
	plain := f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", api.ServerRequest{
		Name: "web1", Hostname: "web1.evg.internal", Env: "dev", NodeClient: "sshtrust-node-web1"})
	if strings.Contains(plain.Body.String(), "node_client_secret") || len(f.kc.Clients) != before {
		t.Errorf("plain create touched Keycloak or returned a secret: %s", plain.Body)
	}
}

func TestProvisionNodeClientRejected(t *testing.T) {
	off := newAccessFixture(t)
	rec := off.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
	if !strings.Contains(rec.Body.String(), "keycloak.provisioner") {
		t.Errorf("message: %s", rec.Body)
	}
	if n := len(mustList(t, off.store)); n != 0 {
		t.Errorf("feature off: %d servers created", n)
	}

	f := newProvFixture(t)
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin", provReq("db1", ""))
	f.mustDo(t, http.StatusForbidden, "POST", "/v1/admin/servers", "kien", provReq("db1", "sshtrust-node-db1"))
	f.mustDo(t, http.StatusUnauthorized, "POST", "/v1/admin/servers", "bogus", provReq("db1", "sshtrust-node-db1"))
	if f.serverCount(t) != 0 || len(f.kc.Clients) != 0 {
		t.Error("rejected requests must not create anything")
	}
	// Duplicate name / node_client: DB check fails first, Keycloak untouched.
	f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "h", Env: "dev", NodeClient: "taken"})
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", provReq("db1", "fresh"))
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", provReq("db2", "taken"))
	if len(f.kc.Clients) != 0 {
		t.Error("Keycloak must not be called when the DB insert fails")
	}
	// PUT never provisions.
	sv := mustList(t, f.store)[0]
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/servers/"+sv.ID, "admin", provReq("db1", "taken"))
}

func mustList(t *testing.T, s *registry.MemoryStore) []*registry.Server {
	t.Helper()
	svs, err := s.ListServers(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	return svs
}

func TestProvisionNodeClientRollback(t *testing.T) {
	for _, tc := range []struct {
		name string
		fail func(*kctest.Fake)
	}{
		{"create fails", func(k *kctest.Fake) { k.FailCreate = true }},
		{"secret fetch fails", func(k *kctest.Fake) { k.FailSecret = true }},
		{"token fails", func(k *kctest.Fake) { k.FailToken = true }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newProvFixture(t)
			f.kc.Set(tc.fail)
			rec := f.mustDo(t, http.StatusBadGateway, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
			if !strings.Contains(rec.Body.String(), "server chưa được tạo") || strings.Contains(rec.Body.String(), "node_client_secret") {
				t.Errorf("body: %s", rec.Body)
			}
			if f.serverCount(t) != 0 {
				t.Error("server row must be rolled back")
			}
			if f.kc.ByClientID("sshtrust-node-db1") != nil {
				t.Error("half-created Keycloak client must be removed")
			}
			evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerCreate}, Limit: 100})
			if len(evs) != 1 || evs[0].Result != registry.ResultError {
				t.Errorf("audit = %+v", evs)
			}
			// The name and node_client are free again.
			f.kc.Set(func(k *kctest.Fake) { k.FailCreate, k.FailSecret, k.FailToken = false, false, false })
			resp := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1")))
			f.assertNoSecret(t, resp.NodeClientSecret)
		})
	}
}

func TestProvisionNodeClientNeverAdopts(t *testing.T) {
	f := newProvFixture(t)
	existing := f.kc.Add("sshtrust-node-db1", nil)
	rec := f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
	if strings.Contains(rec.Body.String(), existing.Secret) {
		t.Fatal("existing client's secret leaked")
	}
	if f.serverCount(t) != 0 {
		t.Error("server row must be rolled back")
	}
	if c := f.kc.ByClientID("sshtrust-node-db1"); c == nil || c.Attributes != nil || f.kc.SecretCalls != 0 {
		t.Error("existing client must stay untouched and its secret unread")
	}
	f.assertNoSecret(t, existing.Secret)
}

func TestDeleteServerRemovesOnlyManagedClient(t *testing.T) {
	f := newProvFixture(t)
	mine := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "node-db1")))
	f.kc.Add("node-hand", nil)
	hand := f.createServer(t, api.ServerRequest{Name: "hand", Hostname: "h", Env: "dev", NodeClient: "node-hand"})
	// A client SSHTrust created for another server, later attached here by hand.
	f.kc.Add("node-other", map[string]string{keycloakadmin.ManagedAttribute: "0123456789abcdef0123456789abcdef"})
	other := f.createServer(t, api.ServerRequest{Name: "other", Hostname: "o", Env: "dev", NodeClient: "node-other"})
	none := f.createServer(t, api.ServerRequest{Name: "none", Hostname: "n", Env: "dev"})

	del := func(id string) api.ServerDeleteResponse {
		return decode[api.ServerDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+id, "admin", nil))
	}
	if r := del(mine.ID); !r.NodeClientRemoved || r.NodeClientNote == "" || f.kc.ByClientID("node-db1") != nil {
		t.Errorf("managed client: %+v", r)
	}
	if r := del(hand.ID); r.NodeClientRemoved || f.kc.ByClientID("node-hand") == nil {
		t.Errorf("hand-made client must stay: %+v", r)
	}
	if r := del(other.ID); r.NodeClientRemoved || f.kc.ByClientID("node-other") == nil {
		t.Errorf("client managed for another server must stay: %+v", r)
	}
	if r := del(none.ID); r.NodeClientRemoved || r.NodeClientNote != "" {
		t.Errorf("no node_client: %+v", r)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerDelete}, Limit: 100})
	trues := 0
	for _, e := range evs {
		if e.Detail["node_client_removed"] == true {
			trues++
		}
	}
	if len(evs) != 4 || trues != 1 {
		t.Errorf("audit: %d events, %d with node_client_removed=true; want 4, 1", len(evs), trues)
	}
	f.assertNoSecret(t, mine.NodeClientSecret)
}

func TestDeleteServerKeycloakBestEffort(t *testing.T) {
	f := newProvFixture(t)
	sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "node-db1")))
	f.kc.Set(func(k *kctest.Fake) { k.FailDelete = true })
	r := decode[api.ServerDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+sv.ID, "admin", nil))
	if r.NodeClientRemoved || r.NodeClientNote == "" {
		t.Errorf("resp = %+v", r)
	}
	if f.serverCount(t) != 0 {
		t.Error("server deletion must stand when Keycloak fails")
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerDelete}, Limit: 100})
	if len(evs) != 1 || evs[0].Result != registry.ResultOK || evs[0].Detail["node_client_removed"] != false {
		t.Errorf("audit = %+v", evs)
	}
	f.assertNoSecret(t, sv.NodeClientSecret)
}

func TestDeleteServerFeatureOffNeverTouchesKeycloak(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	r := decode[api.ServerDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+sv.ID, "admin", nil))
	if r.NodeClientRemoved || r.NodeClientNote != "" {
		t.Errorf("resp = %+v", r)
	}
}

func TestProvisionRefusesClientTrustedByUnpinnedHostRule(t *testing.T) {
	f := newProvFixture(t)
	// Fixture rule for sshtrust-node-dev pins a subject; add an unpinned one.
	f.srv.Policy.Hosts = append(f.srv.Policy.Hosts, policy.HostRule{Client: "sshtrust-node-wild", Hostnames: []string{"*.prod.evg.internal"}})
	for _, name := range []string{"sshtrust-node-wild", "SSHTrust-Node-Wild"} {
		rec := f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin", provReq("db1", name))
		if !strings.Contains(rec.Body.String(), "policy.hosts") {
			t.Errorf("%s: %s", name, rec.Body)
		}
	}
	if f.serverCount(t) != 0 || len(f.kc.Clients) != 0 {
		t.Error("refused request must not create anything")
	}
	// Pinned rule: the new client's service account has another sub, so safe.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-dev"))
	// Plain (non-provisioned) servers may still reference any client.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", api.ServerRequest{Name: "web", Hostname: "w", Env: "dev", NodeClient: "sshtrust-node-wild"})
}

func TestProvisionConcurrentServerDelete(t *testing.T) {
	f := newProvFixture(t)
	f.kc.Set(func(k *kctest.Fake) {
		k.OnCreate = func(string) {
			// DELETE /v1/admin/servers/{id} committed while Keycloak was creating the client.
			for _, sv := range mustList(t, f.store) {
				if _, _, err := f.store.DeleteServer(context.Background(), sv.ID, f.now); err != nil {
					t.Error(err)
				}
			}
		}
	})
	rec := f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", provReq("db1", "node-db1"))
	if strings.Contains(rec.Body.String(), "node_client_secret") {
		t.Errorf("body: %s", rec.Body)
	}
	if f.kc.ByClientID("node-db1") != nil || f.serverCount(t) != 0 {
		t.Error("client must be removed when its server vanished")
	}
}

func TestProvisionOrphanedClientAudited(t *testing.T) {
	f := newProvFixture(t)
	f.kc.Set(func(k *kctest.Fake) { k.FailAfterCreate, k.FailDelete = true, true })
	rec := f.mustDo(t, http.StatusBadGateway, "POST", "/v1/admin/servers", "admin", provReq("db1", "node-db1"))
	if !strings.Contains(rec.Body.String(), "sót lại") {
		t.Errorf("body: %s", rec.Body)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerCreate}, Limit: 10})
	if len(evs) != 1 || evs[0].Detail["orphaned_client"] != true || evs[0].Result != registry.ResultError {
		t.Errorf("audit = %+v", evs)
	}
	if f.serverCount(t) != 0 {
		t.Error("server must be rolled back")
	}
	f.assertNoSecret(t, f.kc.ByClientID("node-db1").Secret)
}

func TestUpdateNodeClientRemovesOnlyManagedOldClient(t *testing.T) {
	f := newProvFixture(t)
	put := func(id string, req api.ServerRequest) api.ServerUpdateResponse {
		return decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+id, "admin", req))
	}
	mine := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "node-db1")))
	req := provReq("db1", "node-db1")
	req.ProvisionNodeClient = false
	// Same node_client: Keycloak untouched.
	if r := put(mine.ID, req); r.OldNodeClientRemoved || r.OldNodeClientNote != "" || f.kc.ByClientID("node-db1") == nil {
		t.Errorf("unchanged node_client: %+v", r)
	}
	// Changed: the managed old client goes; the new name is not created.
	req.NodeClient = "node-db1-new"
	if r := put(mine.ID, req); !r.OldNodeClientRemoved || f.kc.ByClientID("node-db1") != nil || f.kc.ByClientID("node-db1-new") != nil {
		t.Errorf("changed node_client: %+v", r)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionServerUpdate}, Limit: 10})
	if len(evs) != 2 || evs[0].Detail["old_node_client_removed"] != true {
		t.Errorf("audit = %+v", evs)
	}
	// Hand-made client: cleared node_client never deletes it.
	f.kc.Add("hand", nil)
	hand := f.createServer(t, api.ServerRequest{Name: "hand", Hostname: "h", Env: "dev", NodeClient: "hand"})
	if r := put(hand.ID, api.ServerRequest{Name: "hand", Hostname: "h", Env: "dev"}); r.OldNodeClientRemoved || r.OldNodeClientNote == "" || f.kc.ByClientID("hand") == nil {
		t.Errorf("hand-made client: %+v", r)
	}
	// Keycloak failing: the update stands.
	f.kc.Set(func(k *kctest.Fake) { k.FailFind = true })
	req.NodeClient = "node-db1-newer"
	if r := put(mine.ID, req); r.OldNodeClientRemoved || r.Server.NodeClient != "node-db1-newer" {
		t.Errorf("best-effort: %+v", r)
	}
	f.assertNoSecret(t, mine.NodeClientSecret)
}

func TestServiceAccountTokensRefusedOnUserAndAdminEndpoints(t *testing.T) {
	f := newProvFixture(t)
	f.srv.Tokens.(fakeTokens)["sa-admin"] = &authn.Identity{Subject: "sa9", PreferredUsername: "service-account-sshtrust-admin",
		AuthorizedParty: "sshtrust-admin", Groups: []string{"/sshtrust/admins"}}
	sv := f.createServer(t, sshd1)
	devID := "0123456789abcdef0123456789abcdef"
	routes := []struct{ method, path string }{
		{"POST", "/v1/devices"}, {"GET", "/v1/devices"}, {"POST", "/v1/devices/" + devID + "/revoke"},
		{"POST", "/v1/ssh/sign"}, {"GET", "/v1/servers"}, {"GET", "/v1/audit/me"},
		{"POST", "/v1/admin/devices/" + devID + "/approve"}, {"POST", "/v1/admin/users/u1/revoke"},
		{"GET", "/v1/admin/devices"}, {"GET", "/v1/admin/users"}, {"GET", "/v1/admin/users/kien/access"},
		{"GET", "/v1/admin/features"}, {"GET", "/v1/admin/servers"}, {"POST", "/v1/admin/servers"},
		{"GET", "/v1/admin/servers/" + sv.ID}, {"PUT", "/v1/admin/servers/" + sv.ID}, {"DELETE", "/v1/admin/servers/" + sv.ID},
		{"GET", "/v1/admin/grants"}, {"POST", "/v1/admin/grants"}, {"DELETE", "/v1/admin/grants/" + devID},
		{"GET", "/v1/admin/audit"}, {"GET", "/v1/admin/certs"},
	}
	for _, tok := range []string{"node", "sa-admin"} {
		for _, rt := range routes {
			rec := do(t, f.h, rt.method, rt.path, tok, provReq("x", "y"))
			if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "service account") {
				t.Errorf("%s %s as %s: %d %s", rt.method, rt.path, tok, rec.Code, rec.Body)
			}
		}
	}
	if f.serverCount(t) != 1 || len(f.kc.Clients) != 0 {
		t.Error("service-account requests must change nothing")
	}
	// Node endpoints keep accepting the node's service account.
	f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "node", nil)
	// Humans are unaffected.
	f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "kien", nil)
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers", "admin", nil)
}
