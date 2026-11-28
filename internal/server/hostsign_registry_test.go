package server

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Host certificates from the server registry (policy.host_allow): the node
// of a server obtains a certificate for exactly that server's hostname, with
// no policy.hosts entry and no CA restart.

func newHostRegFixture(t *testing.T) *provFixture {
	t.Helper()
	f := newProvFixture(t)
	f.srv.Policy.HostAllow = []string{"*.evg.internal", "ads3"}
	f.srv.Limits = Limits{HostSignPerMinute: -1}
	f.srv.lim = nil
	f.h = f.srv.Handler()
	return f
}

// nodeToken registers a client-credentials token of client with sub.
func (f *provFixture) nodeToken(tok, client, sub string) {
	f.srv.Tokens.(fakeTokens)[tok] = &authn.Identity{Subject: sub,
		PreferredUsername: "service-account-" + strings.ToLower(client), AuthorizedParty: client}
}

func (f *provFixture) hostSign(t *testing.T, want int, tok string, hostnames ...string) *ssh.Certificate {
	t.Helper()
	rec := f.mustDo(t, want, "POST", "/v1/hosts/sign", tok, hostReq(t, signer(t), hostnames, f.now.Unix()))
	if want != http.StatusOK {
		return nil
	}
	resp := decode[api.HostSignResponse](t, rec)
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(resp.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	return pk.(*ssh.Certificate)
}

// lastAudit returns the most recent event with action.
func (f *provFixture) lastAudit(t *testing.T, action string) registry.AuditEvent {
	t.Helper()
	evs, err := f.store.QueryAudit(context.Background(), registry.AuditFilter{Limit: 1000})
	if err != nil {
		t.Fatal(err)
	}
	var out *registry.AuditEvent
	for i := range evs {
		if evs[i].Action == action && (out == nil || evs[i].ID > out.ID) {
			out = evs[i]
		}
	}
	if out == nil {
		t.Fatalf("no %s event", action)
	}
	return *out
}

func TestHostSignFromRegistry(t *testing.T) {
	f := newHostRegFixture(t)
	// db1: client created by the CA, service-account sub pinned.
	db1 := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq("db1", "sshtrust-node-db1")))
	if !db1.NodeClientPinned {
		t.Fatal("provisioned client must be pinned")
	}
	pinned := f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID
	if sv, _ := f.store.GetServer(context.Background(), db1.ID); sv.NodeClientSub != pinned || pinned == "" {
		t.Fatalf("stored sub %q, keycloak %q", sv.NodeClientSub, pinned)
	}
	// db2: existing client attached by hand, nothing pinned.
	db2 := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db2", Hostname: "DB2.evg.internal.", Env: "prod", Accounts: []string{"app"}, NodeClient: "sshtrust-node-db2"}))
	if db2.NodeClientPinned {
		t.Fatal("hand-attached client cannot be pinned")
	}
	f.nodeToken("db1", "sshtrust-node-db1", pinned)
	f.nodeToken("db1-impostor", "sshtrust-node-db1", "human-1")
	f.nodeToken("db2", "sshtrust-node-db2", "whatever")

	cert := f.hostSign(t, http.StatusOK, "db1", "DB1.evg.internal")
	if !slices.Equal(cert.ValidPrincipals, []string{"db1.evg.internal"}) || cert.CertType != ssh.HostCert {
		t.Fatalf("cert %v", cert.ValidPrincipals)
	}
	ev := f.lastAudit(t, api.ActionHostCertIssue)
	if ev.Server != "db1" || ev.Detail["source"] != policy.SourceServerRegistry || ev.Detail["server"] != "db1" ||
		ev.Detail["subject_pinned"] != true || ev.Detail["node_client"] != "sshtrust-node-db1" ||
		ev.Serial == nil || *ev.Serial != cert.Serial || ev.TargetID != strconv.FormatUint(cert.Serial, 10) {
		t.Fatalf("issue audit %+v", ev)
	}
	f.hostSign(t, http.StatusOK, "db2", "db2.evg.internal")
	if ev := f.lastAudit(t, api.ActionHostCertIssue); ev.Detail["subject_pinned"] != false || ev.Server != "db2" {
		t.Fatalf("unpinned issue audit %+v", ev)
	}
	issued := len(f.store.HostCerts())

	for _, tc := range []struct {
		name, tok string
		hosts     []string
		msg       string
	}{
		{"node A asks for server B's hostname", "db1", []string{"db2.evg.internal"}, "chỉ được xin đúng hostname"},
		{"own hostname plus an alias", "db1", []string{"db1.evg.internal", "db1"}, "chỉ được xin đúng hostname"},
		{"other sub than the pinned one", "db1-impostor", []string{"db1.evg.internal"}, "sub của token"},
		{"human token", "kien", []string{"db1.evg.internal"}, "không phải service account"},
		{"admin token", "admin", []string{"db1.evg.internal"}, "không phải service account"},
		{"client without server or policy.hosts", "nodeX", []string{"db1.evg.internal"}, "chưa được cấp quyền"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", tc.tok, hostReq(t, signer(t), tc.hosts, f.now.Unix()))
			if !strings.Contains(rec.Body.String(), tc.msg) {
				t.Errorf("message: %s", rec.Body)
			}
		})
	}
	deny := f.lastAudit(t, api.ActionHostCertDeny)
	if deny.Result != registry.ResultDenied || deny.Detail["node_client"] != "sshtrust-node-x" {
		t.Fatalf("deny audit %+v", deny)
	}
	f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", "db1-impostor", hostReq(t, signer(t), []string{"db1.evg.internal"}, f.now.Unix()))
	deny = f.lastAudit(t, api.ActionHostCertDeny)
	if deny.Server != "db1" || deny.Detail["source"] != policy.SourceServerRegistry || deny.Detail["subject_pinned"] != true {
		t.Fatalf("impostor deny audit %+v", deny)
	}
	if n := len(f.store.HostCerts()); n != issued {
		t.Fatalf("denied requests issued certs: %d -> %d", issued, n)
	}

	// policy.hosts keeps working next to the registry.
	f.hostSign(t, http.StatusOK, "node", "web.dev.evg.internal")
	if ev := f.lastAudit(t, api.ActionHostCertIssue); ev.Detail["source"] != policy.SourcePolicyHosts || ev.Detail["subject_pinned"] != true {
		t.Fatalf("static issue audit %+v", ev)
	}
}

// Adding, moving, re-binding and deleting servers take effect on the next
// request: the registry is read every time.
func TestHostSignRegistryChangesApplyImmediately(t *testing.T) {
	f := newHostRegFixture(t)
	f.nodeToken("n3", "sshtrust-node-db3", "sa3")
	f.hostSign(t, http.StatusForbidden, "n3", "db3.evg.internal")

	db3 := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db3", Hostname: "db3.evg.internal", Env: "dev", Accounts: []string{"app"}, NodeClient: "sshtrust-node-db3"}))
	f.hostSign(t, http.StatusOK, "n3", "db3.evg.internal")

	moved := api.ServerRequest{Name: "db3", Hostname: "db3b.evg.internal", Env: "dev", Accounts: []string{"app"}, NodeClient: "sshtrust-node-db3"}
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+db3.ID, "admin", moved)
	f.hostSign(t, http.StatusForbidden, "n3", "db3.evg.internal")
	f.hostSign(t, http.StatusOK, "n3", "db3b.evg.internal")

	moved.NodeClient = "sshtrust-node-db3-new"
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+db3.ID, "admin", moved)
	f.hostSign(t, http.StatusForbidden, "n3", "db3b.evg.internal")
	f.nodeToken("n3new", "sshtrust-node-db3-new", "sa3new")
	f.hostSign(t, http.StatusOK, "n3new", "db3b.evg.internal")

	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+db3.ID, "admin", nil)
	f.hostSign(t, http.StatusForbidden, "n3new", "db3b.evg.internal")

	// host_allow emptied (config change + restart): registry path off.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db4", Hostname: "db4.evg.internal", Env: "dev", NodeClient: "sshtrust-node-db4"})
	f.nodeToken("n4", "sshtrust-node-db4", "sa4")
	f.hostSign(t, http.StatusOK, "n4", "db4.evg.internal")
	f.srv.Policy.HostAllow = nil
	rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", "n4", hostReq(t, signer(t), []string{"db4.evg.internal"}, f.now.Unix()))
	if !strings.Contains(rec.Body.String(), "host_allow") {
		t.Errorf("message: %s", rec.Body)
	}
}

// A hostname claimed by two servers certifies nobody: the admin API refuses
// the duplicate when either server has a node (L1), and signing re-checks
// rows that predate the rule.
func TestHostSignRegistrySharedHostname(t *testing.T) {
	f := newHostRegFixture(t)
	a := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "srv-a", Hostname: "shared.evg.internal", Env: "dev", NodeClient: "sshtrust-node-a"}))
	for _, req := range []api.ServerRequest{
		{Name: "srv-b", Hostname: "SHARED.evg.internal.", Env: "dev", NodeClient: "sshtrust-node-b"},
		{Name: "srv-b", Hostname: "shared.evg.internal", Env: "dev"}, // no node, but srv-a has one
	} {
		rec := f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", req)
		if !strings.Contains(rec.Body.String(), "srv-a") {
			t.Errorf("message: %s", rec.Body)
		}
	}
	// Two servers without node may share (several ports of one machine)...
	p1 := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "p1", Hostname: "box.evg.internal", Env: "dev"}))
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "p2", Hostname: "box.evg.internal", Port: 2222, Env: "dev"})
	// ...but neither may then get a node, nor may another server move onto a
	// node's hostname.
	f.mustDo(t, http.StatusConflict, "PUT", "/v1/admin/servers/"+p1.ID, "admin",
		api.ServerRequest{Name: "p1", Hostname: "box.evg.internal", Env: "dev", NodeClient: "sshtrust-node-p1"})
	f.mustDo(t, http.StatusConflict, "PUT", "/v1/admin/servers/"+p1.ID, "admin",
		api.ServerRequest{Name: "p1", Hostname: "shared.evg.internal", Env: "dev"})
	// Editing a server in place is not a conflict with itself.
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+a.ID, "admin",
		api.ServerRequest{Name: "srv-a", Hostname: "shared.evg.internal", Env: "dev", NodeClient: "sshtrust-node-a2"})

	// Legacy duplicate rows (inserted before the rule): signing refuses both.
	if err := f.store.CreateServer(context.Background(), &registry.Server{ID: registry.NewID(), Name: "srv-b",
		Hostname: "shared.evg.internal", Port: 22, Env: registry.EnvDev, NodeClient: "sshtrust-node-b"}); err != nil {
		t.Fatal(err)
	}
	f.nodeToken("na", "sshtrust-node-a2", "sa-a")
	f.nodeToken("nb", "sshtrust-node-b", "sa-b")
	for _, tok := range []string{"na", "nb"} {
		rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", tok, hostReq(t, signer(t), []string{"shared.evg.internal"}, f.now.Unix()))
		if !strings.Contains(rec.Body.String(), "trùng với server khác") {
			t.Errorf("%s: %s", tok, rec.Body)
		}
	}
}

// L1: a registry hostname inside another client's policy.hosts rule is not
// certified to the registry node.
func TestHostSignRegistryOverlapsStaticRule(t *testing.T) {
	f := newHostRegFixture(t)
	f.srv.Policy.HostAllow = []string{"*.dev.evg.internal"}
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "w", Hostname: "w.dev.evg.internal", Env: "dev", NodeClient: "sshtrust-node-w"})
	f.nodeToken("nw", "sshtrust-node-w", "sa-w")
	// policy.hosts gives *.dev.evg.internal to sshtrust-node-dev.
	rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", "nw", hostReq(t, signer(t), []string{"w.dev.evg.internal"}, f.now.Unix()))
	if !strings.Contains(rec.Body.String(), "policy.hosts của node khác") {
		t.Errorf("message: %s", rec.Body)
	}
}

// M1: a subject pinned by policy.hosts also binds the registry path when the
// server was attached by hand (no pin of its own).
func TestHostSignRegistryHonoursStaticSubject(t *testing.T) {
	f := newHostRegFixture(t)
	f.srv.Policy.Hosts = append(f.srv.Policy.Hosts,
		policy.HostRule{Client: "sshtrust-node-m1", Subject: "sa-m1", Hostnames: []string{"m1.static.evg.internal"}})
	sv := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "m1", Hostname: "m1.evg.internal", Env: "dev", NodeClient: "sshtrust-node-m1"}))
	if sv.NodeClientPinned {
		t.Fatal("hand-attached server must not be pinned")
	}
	f.nodeToken("m1-impostor", "sshtrust-node-m1", "human-1")
	f.nodeToken("m1", "sshtrust-node-m1", "sa-m1")
	f.hostSign(t, http.StatusForbidden, "m1-impostor", "m1.evg.internal")
	if ev := f.lastAudit(t, api.ActionHostCertDeny); ev.Detail["source"] != policy.SourceServerRegistry || ev.Detail["subject_pinned"] != true {
		t.Fatalf("deny audit %+v", ev)
	}
	f.hostSign(t, http.StatusOK, "m1", "m1.evg.internal")
}

// Servers with a node_client must have a hostname within host_allow; servers
// without a node are not restricted, and an unrelated edit of an existing
// server is not re-checked.
func TestServerHostAllowValidation(t *testing.T) {
	f := newHostRegFixture(t)
	rec := f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "web", Hostname: "web.example.com", Env: "dev", NodeClient: "sshtrust-node-web"})
	if !strings.Contains(rec.Body.String(), "policy.host_allow") || !strings.Contains(rec.Body.String(), "*.evg.internal") {
		t.Errorf("message: %s", rec.Body)
	}
	f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin", api.ServerRequest{Name: "p", Hostname: "p.example.com",
		Env: "dev", NodeClient: "sshtrust-node-p", ProvisionNodeClient: true})
	if f.kc.ByClientID("sshtrust-node-p") != nil {
		t.Fatal("refused provisioning reached Keycloak")
	}
	web := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "web", Hostname: "web.example.com", Env: "dev"}))
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/servers/"+web.ID, "admin",
		api.ServerRequest{Name: "web", Hostname: "web.example.com", Env: "dev", NodeClient: "sshtrust-node-web"})
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web.ID, "admin",
		api.ServerRequest{Name: "web", Hostname: "web.evg.internal", Env: "dev", NodeClient: "sshtrust-node-web"})
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/servers/"+web.ID, "admin",
		api.ServerRequest{Name: "web", Hostname: "web.example.com", Env: "dev", NodeClient: "sshtrust-node-web"})
	// Single-label exact entry.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "ads3", Hostname: "ads3", Env: "dev", NodeClient: "sshtrust-node-ads3"})
	// host_allow narrowed later: editing the description still works.
	f.srv.Policy.HostAllow = []string{"ads3"}
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+web.ID, "admin",
		api.ServerRequest{Name: "web", Hostname: "web.evg.internal", Env: "dev", NodeClient: "sshtrust-node-web", Description: "x"})

	got := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil))
	if !slices.Equal(got.HostAllow, []string{"ads3"}) {
		t.Errorf("features host_allow %v", got.HostAllow)
	}
	f.srv.Policy.HostAllow = nil
	if raw := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil).Body.String(); !strings.Contains(raw, `"host_allow":[]`) {
		t.Errorf("host_allow must be an empty array when off: %s", raw)
	}
	// Off: no restriction at all.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "web2", Hostname: "web2.example.com", Env: "dev", NodeClient: "sshtrust-node-web2"})
}

// Without the service-account sub the CA cannot pin the node's identity:
// provisioning fails as a whole, the client is removed and the server rolled
// back.
func TestProvisionFailsWithoutServiceAccountSub(t *testing.T) {
	for name, set := range map[string]func(*kctest.Fake){
		"keycloak error":   func(k *kctest.Fake) { k.FailServiceAccount = true },
		"foreign username": func(k *kctest.Fake) { k.ServiceAccountUsername = "kien" },
	} {
		t.Run(name, func(t *testing.T) {
			f := newHostRegFixture(t)
			f.kc.Set(set)
			rec := f.mustDo(t, http.StatusBadGateway, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
			if !strings.Contains(rec.Body.String(), "service account") || !strings.Contains(rec.Body.String(), "server chưa được tạo") {
				t.Errorf("message: %s", rec.Body)
			}
			if f.serverCount(t) != 0 || f.kc.ByClientID("sshtrust-node-db1") != nil {
				t.Fatalf("not rolled back: servers %d, client %+v", f.serverCount(t), f.kc.ByClientID("sshtrust-node-db1"))
			}
			if strings.Contains(rec.Body.String(), "node_client_secret") {
				t.Fatal("secret returned on failure")
			}
		})
	}
}

// The pin also guards the other node endpoints.
func TestNodeEndpointsHonourPinnedSub(t *testing.T) {
	f := newHostRegFixture(t)
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
	f.nodeToken("db1", "sshtrust-node-db1", f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID)
	f.nodeToken("db1-impostor", "sshtrust-node-db1", "human-1")

	ok := decode[api.NodePrincipalsResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "db1", nil))
	if len(ok.Servers) != 1 || ok.Servers[0].Name != "db1" || ok.Servers[0].Hostname != "db1.evg.internal" {
		t.Fatalf("principals %+v", ok)
	}
	bad := decode[api.NodePrincipalsResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "db1-impostor", nil))
	if len(bad.Servers) != 0 {
		t.Fatalf("impostor got principals %+v", bad)
	}
	f.mustDo(t, http.StatusOK, "POST", "/v1/node/events", "db1", api.NodeEventsRequest{Events: []api.NodeEvent{}})
	f.mustDo(t, http.StatusForbidden, "POST", "/v1/node/events", "db1-impostor", api.NodeEventsRequest{Events: []api.NodeEvent{}})
}

// Rate limiting still applies to the registry path, and refusals keep being
// audited (up to the denial audit budget).
func TestHostSignRegistryRateLimit(t *testing.T) {
	f := newHostRegFixture(t)
	f.srv.Limits = Limits{HostSignPerMinute: 2}
	f.srv.lim = nil
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db5", Hostname: "db5.evg.internal", Env: "dev", NodeClient: "sshtrust-node-db5"})
	f.nodeToken("n5", "sshtrust-node-db5", "sa5")
	f.hostSign(t, http.StatusOK, "n5", "db5.evg.internal")
	f.hostSign(t, http.StatusForbidden, "n5", "db6.evg.internal")
	f.hostSign(t, http.StatusTooManyRequests, "n5", "db5.evg.internal")
	if ev := f.lastAudit(t, api.ActionHostCertDeny); ev.Detail["server"] != "db5" {
		t.Fatalf("deny audit %+v", ev)
	}
	f.now = f.now.Add(2 * time.Minute)
	f.hostSign(t, http.StatusOK, "n5", "db5.evg.internal")
}

// L2: a managed client without a pin (server from before migration 0012, or
// node_client changed away and back) gets pinned by a secret rotation; a
// failure to read the sub does not block the rotation and is audited.
func TestRotatePinsUnpinnedManagedClient(t *testing.T) {
	f := newHostRegFixture(t)
	sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq("db1", "sshtrust-node-db1")))
	// X -> Y -> X drops the pin.
	for _, c := range []string{"sshtrust-node-other", "sshtrust-node-db1"} {
		f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin",
			api.ServerRequest{Name: "db1", Hostname: sv.Hostname, Env: "dev", Accounts: sv.Accounts, NodeClient: c})
	}
	if got := decode[api.ServerResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers/"+sv.ID, "admin", nil)); got.NodeClientPinned {
		t.Fatal("pin must be gone after X -> Y -> X")
	}
	// The PUT to "other" deleted the managed client in Keycloak; recreate
	// one marked for this server, as if it had survived.
	kc := f.kc.Add("sshtrust-node-db1", map[string]string{"sshtrust_server_id": sv.ID})
	f.kc.Set(func(*kctest.Fake) { kc.ServiceAccountUserID = "sa-db1-uuid" })

	f.kc.Set(func(k *kctest.Fake) { k.FailServiceAccount = true })
	f.mustDo(t, http.StatusOK, "POST", "/v1/admin/servers/"+sv.ID+"/node-client/rotate-secret", "admin", nil)
	ev := f.lastAudit(t, api.ActionNodeClientRotateSecret)
	if ev.Detail["pin_error"] == nil || ev.Detail["pinned"] != nil {
		t.Fatalf("failed pin audit %+v", ev.Detail)
	}
	f.kc.Set(func(k *kctest.Fake) { k.FailServiceAccount = false })
	f.mustDo(t, http.StatusOK, "POST", "/v1/admin/servers/"+sv.ID+"/node-client/rotate-secret", "admin", nil)
	if ev := f.lastAudit(t, api.ActionNodeClientRotateSecret); ev.Detail["pinned"] != true || ev.Detail["pin_error"] != nil {
		t.Fatalf("pin audit %+v", ev.Detail)
	}
	stored, _ := f.store.GetServer(context.Background(), sv.ID)
	if stored.NodeClientSub != "sa-db1-uuid" {
		t.Fatalf("pinned sub %q", stored.NodeClientSub)
	}
	// Already pinned: a further rotation does not touch the pin.
	calls := f.kc.ServiceAccountCalls
	f.mustDo(t, http.StatusOK, "POST", "/v1/admin/servers/"+sv.ID+"/node-client/rotate-secret", "admin", nil)
	if ev := f.lastAudit(t, api.ActionNodeClientRotateSecret); ev.Detail["pinned"] != nil || f.kc.ServiceAccountCalls != calls {
		t.Fatalf("re-pinned: %+v", ev.Detail)
	}
	f.nodeToken("impostor", "sshtrust-node-db1", "human-1")
	f.hostSign(t, http.StatusForbidden, "impostor", sv.Hostname)
}

// GET /v1/node/principals returns the normalised hostname (the exact name
// POST /v1/hosts/sign accepts), even for rows stored before normalisation.
func TestNodePrincipalsNormalisedHostname(t *testing.T) {
	f := newHostRegFixture(t)
	if err := f.store.CreateServer(context.Background(), &registry.Server{ID: registry.NewID(), Name: "db7",
		Hostname: "DB7.EVG.internal.", Port: 22, Env: registry.EnvDev, NodeClient: "sshtrust-node-db7"}); err != nil {
		t.Fatal(err)
	}
	f.nodeToken("n7", "sshtrust-node-db7", "sa7")
	got := decode[api.NodePrincipalsResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "n7", nil))
	if len(got.Servers) != 1 || got.Servers[0].Hostname != "db7.evg.internal" {
		t.Fatalf("%+v", got)
	}
	f.hostSign(t, http.StatusOK, "n7", got.Servers[0].Hostname)
}
