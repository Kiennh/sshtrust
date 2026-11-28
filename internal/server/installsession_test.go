package server

import (
	"context"
	"crypto/sha256"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

const sessTmpl = "#!/usr/bin/env bash\nCA_URL=\"@@CA_URL@@\"\nTOKEN_URL=\"@@TOKEN_URL@@\"\nFP=\"@@USER_CA_FP@@\"\n" +
	"CLIENT_ID=\"${SSHTRUST_CLIENT_ID:-@@CLIENT_ID@@}\"\nSERVER=\"${SSHTRUST_SERVER:-@@SERVER@@}\"\n" +
	"SECRET=\"${SSHTRUST_CLIENT_SECRET:-@@CLIENT_SECRET@@}\"\n"

const sessPublicURL = "https://ca.example.test"

// sessCountingStore counts ConsumeInstallSession calls.
type sessCountingStore struct {
	*registry.MemoryStore
	consumes atomic.Int32
}

func (c *sessCountingStore) ConsumeInstallSession(ctx context.Context, h []byte, ip string, now time.Time) (*registry.InstallSession, error) {
	c.consumes.Add(1)
	return c.MemoryStore.ConsumeInstallSession(ctx, h, ip, now)
}

type sessFixture struct {
	*provFixture
	cs *sessCountingStore
}

func newSessFixture(t *testing.T) *sessFixture {
	t.Helper()
	f := newProvFixture(t)
	cs := &sessCountingStore{MemoryStore: f.store}
	f.srv.Store = cs
	f.srv.NodeInstall = NodeInstall{PublicURL: sessPublicURL,
		TokenURL: "https://sso.example.test/realms/corp/protocol/openid-connect/token", Script: sessTmpl}
	f.h = f.srv.Handler()
	return &sessFixture{provFixture: f, cs: cs}
}

// provisioned creates a server with a Keycloak client created by the CA.
func (f *sessFixture) provisioned(t *testing.T, name string) api.ServerCreateResponse {
	t.Helper()
	return decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq(name, "sshtrust-node-"+name)))
}

func sessPath(id string) string { return "/v1/admin/servers/" + id + "/install-sessions" }

func (f *sessFixture) newSession(t *testing.T, serverID string, body any) (api.InstallSessionResponse, string) {
	t.Helper()
	rec := f.mustDo(t, http.StatusCreated, "POST", sessPath(serverID), "admin", body)
	resp := decode[api.InstallSessionResponse](t, rec)
	tok := strings.TrimPrefix(resp.InstallURL, sessPublicURL+"/i/")
	return resp, tok
}

func TestInstallSessionCreate(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	rec := f.mustDo(t, http.StatusCreated, "POST", sessPath(sv.ID), "admin", nil) // no body = defaults
	if cc := rec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Errorf("Cache-Control = %q", cc)
	}
	resp := decode[api.InstallSessionResponse](t, rec)
	tok := strings.TrimPrefix(resp.InstallURL, sessPublicURL+"/i/")
	if !installTokenRe.MatchString(tok) || len(tok) != 43 {
		t.Fatalf("install_url %q", resp.InstallURL)
	}
	if resp.Command != "curl -fsSL "+resp.InstallURL+" | sudo bash" {
		t.Errorf("command = %q", resp.Command)
	}
	if resp.TTLSeconds != 900 || !resp.ExpiresAt.Equal(f.now.Add(900*time.Second)) {
		t.Errorf("ttl %d expires %v (now %v)", resp.TTLSeconds, resp.ExpiresAt, f.now)
	}
	// Only the hash is stored.
	h := sha256.Sum256([]byte(tok))
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionInstallSessionCreate}, Limit: 10})
	if len(evs) != 1 || evs[0].Server != "db1" || evs[0].TargetID != sv.ID || evs[0].ActorUsername != "admin" ||
		evs[0].Detail["node_client"] != "sshtrust-node-db1" {
		t.Fatalf("audit = %+v", evs)
	}
	f.assertNoSecret(t, tok)
	// The current secret was READ (GET client-secret, never POST), with the
	// admin's token: the node keeps its secret. It is stored only sealed:
	// neither it nor the token is in the store in clear.
	secret := f.kc.ByClientID("sshtrust-node-db1").Secret
	if f.kc.RotateCalls != 0 || f.kc.SecretCalls < 2 || secret != sv.NodeClientSecret {
		t.Fatalf("rotations %d, secret reads %d, secret changed %v", f.kc.RotateCalls, f.kc.SecretCalls, secret != sv.NodeClientSecret)
	}
	if _, ok := evs[0].Detail["secret_rotated"]; ok {
		t.Errorf("audit still mentions a rotation: %+v", evs[0].Detail)
	}
	f.assertNoSecret(t, secret)
	f.assertStoreHasNoClear(t, tok, secret)
	if got := f.store.InstallSessions(); len(got) != 1 || string(got[0].TokenHash) != string(h[:]) || len(got[0].SecretCiphertext) == 0 {
		t.Errorf("stored sessions = %+v", got)
	}
	if seen := f.kc.SeenTokens(); len(seen) == 0 || seen[len(seen)-1] != "admin" {
		t.Errorf("Keycloak calls not made with the admin's token: %v", seen)
	}

	// TTL bounds and strict body.
	for _, c := range []struct {
		body any
		code int
		ttl  int
	}{
		{map[string]any{"ttl_seconds": 60}, 201, 60},
		{map[string]any{"ttl_seconds": 3600}, 201, 3600},
		{map[string]any{}, 201, 900},
		{map[string]any{"ttl_seconds": 59}, 400, 0},
		{map[string]any{"ttl_seconds": 3601}, 400, 0},
		{map[string]any{"ttl_seconds": -1}, 400, 0},
		{map[string]any{"ttl_seconds": "60"}, 400, 0},
		{map[string]any{"ttl": 60}, 400, 0},
	} {
		rec := do(t, f.h, "POST", sessPath(sv.ID), "admin", c.body)
		if rec.Code != c.code {
			t.Errorf("%v: got %d want %d: %s", c.body, rec.Code, c.code, rec.Body)
			continue
		}
		if c.code == 201 {
			if got := decode[api.InstallSessionResponse](t, rec); got.TTLSeconds != c.ttl {
				t.Errorf("%v: ttl %d", c.body, got.TTLSeconds)
			}
		}
	}
}

func TestInstallSessionCreateAuthz(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	f.mustDo(t, http.StatusUnauthorized, "POST", sessPath(sv.ID), "", nil)
	f.mustDo(t, http.StatusUnauthorized, "POST", sessPath(sv.ID), "bogus", nil)
	f.mustDo(t, http.StatusForbidden, "POST", sessPath(sv.ID), "kien", nil)
	f.mustDo(t, http.StatusForbidden, "POST", sessPath(sv.ID), "node", nil)
	if n := len(f.store.InstallSessions()); n != 0 {
		t.Fatalf("%d sessions created by non-admins", n)
	}
}

func TestInstallSessionCreateRejected(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	f.mustDo(t, http.StatusNotFound, "POST", sessPath("0123456789abcdef0123456789abcdef"), "admin", nil)
	f.mustDo(t, http.StatusNotFound, "POST", sessPath("not-an-id"), "admin", nil)

	// Server without node_client.
	plain := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.evg.internal", Env: "dev"})
	f.mustDo(t, http.StatusConflict, "POST", sessPath(plain.ID), "admin", nil)

	// Client made by hand, or by SSHTrust for another server: secret never read.
	f.kc.Add("sshtrust-node-hand", nil)
	hand := f.createServer(t, api.ServerRequest{Name: "hand1", Hostname: "h.evg.internal", Env: "dev", NodeClient: "sshtrust-node-hand"})
	f.mustDo(t, http.StatusConflict, "POST", sessPath(hand.ID), "admin", nil)
	f.kc.Add("sshtrust-node-other", map[string]string{keycloakadmin.ManagedAttribute: sv.ID})
	other := f.createServer(t, api.ServerRequest{Name: "other1", Hostname: "o.evg.internal", Env: "dev", NodeClient: "sshtrust-node-other"})
	f.mustDo(t, http.StatusConflict, "POST", sessPath(other.ID), "admin", nil)
	// Client gone from Keycloak.
	gone := f.createServer(t, api.ServerRequest{Name: "gone1", Hostname: "g.evg.internal", Env: "dev", NodeClient: "sshtrust-node-gone"})
	f.mustDo(t, http.StatusConflict, "POST", sessPath(gone.ID), "admin", nil)

	// Unsafe stored values (bypassing API validation) are refused.
	bad := &registry.Server{ID: registry.NewID(), Name: "bad1", Hostname: "b", Port: 22, Env: registry.EnvDev,
		NodeClient: "x$(reboot)", CreatedAt: f.now, UpdatedAt: f.now}
	if err := f.store.CreateServer(context.Background(), bad); err != nil {
		t.Fatal(err)
	}
	f.mustDo(t, http.StatusConflict, "POST", sessPath(bad.ID), "admin", nil)

	// Keycloak down: 502.
	f.kc.Set(func(k *kctest.Fake) { k.FailFind = true })
	f.mustDo(t, http.StatusBadGateway, "POST", sessPath(sv.ID), "admin", nil)
	f.kc.Set(func(k *kctest.Fake) { k.FailFind = false })

	// Feature prerequisites.
	f.srv.NodeInstall.PublicURL = ""
	f.mustDo(t, http.StatusConflict, "POST", sessPath(sv.ID), "admin", nil)
	f.srv.NodeInstall.PublicURL = sessPublicURL
	nc := f.srv.NodeClients
	f.srv.NodeClients = nil
	f.mustDo(t, http.StatusConflict, "POST", sessPath(sv.ID), "admin", nil)
	f.srv.NodeClients = nc

	if n := len(f.store.InstallSessions()); n != 0 {
		t.Fatalf("%d sessions created on rejected requests", n)
	}
	if f.kc.RotateCalls != 0 || f.kc.SecretCalls != 1 { // 1 = provisioning of db1
		t.Fatalf("rotate called %d times, secret read %d times", f.kc.RotateCalls, f.kc.SecretCalls)
	}
}

func TestInstallSessionConsume(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	rec := do(t, f.h, "GET", "/i/"+tok, "", nil) // no Authorization header
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	secret := f.kc.ByClientID("sshtrust-node-db1").Secret
	if secret != sv.NodeClientSecret {
		t.Fatal("creating a session must not change the node's secret")
	}
	body := rec.Body.String()
	for _, want := range []string{
		`CA_URL="` + sessPublicURL + `"`,
		`CLIENT_ID="${SSHTRUST_CLIENT_ID:-sshtrust-node-db1}"`,
		`SERVER="${SSHTRUST_SERVER:-db1}"`,
		`SECRET="${SSHTRUST_CLIENT_SECRET:-` + secret + `}"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("script lacks %q:\n%s", want, body)
		}
	}
	if strings.Contains(body, "@@") {
		t.Errorf("placeholder left:\n%s", body)
	}
	for k, v := range map[string]string{
		"Content-Type":           "text/x-shellscript; charset=utf-8",
		"Cache-Control":          "no-store",
		"X-Content-Type-Options": "nosniff",
		"Referrer-Policy":        "no-referrer",
	} {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
	// Single use: the second fetch is the same 404 as an unknown token, and
	// never touches Keycloak.
	again := do(t, f.h, "GET", "/i/"+tok, "", nil)
	unknown := do(t, f.h, "GET", "/i/"+strings.Repeat("A", 43), "", nil)
	if again.Code != http.StatusNotFound || again.Body.String() != unknown.Body.String() || unknown.Code != http.StatusNotFound {
		t.Fatalf("second fetch %d %q; unknown %d %q", again.Code, again.Body, unknown.Code, unknown.Body)
	}
	if f.kc.RotateCalls != 0 || f.kc.ByClientID("sshtrust-node-db1").Secret != secret {
		t.Fatalf("rotations = %d", f.kc.RotateCalls)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionInstallSessionConsume}, Limit: 10})
	if len(evs) != 1 || evs[0].Result != registry.ResultOK || evs[0].Server != "db1" || evs[0].RemoteAddr == "" || evs[0].ActorSub != "" {
		t.Fatalf("consume audit = %+v", evs)
	}
	got := f.store.InstallSessions()
	if len(got) != 1 || got[0].ConsumedAt == nil || got[0].ConsumedIP != evs[0].RemoteAddr {
		t.Errorf("session = %+v", got)
	}
	f.assertNoSecret(t, secret)
	f.assertNoSecret(t, tok)
}

func TestInstallSessionSupersedeAndExpiry(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, first := f.newSession(t, sv.ID, nil)
	_, second := f.newSession(t, sv.ID, map[string]any{"ttl_seconds": 60})
	if first == second {
		t.Fatal("tokens repeat")
	}
	if rec := do(t, f.h, "GET", "/i/"+first, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("superseded session: %d", rec.Code)
	}
	f.now = f.now.Add(60 * time.Second) // expires_at == now: expired
	if rec := do(t, f.h, "GET", "/i/"+second, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("expired session: %d", rec.Code)
	}
	// Superseded and expired sessions break nothing: no rotation ever, the
	// node's secret is the one it was provisioned with.
	if f.kc.RotateCalls != 0 || f.kc.ByClientID("sshtrust-node-db1").Secret != sv.NodeClientSecret {
		t.Fatalf("rotations = %d", f.kc.RotateCalls)
	}
	// Expired sessions lose their sealed secret at the next creation, and
	// sessions expired over 24h ago are purged.
	f.relogin("admin")
	f.newSession(t, sv.ID, nil)
	for _, o := range f.store.InstallSessions() {
		if !o.ExpiresAt.After(f.now) && o.SecretCiphertext != nil {
			t.Errorf("expired session keeps its sealed secret: %+v", o)
		}
	}
	f.now = f.now.Add(25 * time.Hour)
	f.relogin("admin")
	f.newSession(t, sv.ID, nil)
	if got := f.store.InstallSessions(); len(got) != 1 {
		t.Errorf("stale sessions kept: %d", len(got))
	}
}

func TestInstallSessionBadTokenNeverHitsStore(t *testing.T) {
	f := newSessFixture(t)
	for _, tok := range []string{"x", strings.Repeat("A", 42), strings.Repeat("A", 44), strings.Repeat("A", 42) + "=",
		strings.Repeat("A", 42) + "+", strings.Repeat("A", 42) + ".", "%2e%2e"} {
		if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusNotFound {
			t.Errorf("%q: %d", tok, rec.Code)
		}
	}
	if n := f.cs.consumes.Load(); n != 0 {
		t.Fatalf("store consulted %d times for malformed tokens", n)
	}
	// Well-formed but unknown: store consulted, 404.
	if rec := do(t, f.h, "GET", "/i/"+strings.Repeat("A", 43), "", nil); rec.Code != http.StatusNotFound || f.cs.consumes.Load() != 1 {
		t.Fatalf("unknown token: %d, consumes %d", rec.Code, f.cs.consumes.Load())
	}
}

func TestInstallSessionDisabled(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	f.srv.NodeClients = nil
	if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("feature off: %d", rec.Code)
	}
	if f.cs.consumes.Load() != 0 {
		t.Fatal("store consulted while feature off")
	}
}

// A current secret that cannot be embedded is refused at creation: no
// session is stored, nothing leaks, the secret is not changed.
// 409 (not 502): retrying cannot help, the admin must rotate the secret.
func TestInstallSessionUnsafeSecret409(t *testing.T) {
	for name, tc := range map[string]struct {
		bad  string
		want int
	}{
		"at":     {"abcdefgh@@SERVER@@ijkl", http.StatusConflict},
		"quote":  {`abcdefghij"klmnopq`, http.StatusConflict},
		"dollar": {"abcdefghij$(reboot)x", http.StatusConflict},
		"short":  {"abc123", http.StatusConflict},
		// keycloakadmin already rejects a non-printable/space secret as an
		// invalid Keycloak response: read-failure branch, still 502.
		"space": {"abcdefghij klmnopq", http.StatusBadGateway},
	} {
		bad := tc.bad
		t.Run(name, func(t *testing.T) {
			f := newSessFixture(t)
			sv := f.provisioned(t, "db1")
			f.kc.Set(func(k *kctest.Fake) {
				for _, c := range k.Clients {
					c.Secret = bad
				}
			})
			rec := f.mustDo(t, tc.want, "POST", sessPath(sv.ID), "admin", nil)
			if strings.Contains(rec.Body.String(), bad) || strings.Contains(rec.Body.String(), "install_url") ||
				!strings.Contains(rec.Body.String(), "phiên cài chưa được tạo") || f.kc.RotateCalls != 0 ||
				(tc.want == http.StatusConflict && !strings.Contains(rec.Body.String(), "rotate-secret")) {
				t.Fatalf("body %s", rec.Body)
			}
			if n := len(f.store.InstallSessions()); n != 0 {
				t.Fatalf("%d sessions stored", n)
			}
			evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionInstallSessionCreate}, Limit: 10})
			if len(evs) != 1 || evs[0].Result != registry.ResultError {
				t.Errorf("audit = %+v", evs)
			}
			f.assertNoSecret(t, bad)
		})
	}
}

// GET /i/{token} never calls Keycloak: it only opens the sealed secret.
// Keycloak changing (or failing) after creation does not matter.
func TestInstallSessionConsumeNeverCallsKeycloak(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	secret := f.kc.ByClientID("sshtrust-node-db1").Secret
	f.kc.Set(func(k *kctest.Fake) { k.FailFind, k.FailSecret, k.Reject401 = true, true, true })
	before := f.kc.Requests()
	rec := do(t, f.h, "GET", "/i/"+tok, "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if f.kc.Requests() != before {
		t.Fatalf("GET /i/{token} called Keycloak %d times", f.kc.Requests()-before)
	}
}

func TestInstallSessionKeycloakFailure(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	f.kc.Set(func(k *kctest.Fake) { k.FailSecret = true })
	rec := f.mustDo(t, http.StatusBadGateway, "POST", sessPath(sv.ID), "admin", nil)
	if !strings.Contains(rec.Body.String(), "phiên cài chưa được tạo") || strings.Contains(rec.Body.String(), "install_url") {
		t.Fatalf("body %s", rec.Body)
	}
	if n := len(f.store.InstallSessions()); n != 0 {
		t.Fatalf("%d sessions stored after a failed secret read", n)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionInstallSessionCreate}, Limit: 10})
	if len(evs) != 1 || evs[0].Result != registry.ResultError {
		t.Errorf("audit = %+v", evs)
	}
}

func TestInstallSessionServerChanged(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	// node_client changed after the session was created: void.
	req := api.ServerRequest{Name: "db1", Hostname: sv.Hostname, Env: "dev", Accounts: sv.Accounts, NodeClient: "sshtrust-node-db1b"}
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", req)
	if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("node_client changed: %d", rec.Code)
	}
	// Server deleted: its sessions go with it.
	sv2 := f.provisioned(t, "db2")
	_, tok2 := f.newSession(t, sv2.ID, nil)
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+sv2.ID, "admin", nil)
	if rec := do(t, f.h, "GET", "/i/"+tok2, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("server deleted: %d", rec.Code)
	}
	if f.kc.RotateCalls != 0 {
		t.Fatalf("rotations = %d", f.kc.RotateCalls)
	}
}

// A template without the credential placeholders must not burn the session.
func TestInstallSessionTemplateCheckedBeforeConsume(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	f.srv.NodeInstall.Script = testTmpl // only the three public placeholders
	if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusInternalServerError {
		t.Fatalf("got %d", rec.Code)
	}
	if f.cs.consumes.Load() != 0 {
		t.Fatal("session consumed with a bad template")
	}
	// Creating a session with a bad template is refused before reading the secret.
	reads := f.kc.SecretCalls
	f.mustDo(t, http.StatusInternalServerError, "POST", sessPath(sv.ID), "admin", nil)
	if f.kc.SecretCalls != reads || len(f.store.InstallSessions()) != 1 {
		t.Fatalf("bad template: secret reads %d->%d, sessions %d", reads, f.kc.SecretCalls, len(f.store.InstallSessions()))
	}
	f.srv.NodeInstall.Script = sessTmpl
	if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("after fixing template: %d", rec.Code)
	}
}

func TestInstallSessionRateLimited(t *testing.T) {
	f := newSessFixture(t)
	f.srv.lim, f.srv.Limits = nil, Limits{InstallPerMinute: 2}
	f.h = f.srv.Handler()
	for i := range 2 {
		if rec := do(t, f.h, "GET", "/i/"+strings.Repeat("A", 43), "", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("request %d: %d", i, rec.Code)
		}
	}
	if rec := do(t, f.h, "GET", "/i/"+strings.Repeat("A", 43), "", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want 429", rec.Code)
	}
}

func TestFeaturesInstallSessions(t *testing.T) {
	f := newSessFixture(t)
	if got := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); !got.InstallSessions {
		t.Error("install_sessions must be on")
	}
	f.srv.NodeInstall.PublicURL = ""
	if got := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.InstallSessions {
		t.Error("install_sessions must be off without public_url")
	}
	f.srv.NodeInstall.PublicURL, f.srv.NodeClients = sessPublicURL, nil
	if got := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.InstallSessions {
		t.Error("install_sessions must be off without keycloak.admin_api")
	}
}

// The generic /install.sh fills only the public placeholders and leaves the
// credential ones for the script to treat as unset.
func TestGenericInstallScriptLeavesCredentialPlaceholders(t *testing.T) {
	f := newSessFixture(t)
	rec := do(t, f.h, "GET", "/install.sh", "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	for _, ph := range []string{phClientID, phServer, phClientSecret} {
		if !strings.Contains(body, ph) {
			t.Errorf("%s replaced in generic script", ph)
		}
	}
	for _, ph := range []string{phCAURL, phTokenURL, phUserCAFP} {
		if strings.Contains(body, ph) {
			t.Errorf("%s left in generic script", ph)
		}
	}
}

func TestRenderSessionScriptRejectsUnsafe(t *testing.T) {
	good := [7]string{sessTmpl, sessPublicURL, sessPublicURL + "/token", "SHA256:abc+/=", "sshtrust-node-db1", "db1", "0123456789abcdefABCDEF._~+=-"}
	render := func(v [7]string) (string, error) {
		return renderSessionScript(v[0], v[1], v[2], v[3], v[4], v[5], v[6])
	}
	if _, err := render(good); err != nil {
		t.Fatalf("good values rejected: %v", err)
	}
	cases := map[string]func(*[7]string){
		"client empty":      func(v *[7]string) { v[4] = "" },
		"client dollar":     func(v *[7]string) { v[4] = "a$(id)" },
		"client at":         func(v *[7]string) { v[4] = "a@@SERVER@@" },
		"client slash":      func(v *[7]string) { v[4] = "a/b" },
		"client too long":   func(v *[7]string) { v[4] = strings.Repeat("a", 129) },
		"server quote":      func(v *[7]string) { v[5] = `db1"` },
		"server newline":    func(v *[7]string) { v[5] = "db1\nid" },
		"server leading .":  func(v *[7]string) { v[5] = ".db1" },
		"secret short":      func(v *[7]string) { v[6] = "0123456789abcde" },
		"secret long":       func(v *[7]string) { v[6] = strings.Repeat("a", 257) },
		"secret at":         func(v *[7]string) { v[6] = "0123456789abcdef@@CA_URL@@" },
		"secret quote":      func(v *[7]string) { v[6] = "0123456789abcdef'" },
		"secret backtick":   func(v *[7]string) { v[6] = "0123456789abcdef`id`" },
		"secret slash":      func(v *[7]string) { v[6] = "0123456789abcdef/" },
		"template lacks ph": func(v *[7]string) { v[0] = testTmpl },
	}
	for name, mut := range cases {
		v := good
		mut(&v)
		_, err := render(v)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.HasPrefix(name, "secret") && strings.Contains(err.Error(), v[6]) {
			t.Errorf("%s: error leaks the secret: %v", name, err)
		}
	}
	// Single pass: a value never gets rescanned for placeholders.
	out, err := renderScript("A=@@CLIENT_ID@@ B=@@SERVER@@", []scriptValue{
		{ph: phClientID, v: "x", re: installClientIDRe}, {ph: phServer, v: "y", re: installServerRe}})
	if err != nil || out != "A=x B=y" {
		t.Fatalf("%q %v", out, err)
	}
}

// The embedded deploy/install-node.sh must carry all six placeholders, and a
// session must fill every one of them.
func TestInstallSessionEmbeddedTemplate(t *testing.T) {
	f := newSessFixture(t)
	f.srv.NodeInstall.Script = ""
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	rec := do(t, f.h, "GET", "/i/"+tok, "", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("embedded template: %d %s", rec.Code, rec.Body)
	}
	body := rec.Body.String()
	secret := f.kc.ByClientID("sshtrust-node-db1").Secret
	for _, want := range []string{sessPublicURL, "sshtrust-node-db1", secret} {
		if !strings.Contains(body, want) {
			t.Errorf("rendered script lacks %q", want)
		}
	}
	for _, ph := range []string{phCAURL, phTokenURL, phUserCAFP, phClientID, phServer, phClientSecret} {
		if strings.Contains(body, ph) {
			t.Errorf("placeholder %s left in script", ph)
		}
	}
}

// IS-1: only GET consumes. HEAD (routed to GET patterns by ServeMux),
// OPTIONS and POST get 405 and leave the session usable.
func TestInstallSessionNonGetDoesNotConsume(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	for _, m := range []string{"HEAD", "OPTIONS", "POST", "PUT", "DELETE"} {
		rec := do(t, f.h, m, "/i/"+tok, "", nil)
		if rec.Code != http.StatusMethodNotAllowed || rec.Header().Get("Allow") != "GET" {
			t.Errorf("%s: %d Allow=%q", m, rec.Code, rec.Header().Get("Allow"))
		}
	}
	if f.cs.consumes.Load() != 0 || f.kc.RotateCalls != 0 {
		t.Fatalf("non-GET consumed (%d) or rotated (%d)", f.cs.consumes.Load(), f.kc.RotateCalls)
	}
	if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("GET after HEAD/OPTIONS/POST: %d %s", rec.Code, rec.Body)
	}
}

// IS-3: a node_client trusted by an unpinned policy.hosts rule never gets a
// session, and an existing session never hands out its secret.
func TestInstallSessionRefusesClientTrustedByUnpinnedHostRule(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	f.srv.Policy.Hosts = append(f.srv.Policy.Hosts, policy.HostRule{Client: "SSHTRUST-NODE-DB1", Hostnames: []string{"db1.prod.evg.internal"}})
	f.mustDo(t, http.StatusConflict, "POST", sessPath(sv.ID), "admin", nil)
	rec := do(t, f.h, "GET", "/i/"+tok, "", nil)
	if rec.Code != http.StatusBadGateway || strings.Contains(rec.Body.String(), "#!") {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	if f.kc.RotateCalls != 0 {
		t.Fatalf("rotations = %d", f.kc.RotateCalls)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionInstallSessionConsume}, Limit: 10})
	if len(evs) != 1 || evs[0].Result != registry.ResultError || evs[0].Detail["reason"] != "node client trusted by unpinned policy.hosts rule" {
		t.Fatalf("audit = %+v", evs)
	}
}

// IS-6: a node_client keycloakadmin would refuse (e.g. with ':') is refused
// at creation with 409, not later with 502.
func TestInstallSessionClientIDPatternMatchesKeycloakadmin(t *testing.T) {
	f := newSessFixture(t)
	sv := &registry.Server{ID: registry.NewID(), Name: "colon1", Hostname: "c", Port: 22, Env: registry.EnvDev,
		NodeClient: "sshtrust:node", CreatedAt: f.now, UpdatedAt: f.now}
	if err := f.store.CreateServer(context.Background(), sv); err != nil {
		t.Fatal(err)
	}
	f.mustDo(t, http.StatusConflict, "POST", sessPath(sv.ID), "admin", nil)
	if installClientIDRe.String() != keycloakadmin.ClientIDPattern {
		t.Fatalf("pattern drift: %s vs %s", installClientIDRe, keycloakadmin.ClientIDPattern)
	}
}

// Security review M2: behind a trusted proxy the audit remote_addr and the
// session's consumed_ip are the client from X-Forwarded-For, not the proxy.
func TestInstallSessionConsumeRecordsForwardedClient(t *testing.T) {
	f := newSessFixture(t)
	f.srv.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")} // httptest peer 192.0.2.1
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	req := httptest.NewRequest("GET", "/i/"+tok, nil)
	req.Header.Set("X-Forwarded-For", "6.6.6.6, 203.0.113.77")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionInstallSessionConsume}, Limit: 10})
	if len(evs) != 1 || evs[0].RemoteAddr != "203.0.113.77" {
		t.Fatalf("consume audit = %+v", evs)
	}
	if got := f.store.InstallSessions(); len(got) != 1 || got[0].ConsumedIP != "203.0.113.77" {
		t.Errorf("session = %+v", got)
	}
}
