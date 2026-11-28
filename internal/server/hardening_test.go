package server

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func withLimits(f *accessFixture, l Limits) {
	f.srv.Limits, f.srv.lim = l, nil
	f.h = f.srv.Handler()
}

func TestSignPrincipalBounds(t *testing.T) {
	f := newAccessFixture(t)
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	many := make([]string, maxRequestedPrincipals+1)
	for i := range many {
		many[i] = "p"
	}
	for name, ps := range map[string][]string{
		"too many": many, "too long": {strings.Repeat("a", maxPrincipalLen+1)},
		"space": {"a b"}, "comma": {"a,b"}, "empty": {""},
	} {
		if rec := f.sign(t, "kien", kd, kID, ps); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	// Rejected before policy: nothing reaches the audit table.
	if p := f.audit(t, "admin", "action=cert."); len(p.Events) != 0 {
		t.Fatalf("bounded input was audited: %v", actions(p))
	}
}

func TestSignRateLimitAndDenyAuditCap(t *testing.T) {
	f := newAccessFixture(t)
	withLimits(f, Limits{SignPerMinute: 5, DenyAuditPerMinute: 2})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	for i := 0; i < 5; i++ {
		if rec := f.sign(t, "kien", kd, kID, []string{"nope"}); rec.Code != http.StatusForbidden {
			t.Fatalf("deny %d: %d", i, rec.Code)
		}
	}
	rec := f.sign(t, "kien", kd, kID, nil)
	if rec.Code != http.StatusTooManyRequests || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("6th sign: %d %v", rec.Code, rec.Header())
	}
	if p := f.audit(t, "admin", "action=cert.deny"); len(p.Events) != 2 {
		t.Fatalf("deny audit not capped: %d", len(p.Events))
	}
	// Other users are unaffected; the window resets.
	ld, lID := f.enrollActive(t, "lan", registry.KeyTPM)
	if rec := f.sign(t, "lan", ld, lID, nil); rec.Code != http.StatusOK {
		t.Fatalf("lan: %d", rec.Code)
	}
	f.now = f.now.Add(61 * time.Second)
	if rec := f.sign(t, "kien", kd, kID, nil); rec.Code != http.StatusOK {
		t.Fatalf("after window: %d %s", rec.Code, rec.Body)
	}
}

func TestHostSignRateLimit(t *testing.T) {
	srv, _, _ := hostServer(t)
	srv.Limits = Limits{HostSignPerMinute: 2}
	h := srv.Handler()
	for i := 0; i < 2; i++ {
		if rec := do(t, h, "POST", "/v1/hosts/sign", "node", nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("req %d: %d", i, rec.Code)
		}
	}
	if rec := do(t, h, "POST", "/v1/hosts/sign", "node", nil); rec.Code != http.StatusTooManyRequests {
		t.Fatalf("3rd: %d", rec.Code)
	}
}

func TestAuditDetailCapped(t *testing.T) {
	big := map[string]any{"reason": "x", "blob": strings.Repeat("a", maxAuditDetail)}
	got := capDetail(big)
	if got["truncated"] != true || got["reason"] != "x" || got["blob"] != nil {
		t.Fatalf("got %v", got)
	}
	small := map[string]any{"a": 1}
	if got := capDetail(small); got["a"] != 1 || got["truncated"] != nil {
		t.Fatalf("small changed: %v", got)
	}
}

func TestEnvChangeRevokesCerts(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	g2 := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: "group", Subject: "dev-team"})
	kd, kID := f.enrollActive(t, "kien", registry.KeySoftware) // allowed on dev, not on prod
	cert := decode[api.SignResponse](t, f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}))

	// Same env, hostname only: nothing revoked.
	upd := sshd1
	upd.Hostname = "sshd-1.dev.evg.internal"
	ur := decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", upd))
	if ur.RevokedCerts != 0 {
		t.Fatalf("hostname change revoked %d", ur.RevokedCerts)
	}
	// dev -> prod: the software-key cert must not stay valid on prod.
	upd.Env = "prod"
	ur = decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", upd))
	if ur.RevokedCerts != 1 || len(f.revoked(t)) != 1 || f.revoked(t)[0] != cert.Serial {
		t.Fatalf("env change: %+v revoked %v", ur, f.revoked(t))
	}
	// Removing an account lists the cascaded grants in the audit event.
	upd.Accounts = []string{"deploy"}
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", upd)
	p := f.audit(t, "admin", "action=server.update&limit=1")
	d := p.Events[0].Detail
	if d["deleted_grants"] != float64(1) || len(d["deleted_grant_ids"].([]any)) != 1 || d["deleted_grant_ids"].([]any)[0] != g2.ID {
		t.Fatalf("cascade detail %v", d)
	}
}

// failingDelete makes the atomic delete fail: nothing may change, and the
// failure is audited.
type failingDelete struct{ *registry.MemoryStore }

func (failingDelete) DeleteGrant(context.Context, string, time.Time) (*registry.Grant, string, int64, error) {
	return nil, "", 0, errors.New("tx aborted")
}

func (failingDelete) DeleteGrantDetail(context.Context, string, time.Time) (*registry.GrantDeletion, error) {
	return nil, errors.New("tx aborted")
}

func TestFailedRevocationIsAudited(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	f.srv.Store = failingDelete{f.store}
	f.mustDo(t, http.StatusInternalServerError, "DELETE", "/v1/admin/grants/"+g.ID, "admin", nil)
	f.srv.Store = f.store
	p := f.audit(t, "admin", "action=grant.delete")
	if len(p.Events) != 1 || p.Events[0].Result != "error" || p.Events[0].TargetID != g.ID {
		t.Fatalf("got %+v", p.Events)
	}
	if _, err := f.store.GetGrant(context.Background(), g.ID); err != nil {
		t.Fatalf("grant must survive a failed delete: %v", err)
	}
}

func TestSeedRequiresEnabledAndIsAudited(t *testing.T) {
	f := newAccessFixture(t)
	seed := config.Seed{
		Servers: []config.SeedServer{{Name: "s1", Hostname: "h", Env: "dev", Accounts: []string{"a"}}},
		Grants:  []config.SeedGrant{{Server: "s1", Account: "a", SubjectType: "group", Subject: "dev-team"}},
	}
	if err := f.srv.ApplySeed(context.Background(), seed); err == nil {
		t.Fatal("seed without enabled must fail")
	}
	if svs, _ := f.store.ListServers(context.Background()); len(svs) != 0 {
		t.Fatalf("disabled seed created %v", svs)
	}
	if err := f.srv.ApplySeed(context.Background(), config.Seed{}); err != nil {
		t.Fatalf("empty seed: %v", err)
	}
	seed.Enabled = true
	if err := f.srv.ApplySeed(context.Background(), seed); err != nil {
		t.Fatal(err)
	}
	p := f.audit(t, "admin", "source=seed")
	if strings.Join(actions(p), ",") != "grant.create,server.create" || p.Events[0].ActorUsername != "seed" {
		t.Fatalf("seed audit %v %+v", actions(p), p.Events)
	}
}

// envChangedDuringSign returns, at the re-check, the grants as they are
// after a concurrent PUT turned the server into prod.
type envChangedDuringSign struct{ *registry.MemoryStore }

func (s envChangedDuringSign) AccessForRecheck(ctx context.Context, subj registry.AccessSubjects, now time.Time, lock []string) ([]registry.Access, error) {
	acc, err := s.MemoryStore.AccessFor(ctx, subj, now)
	for i := range acc {
		acc[i].Server.Env = registry.EnvProd
	}
	return acc, err
}

func TestSignRecheckRunsFullPolicy(t *testing.T) {
	for _, tc := range []struct {
		name string
		prot registry.KeyProtection
	}{
		{"software key now refused", registry.KeySoftware},
		{"ttl now shorter", registry.KeyTPM}, // kien has acr=2: allowed, but 1h instead of 8h
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newAccessFixture(t)
			sv := f.createServer(t, sshd1)
			f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
			kd, kID := f.enrollActive(t, "kien", tc.prot)
			f.srv.Store = envChangedDuringSign{f.store}
			rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"})
			if rec.Code != http.StatusConflict {
				t.Fatalf("got %d %s", rec.Code, rec.Body)
			}
			if got := f.revoked(t); len(got) != 1 {
				t.Fatalf("revoked %v", got)
			}
		})
	}
}

// cancelSensitive fails writes whose context is already cancelled.
type cancelSensitive struct{ *registry.MemoryStore }

func (s cancelSensitive) AppendAudit(ctx context.Context, e *registry.AuditEvent) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	return s.MemoryStore.AppendAudit(ctx, e)
}

func TestAdminAuditSurvivesClientDisconnect(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.Store = cancelSensitive{f.store}
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // client already gone when the handler writes the audit row
	req := httptest.NewRequest("POST", "/v1/admin/servers", strings.NewReader(`{"name":"s1","hostname":"h","env":"dev"}`)).WithContext(ctx)
	req.Header.Set("Authorization", "Bearer admin")
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if p := f.audit(t, "admin", "action=server.create"); len(p.Events) != 1 {
		t.Fatalf("audit lost on disconnect: %d", len(p.Events))
	}
}

func TestSeedSkipsTakenNodeClient(t *testing.T) {
	f := newAccessFixture(t)
	f.createServer(t, api.ServerRequest{Name: "other", Hostname: "h", Env: "dev", NodeClient: "sshtrust-node-dev"})
	seed := config.Seed{Enabled: true,
		Servers: []config.SeedServer{{Name: "sshd-1", Hostname: "localhost", Env: "dev", Accounts: []string{"a"}, NodeClient: "sshtrust-node-dev"}}}
	if err := f.srv.ApplySeed(context.Background(), seed); err != nil {
		t.Fatalf("seed must not stop the CA: %v", err)
	}
	if svs, _ := f.store.ListServers(context.Background()); len(svs) != 1 || svs[0].Name != "other" {
		t.Fatalf("servers %+v", svs)
	}
}
