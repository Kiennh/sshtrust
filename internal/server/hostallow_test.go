package server

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Admin-managed policy.host_allow (API 0.8.0): the effective list is the
// config's patterns plus the admin's, read on every request.

// testHostAllowAudit is a minimal audit builder for store calls in tests.
func testHostAllowAudit(e *registry.HostAllowEntry) (*registry.AuditEvent, error) {
	return &registry.AuditEvent{Action: api.ActionHostAllowAdd, TargetType: "host_allow", TargetID: e.Pattern,
		Source: registry.SourceCA, Result: registry.ResultOK, At: time.Now()}, nil
}

const hostAllowPath = "/v1/admin/host-allow"

func hostAllowDel(p string) string { return hostAllowPath + "?pattern=" + url.QueryEscape(p) }

// newHostAllowFixture: static host_allow = ["ads3"] only, host signing and
// host_allow writes not rate limited.
func newHostAllowFixture(t *testing.T) *provFixture {
	t.Helper()
	f := newProvFixture(t)
	f.srv.Policy.HostAllow = []string{"ads3"}
	f.srv.Limits = Limits{HostSignPerMinute: -1, HostAllowWritePerMinute: -1}
	f.srv.lim = nil
	f.h = f.srv.Handler()
	return f
}

func (f *provFixture) hostAllow(t *testing.T) api.HostAllowResponse {
	t.Helper()
	return decode[api.HostAllowResponse](t, f.mustDo(t, http.StatusOK, "GET", hostAllowPath, "admin", nil))
}

func (f *provFixture) errCode(t *testing.T, want int, method, path string, body any) api.ErrorResponse {
	t.Helper()
	return decode[api.ErrorResponse](t, f.mustDo(t, want, method, path, "admin", body))
}

func TestHostAllowAdminLifecycle(t *testing.T) {
	f := newHostAllowFixture(t)
	ctx := context.Background()

	got := f.hostAllow(t)
	if len(got.Patterns) != 1 || got.Patterns[0].Pattern != "ads3" || got.Patterns[0].Source != api.HostAllowSourceConfig ||
		got.Patterns[0].CreatedAt != nil || got.AdminPatterns != 0 || got.MaxAdminPatterns != api.HostAllowMaxAdminPatterns {
		t.Fatalf("initial list %+v", got)
	}
	db2 := api.ServerRequest{Name: "db2", Hostname: "db2.evg.internal", Env: "dev", Accounts: []string{"app"}, NodeClient: "sshtrust-node-db2"}
	// Outside the effective list: refused, naming the portal as the fix.
	if rec := f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin", db2); !strings.Contains(rec.Body.String(), "admin portal") {
		t.Fatalf("message: %s", rec.Body)
	}

	// Added through the API, normalised; takes effect at once.
	e := decode[api.HostAllowEntry](t, f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "  *.EVG.Internal. "}))
	if e.Pattern != "*.evg.internal" || e.Source != api.HostAllowSourceAdmin || e.CreatedBy != "a1" || e.CreatedByUsername != "admin" ||
		e.CreatedAt == nil || e.Warning == "" || e.Servers != 0 || e.AffectedIfRemoved == nil {
		t.Fatalf("created %+v", e)
	}
	ev := f.lastAudit(t, api.ActionHostAllowAdd)
	if ev.Result != registry.ResultOK || ev.TargetType != "host_allow" || ev.TargetID != "*.evg.internal" || ev.ActorSub != "a1" ||
		ev.Detail["pattern"] != "*.evg.internal" || ev.Detail["source"] != api.HostAllowSourceAdmin || ev.Detail["broad"] != true ||
		fmt.Sprint(ev.Detail["matching_servers"]) != "0" {
		t.Fatalf("add audit %+v", ev)
	}
	sv := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", db2))
	f.nodeToken("db2", "sshtrust-node-db2", "sa-db2")
	f.hostSign(t, http.StatusOK, "db2", "db2.evg.internal")

	feat := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil))
	if !slices.Equal(feat.HostAllow, []string{"ads3", "*.evg.internal"}) {
		t.Fatalf("features.host_allow %v", feat.HostAllow)
	}
	got = f.hostAllow(t)
	if len(got.Patterns) != 2 || got.AdminPatterns != 1 {
		t.Fatalf("list %+v", got)
	}
	adm := got.Patterns[1]
	if adm.Source != api.HostAllowSourceAdmin || adm.Servers != 1 || len(adm.AffectedIfRemoved) != 1 ||
		adm.AffectedIfRemoved[0] != (api.HostAllowServer{ID: sv.ID, Name: "db2", Hostname: "db2.evg.internal"}) {
		t.Fatalf("admin entry %+v", adm)
	}
	if cfg := got.Patterns[0]; cfg.Source != api.HostAllowSourceConfig || len(cfg.AffectedIfRemoved) != 0 || cfg.Warning != "" {
		t.Fatalf("config entry %+v", cfg)
	}

	// Refusals; nothing changes.
	for _, tc := range []struct {
		method, path string
		body         any
		code         int
		errCode      string
	}{
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "*.evg.internal"}, http.StatusConflict, api.ErrCodeHostAllowExists},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "*.EVG.internal"}, http.StatusConflict, api.ErrCodeHostAllowExists},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "ADS3."}, http.StatusConflict, api.ErrCodeHostAllowExists},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "*"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "*.internal"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "*.*.internal"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: ""}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "a b.evg.internal"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: `*.evg\.internal`}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "*.evg/x.internal"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: "[.evg.internal"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, api.HostAllowRequest{Pattern: strings.Repeat("a", 254)}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"POST", hostAllowPath, map[string]string{"pattern": "x.evg.internal", "extra": "1"}, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"DELETE", hostAllowDel("ads3"), nil, http.StatusConflict, api.ErrCodeConfigManaged},
		{"DELETE", hostAllowDel("ADS3."), nil, http.StatusConflict, api.ErrCodeConfigManaged},
		{"DELETE", hostAllowDel("*.nope.evg.internal"), nil, http.StatusNotFound, api.ErrCodeHostAllowNotFound},
		{"DELETE", hostAllowPath, nil, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"DELETE", hostAllowDel("*.evg.internal") + "&pattern=ads3", nil, http.StatusBadRequest, api.ErrCodeBadRequest},
		{"DELETE", hostAllowDel("*.evg.internal") + "&x=1", nil, http.StatusBadRequest, api.ErrCodeBadRequest},
	} {
		e := f.errCode(t, tc.code, tc.method, tc.path, tc.body)
		if e.Code != tc.errCode || e.Error == "" {
			t.Errorf("%s %s %v: %+v", tc.method, tc.path, tc.body, e)
		}
	}
	if got := f.hostAllow(t); len(got.Patterns) != 2 || got.AdminPatterns != 1 {
		t.Fatalf("refusals changed the list: %+v", got)
	}
	if ev := f.lastAudit(t, api.ActionHostAllowRemove); ev.Result != registry.ResultDenied || ev.Detail["reason"] == nil {
		t.Fatalf("remove denial audit %+v", ev)
	}

	// Removal: the server's node can no longer get NEW certificates; the
	// server itself is untouched.
	del := decode[api.HostAllowDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", hostAllowDel("*.EVG.internal."), "admin", nil))
	if del.Pattern != "*.evg.internal" || len(del.AffectedServers) != 1 || del.AffectedServers[0].Name != "db2" {
		t.Fatalf("delete %+v", del)
	}
	ev = f.lastAudit(t, api.ActionHostAllowRemove)
	if ev.Result != registry.ResultOK || ev.TargetID != "*.evg.internal" || fmt.Sprint(ev.Detail["affected_servers"]) != "1" ||
		ev.Detail["created_by"] != "a1" || !slices.Equal(anyStrings(ev.Detail["affected_server_names"]), []string{"db2"}) {
		t.Fatalf("remove audit %+v", ev)
	}
	rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", "db2", hostReq(t, signer(t), []string{"db2.evg.internal"}, f.now.Unix()))
	if !strings.Contains(rec.Body.String(), "host_allow") {
		t.Fatalf("message: %s", rec.Body)
	}
	if _, err := f.store.GetServer(ctx, sv.ID); err != nil {
		t.Fatalf("server touched by the removal: %v", err)
	}
	if n := len(f.store.HostCerts()); n != 1 {
		t.Fatalf("host certs %d", n)
	}
	f.mustDo(t, http.StatusNotFound, "DELETE", hostAllowDel("*.evg.internal"), "admin", nil)
}

func anyStrings(v any) []string {
	var out []string
	if l, ok := v.([]string); ok {
		return l
	}
	if l, ok := v.([]any); ok {
		for _, x := range l {
			s, _ := x.(string)
			out = append(out, s)
		}
	}
	return out
}

// With an empty config list, admin patterns alone switch the registry path
// on; removing the last one switches it off again (fail closed).
func TestHostAllowAdminOnlyTurnsRegistryPathOnAndOff(t *testing.T) {
	f := newHostAllowFixture(t)
	f.srv.Policy.HostAllow = nil
	f.nodeToken("db5", "sshtrust-node-db5", "sa5")
	// Off: no host_allow check and attaching is not dangerous.
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db5", Hostname: "db5.lab.evg.internal", Env: "dev", NodeClient: "sshtrust-node-db5"})
	if rec := f.mustDo(t, http.StatusForbidden, "POST", "/v1/hosts/sign", "db5", hostReq(t, signer(t), []string{"db5.lab.evg.internal"}, f.now.Unix())); !strings.Contains(rec.Body.String(), "chưa cấu hình policy.host_allow") {
		t.Fatalf("message: %s", rec.Body)
	}
	if feat := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); feat.HostAllow == nil || len(feat.HostAllow) != 0 {
		t.Fatalf("features.host_allow %v", feat.HostAllow)
	}
	if rec := f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil); !strings.Contains(rec.Body.String(), `"host_allow":[]`) {
		t.Fatalf("host_allow must be [] not null: %s", rec.Body)
	}
	f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "*.lab.evg.internal"})
	f.hostSign(t, http.StatusOK, "db5", "db5.lab.evg.internal")
	// On now: attaching an existing client needs a recent login.
	f.srv.Tokens.(fakeTokens)["admin"].AuthTime = f.now.Add(-time.Hour).Unix()
	f.mustDo(t, http.StatusUnauthorized, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db6", Hostname: "db6.lab.evg.internal", Env: "dev", NodeClient: "sshtrust-node-db6"})
	f.relogin("admin")
	f.mustDo(t, http.StatusOK, "DELETE", hostAllowDel("*.lab.evg.internal"), "admin", nil)
	f.hostSign(t, http.StatusForbidden, "db5", "db5.lab.evg.internal")
}

// Only administrators; refusals by the admin chain are audited.
func TestHostAllowAdminOnly(t *testing.T) {
	f := newHostAllowFixture(t)
	for _, tok := range []string{"kien", "node"} {
		f.mustDo(t, http.StatusForbidden, "GET", hostAllowPath, tok, nil)
		f.mustDo(t, http.StatusForbidden, "POST", hostAllowPath, tok, api.HostAllowRequest{Pattern: "*.evil.evg.internal"})
		f.mustDo(t, http.StatusForbidden, "DELETE", hostAllowDel("ads3"), tok, nil)
	}
	f.mustDo(t, http.StatusUnauthorized, "POST", hostAllowPath, "", api.HostAllowRequest{Pattern: "*.evil.evg.internal"})
	if got := f.hostAllow(t); got.AdminPatterns != 0 {
		t.Fatalf("non-admin added a pattern: %+v", got)
	}
	ev := f.lastAudit(t, api.ActionHostAllowAdd)
	if ev.Result != registry.ResultDenied || ev.TargetType != "host_allow" || ev.Detail["reason"] != "admin authorization failed" || ev.DeviceID != "" {
		t.Fatalf("denial audit %+v", ev)
	}
	if ev := f.lastAudit(t, api.ActionHostAllowRemove); ev.Result != registry.ResultDenied {
		t.Fatalf("remove denial audit %+v", ev)
	}
}

// Two administrators adding the same pattern at once: one 201, the rest
// 409, never 500; removal races likewise end in 200 + 404.
func TestHostAllowConcurrentWrites(t *testing.T) {
	f := newHostAllowFixture(t)
	const n = 8
	codes := make([]int, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = do(t, f.h, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "*.race.evg.internal"}).Code
		}()
	}
	wg.Wait()
	if c := countCodes(codes); c[http.StatusCreated] != 1 || c[http.StatusConflict] != n-1 {
		t.Fatalf("add codes %v", codes)
	}
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			codes[i] = do(t, f.h, "DELETE", hostAllowDel("*.race.evg.internal"), "admin", nil).Code
		}()
	}
	wg.Wait()
	if c := countCodes(codes); c[http.StatusOK] != 1 || c[http.StatusNotFound] != n-1 {
		t.Fatalf("remove codes %v", codes)
	}
}

func countCodes(codes []int) map[int]int {
	m := map[int]int{}
	for _, c := range codes {
		m[c]++
	}
	return m
}

// At most api.HostAllowMaxAdminPatterns admin patterns.
func TestHostAllowLimit(t *testing.T) {
	f := newHostAllowFixture(t)
	for i := range api.HostAllowMaxAdminPatterns {
		if err := f.store.AddHostAllow(context.Background(), &registry.HostAllowEntry{Pattern: "h" + strconv.Itoa(i) + ".evg.internal",
			CreatedBy: "a1", CreatedAt: f.now}, 0, testHostAllowAudit); err != nil {
			t.Fatal(err)
		}
	}
	if e := f.errCode(t, http.StatusConflict, "POST", hostAllowPath, api.HostAllowRequest{Pattern: "one-more.evg.internal"}); e.Code != api.ErrCodeHostAllowLimit {
		t.Fatalf("%+v", e)
	}
	// Long effective lists are abbreviated in error messages.
	rec := f.mustDo(t, http.StatusBadRequest, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "x1", Hostname: "x1.other.example", Env: "dev", NodeClient: "sshtrust-node-x1"})
	if !strings.Contains(rec.Body.String(), "(+191 mẫu)") {
		t.Fatalf("message: %s", rec.Body)
	}
}

func TestHostAllowWriteRateLimited(t *testing.T) {
	f := newHostAllowFixture(t)
	f.srv.Limits = Limits{HostAllowWritePerMinute: 2}
	f.srv.lim = nil
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "a.rl.evg.internal"})
	f.mustDo(t, http.StatusOK, "DELETE", hostAllowDel("a.rl.evg.internal"), "admin", nil)
	rec := f.mustDo(t, http.StatusTooManyRequests, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "b.rl.evg.internal"})
	if rec.Header().Get("Retry-After") == "" {
		t.Fatal("no Retry-After")
	}
	if got := f.hostAllow(t); got.AdminPatterns != 0 {
		t.Fatalf("rate-limited request changed the list: %+v", got)
	}
}

// failingHostAllowAuditStore fails to store the host_allow event inside the
// change's transaction.
type failingHostAllowAuditStore struct{ *registry.MemoryStore }

func (s failingHostAllowAuditStore) AddHostAllow(ctx context.Context, e *registry.HostAllowEntry, max int, audit registry.HostAllowAudit) error {
	return s.MemoryStore.AddHostAllow(ctx, e, max, failAfter(audit))
}

func (s failingHostAllowAuditStore) DeleteHostAllow(ctx context.Context, p string, audit registry.HostAllowAudit) (*registry.HostAllowEntry, error) {
	return s.MemoryStore.DeleteHostAllow(ctx, p, failAfter(audit))
}

func failAfter(audit registry.HostAllowAudit) registry.HostAllowAudit {
	return func(e *registry.HostAllowEntry) (*registry.AuditEvent, error) {
		if _, err := audit(e); err != nil {
			return nil, err
		}
		return nil, errors.New("audit write failed")
	}
}

// A change whose audit event cannot be stored does not happen (500).
func TestHostAllowAuditFailureRollsBack(t *testing.T) {
	f := newHostAllowFixture(t)
	if err := f.store.AddHostAllow(context.Background(), &registry.HostAllowEntry{Pattern: "keep.evg.internal",
		CreatedBy: "a1", CreatedAt: f.now}, 0, testHostAllowAudit); err != nil {
		t.Fatal(err)
	}
	f.srv.Store = failingHostAllowAuditStore{f.store}
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusInternalServerError, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "new.evg.internal"})
	f.mustDo(t, http.StatusInternalServerError, "DELETE", hostAllowDel("keep.evg.internal"), "admin", nil)
	got := f.hostAllow(t)
	if got.AdminPatterns != 1 || got.Patterns[1].Pattern != "keep.evg.internal" {
		t.Fatalf("rolled-back change visible: %+v", got)
	}
	for _, a := range []string{api.ActionHostAllowAdd, api.ActionHostAllowRemove} {
		if ev := f.lastAudit(t, a); ev.Result != registry.ResultError {
			t.Fatalf("%s error audit %+v", a, ev)
		}
	}
}

// failingHostAllowListStore cannot read the admin patterns.
type failingHostAllowListStore struct{ *registry.MemoryStore }

func (failingHostAllowListStore) ListHostAllow(context.Context) ([]*registry.HostAllowEntry, error) {
	return nil, errors.New("db down")
}

// Without the admin patterns the CA decides nothing (fail closed): no host
// certificate, no server create/update with a node.
func TestHostAllowStoreErrorFailsClosed(t *testing.T) {
	f := newHostAllowFixture(t)
	f.srv.Policy.HostAllow = []string{"*.evg.internal"}
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db7", Hostname: "db7.evg.internal", Env: "dev", NodeClient: "sshtrust-node-db7"})
	f.nodeToken("db7", "sshtrust-node-db7", "sa7")
	f.hostSign(t, http.StatusOK, "db7", "db7.evg.internal")
	f.srv.Store = failingHostAllowListStore{f.store}
	f.h = f.srv.Handler()
	f.hostSign(t, http.StatusInternalServerError, "db7", "db7.evg.internal")
	f.mustDo(t, http.StatusInternalServerError, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "db8", Hostname: "db8.evg.internal", Env: "dev", NodeClient: "sshtrust-node-db8"})
	f.mustDo(t, http.StatusInternalServerError, "GET", "/v1/admin/features", "admin", nil)
}

// A server update re-checks hostname changes against the effective list.
func TestHostAllowAppliesToServerUpdate(t *testing.T) {
	f := newHostAllowFixture(t)
	f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "*.a.evg.internal"})
	sv := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		api.ServerRequest{Name: "m1", Hostname: "m1.a.evg.internal", Env: "dev", NodeClient: "sshtrust-node-m1"}))
	move := api.ServerRequest{Name: "m1", Hostname: "m1.b.evg.internal", Env: "dev", NodeClient: "sshtrust-node-m1"}
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/servers/"+sv.ID, "admin", move)
	f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "*.b.evg.internal"})
	f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", move)
	// *.a no longer covers any server: removing it strands nobody.
	if del := decode[api.HostAllowDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", hostAllowDel("*.a.evg.internal"), "admin", nil)); len(del.AffectedServers) != 0 {
		t.Fatalf("%+v", del)
	}
	// A pattern covered by another one strands nobody either.
	f.mustDo(t, http.StatusCreated, "POST", hostAllowPath, "admin", api.HostAllowRequest{Pattern: "m1.b.evg.internal"})
	got := f.hostAllow(t)
	for _, e := range got.Patterns {
		if e.Source == api.HostAllowSourceAdmin && (e.Servers != 1 || len(e.AffectedIfRemoved) != 0) {
			t.Fatalf("overlapping entry %+v", e)
		}
	}
}
