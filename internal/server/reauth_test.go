package server

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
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

// reauthFixture: keycloak.admin_api fully on (node clients, directory,
// install sessions) and admins whose last login is at various ages. Every
// admin token is accepted by Keycloak with every role, so a request that
// slipped past the CA's check would succeed there: only the CA blocks it.
type reauthFixture struct {
	*sessFixture
	prov       api.ServerCreateResponse // server with a CA-created node client
	pending    string                   // a pending device of kien
	attestable string                   // an active tpm device of kien (admin attestation)
	deletable  string                   // an active device of kien (hard delete)
	group      string                   // an empty server group
	wl         map[string]*registry.Workload
	wlEntry    map[string]*registry.WorkloadAccess
	wlProf     *registry.ExecProfile
}

func newReauthFixture(t *testing.T) *reauthFixture {
	t.Helper()
	f := newSessFixture(t)
	f.srv.Directory = f.srv.NodeClients.(UserDirectory)
	f.kc.AddUser(kctest.User{Username: "kien", Enabled: true})
	toks := f.srv.Tokens.(fakeTokens)
	add := func(tok string, authTime int64) {
		toks[tok] = &authn.Identity{Subject: "s-" + tok, PreferredUsername: tok, AuthorizedParty: "sshtrust-admin",
			Groups: []string{"/sshtrust/admins"}, AuthTime: authTime}
		f.kc.Allow(tok, kctest.AllRoles)
	}
	now := f.now.Unix()
	add("admin-noat", 0)
	add("admin-old", now-int64((5*time.Minute+time.Second)/time.Second))
	add("admin-future", now+int64(time.Minute/time.Second))
	add("admin-edge", now-int64(5*time.Minute/time.Second)) // exactly max age: allowed
	add("admin-skew", now+20)                               // within clock skew: allowed
	add("admin-huge", 1<<62)                                // absurd future claim: refused, no overflow
	add("admin-negative", -5)                               // invalid: treated as missing
	f.h = f.srv.Handler()
	dev := signer(t)
	d := &registry.Device{ID: registry.DeviceID(dev.PublicKey()), OwnerSub: "u1", OwnerUsername: "kien", Name: "laptop",
		Platform: registry.Linux, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(dev.PublicKey()))),
		KeyProtection: registry.KeySoftware, Status: registry.StatusPending, CreatedAt: f.now, LastSeenAt: f.now}
	if err := f.store.CreateDevice(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	f.srv.Policy.AdminAttestation = true
	// Registry host certificates on: attaching a node_client and moving the
	// hostname of a server with a node are dangerous then.
	f.srv.Policy.HostAllow = []string{"*.evg.internal"}
	hw := signer(t)
	a := &registry.Device{ID: registry.DeviceID(hw.PublicKey()), OwnerSub: "u1", OwnerUsername: "kien", Name: "mac",
		Platform: registry.MacOS, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hw.PublicKey()))),
		KeyProtection: registry.KeyTPM, Status: registry.StatusActive, CreatedAt: f.now, LastSeenAt: f.now}
	if err := f.store.CreateDevice(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	del := signer(t)
	x := &registry.Device{ID: registry.DeviceID(del.PublicKey()), OwnerSub: "u1", OwnerUsername: "kien", Name: "old",
		Platform: registry.Linux, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(del.PublicKey()))),
		KeyProtection: registry.KeySoftware, Status: registry.StatusActive, CreatedAt: f.now, LastSeenAt: f.now}
	if err := f.store.CreateDevice(context.Background(), x); err != nil {
		t.Fatal(err)
	}
	g := &registry.ServerGroup{ID: registry.NewID(), Name: "web", CreatedAt: f.now, UpdatedAt: f.now}
	if err := f.store.CreateServerGroup(context.Background(), g); err != nil {
		t.Fatal(err)
	}
	rf := &reauthFixture{sessFixture: f, prov: f.provisioned(t, "db1"), pending: d.ID, attestable: a.ID, deletable: x.ID, group: g.ID}
	rf.seedWorkloads(t)
	return rf
}

// seedWorkloads turns workload access on and stores the workloads the
// dangerous workload requests act on, one per request so that the success
// pass has exactly one thing to change each.
func (f *reauthFixture) seedWorkloads(t *testing.T) {
	t.Helper()
	ctx := context.Background()
	wc := &policy.WorkloadConfig{Enabled: true, Issuers: []policy.WorkloadIssuerConfig{
		{Name: "github", Kind: authn.IssuerGitHub, Issuer: "https://token.actions.githubusercontent.com", Audience: "sshtrust-ca"}}}
	wc.Defaults()
	f.srv.Workload = wc
	f.srv.WorkloadTokens = &fakeWLTokens{}
	f.h = f.srv.Handler()
	f.wlProf = &registry.ExecProfile{Name: "deploy-web", Argv: []string{"/usr/local/bin/deploy", "{service}"},
		Params: map[string]registry.ExecParam{"service": {Enum: []string{"web"}}}, MaxRuntime: 60, CreatedBy: "admin"}
	if err := f.store.CreateExecProfileVersion(ctx, f.wlProf); err != nil {
		t.Fatal(err)
	}
	f.wl, f.wlEntry = map[string]*registry.Workload{}, map[string]*registry.WorkloadAccess{}
	review := f.now.Add(30 * 24 * time.Hour)
	mk := func(key string, status registry.WorkloadStatus, due *time.Time) *registry.Workload {
		w := &registry.Workload{ID: registry.NewID(), Name: "wl-" + key, Kind: registry.WorkloadCI, Issuer: "github",
			Subject: "repo:evgcorp/" + key + ":ref:refs/heads/main", Status: status, Origin: registry.OriginAdmin, ReviewDue: due,
			Owner: "kien", CreatedAt: f.now, UpdatedAt: f.now}
		if err := f.store.CreateWorkload(ctx, w); err != nil {
			t.Fatal(err)
		}
		f.wl[key] = w
		return w
	}
	mk("bind", registry.WorkloadActive, &review)
	mk("del", registry.WorkloadActive, &review)
	mk("acc", registry.WorkloadActive, &review)
	mk("res", registry.WorkloadSuspended, &review)
	app := mk("app", registry.WorkloadPending, nil)
	a := &registry.WorkloadAccess{ID: registry.NewID(), WorkloadID: app.ID, Name: "dev", TargetType: registry.TargetServer, ServerID: f.prov.ID,
		Account: f.prov.Accounts[0], Profile: "deploy-web", ProfileVersion: 1, TTLSecs: 120, Status: registry.AccessPending, RequestedBy: "workload", CreatedAt: f.now}
	if err := f.store.CreateWorkloadAccess(ctx, a); err != nil {
		t.Fatal(err)
	}
	f.wlEntry["app"] = a
}

func (f *reauthFixture) workloadState(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	ws, _ := f.store.ListWorkloads(ctx, registry.WorkloadFilter{})
	as, _ := f.store.ListWorkloadAccess(ctx, registry.WorkloadAccessFilter{})
	ps, _ := f.store.ListExecProfiles(ctx)
	var b strings.Builder
	for _, w := range ws {
		fmt.Fprintf(&b, "%s/%s/%s;", w.Name, w.Status, w.Subject)
	}
	for _, a := range as {
		fmt.Fprintf(&b, "%s/%s/%s;", a.Name, a.Status, a.ApprovedDigest)
	}
	fmt.Fprintf(&b, "profiles=%d", len(ps))
	return b.String()
}

type state struct {
	servers, grants, sessions, kcReq, kcClients, rotations, hostAllow, members int
	nodeClient, env, hostname, pendingStatus, attestation, tags, accounts      string
	deletableExists                                                            bool
	workloads                                                                  string
}

func (f *reauthFixture) state(t *testing.T) state {
	t.Helper()
	gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{})
	st := state{servers: f.serverCount(t), grants: len(gs), sessions: len(f.store.InstallSessions()),
		kcReq: f.kc.Requests(), kcClients: len(f.kc.Clients), rotations: f.kc.RotateCalls}
	if sv, err := f.store.GetServer(context.Background(), f.prov.ID); err == nil {
		st.nodeClient, st.env, st.hostname = sv.NodeClient, string(sv.Env), sv.Hostname
		st.tags = strings.Join(sv.Tags, ",")
		st.accounts = strings.Join(sv.Accounts, ",")
	}
	if g, err := f.store.GetServerGroup(context.Background(), f.group); err == nil {
		st.members = len(g.ServerIDs)
	}
	if d, err := f.store.GetDevice(context.Background(), f.pending); err == nil {
		st.pendingStatus = string(d.Status)
	}
	if d, err := f.store.GetDevice(context.Background(), f.attestable); err == nil {
		st.attestation = string(d.AttestationMethod)
	}
	_, err := f.store.GetDevice(context.Background(), f.deletable)
	st.deletableExists = err == nil
	ha, _ := f.store.ListHostAllow(context.Background())
	st.hostAllow = len(ha)
	st.workloads = f.workloadState(t)
	return st
}

type dangerousReq struct {
	op           reauthOp
	method, path string
	body         any
	okCode       int
}

func (f *reauthFixture) dangerous() []dangerousReq {
	upd := api.ServerRequest{Name: "db1", Hostname: f.prov.Hostname, Env: "dev", Accounts: f.prov.Accounts, NodeClient: "sshtrust-node-db1-new"}
	env := api.ServerRequest{Name: "db1", Hostname: f.prov.Hostname, Env: "staging", Accounts: f.prov.Accounts, NodeClient: "sshtrust-node-db1"}
	host := api.ServerRequest{Name: "db1", Hostname: "db1b.evg.internal", Env: "staging", Accounts: f.prov.Accounts, NodeClient: "sshtrust-node-db1"}
	addAcc := api.ServerRequest{Name: "db1", Hostname: f.prov.Hostname, Env: "dev", Accounts: append(slices.Clone(f.prov.Accounts), "extra"), NodeClient: "sshtrust-node-db1"}
	attach := api.ServerRequest{Name: "att1", Hostname: "att1.evg.internal", Env: "dev", Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-att1"}
	bind := api.WorkloadCreateRequest{Name: f.wl["bind"].Name, Kind: "ci", Owner: "kien", Issuer: "github", Subject: "repo:evgcorp/elsewhere:ref:refs/heads/main"}
	app := f.wlEntry["app"]
	digest := policy.ApprovedDigest(f.wl["app"], app, f.wlProf)
	return []dangerousReq{
		// Order matters for the success pass: PUT then DELETE come last.
		{opCreateWorkload, "POST", "/v1/admin/workloads", api.WorkloadCreateRequest{Name: "wl-new", Kind: "ci", Owner: "kien", Issuer: "github", Subject: "repo:evgcorp/new:ref:refs/heads/main"}, http.StatusOK},
		{opUpdateWorkloadBinding, "PUT", "/v1/admin/workloads/" + f.wl["bind"].ID, bind, http.StatusOK},
		{opResumeWorkload, "POST", "/v1/admin/workloads/" + f.wl["res"].ID + "/resume", nil, http.StatusOK},
		{opCreateWorkloadAccess, "POST", "/v1/admin/workloads/" + f.wl["acc"].ID + "/access",
			api.WorkloadAccessRequest{Name: "adm", Server: "db1", Account: f.prov.Accounts[0], Profile: "deploy-web", TTLSeconds: 120}, http.StatusOK},
		{opApproveWorkloadAccess, "POST", "/v1/admin/workloads/" + f.wl["app"].ID + "/access/" + app.ID + "/approve", api.WorkloadApproveRequest{Digest: digest}, http.StatusOK},
		{opCreateExecProfileVersion, "POST", "/v1/admin/exec-profiles/other-prof/versions", api.ExecProfileRequest{Argv: []string{"/bin/true"}, MaxRuntime: 30}, http.StatusOK},
		{opDeleteWorkload, "DELETE", "/v1/admin/workloads/" + f.wl["del"].ID, nil, http.StatusOK},
		{opProvisionNodeClient, "POST", "/v1/admin/servers", provReq("new1", "sshtrust-node-new1"), http.StatusCreated},
		{opAttachNodeClient, "POST", "/v1/admin/servers", attach, http.StatusCreated},
		{opCreateInstallSession, "POST", sessPath(f.prov.ID), nil, http.StatusCreated},
		{opCreateGrant, "POST", "/v1/admin/grants", api.GrantRequest{ServerID: f.prov.ID, Account: "deploy", SubjectType: "user", Subject: "kien"}, http.StatusCreated},
		{opCreateGrant, "POST", "/v1/admin/grants", api.GrantRequest{ServerID: f.prov.ID, Account: "deploy", SubjectType: "group", Subject: "dev-team"}, http.StatusCreated},
		{opRotateNodeClientSecret, "POST", "/v1/admin/servers/" + f.prov.ID + "/node-client/rotate-secret", nil, http.StatusOK},
		{opApproveDevice, "POST", "/v1/admin/devices/" + f.pending + "/approve", nil, http.StatusNoContent},
		{opAttestDevice, "POST", "/v1/admin/devices/" + f.attestable + "/attest", api.AttestRequest{Note: "đã xem trực tiếp máy"}, http.StatusOK},
		{opDeleteDevice, "DELETE", "/v1/admin/devices/" + f.deletable, nil, http.StatusNoContent},
		{opAddHostAllow, "POST", "/v1/admin/host-allow", api.HostAllowRequest{Pattern: "*.new.evg.internal"}, http.StatusCreated},
		{opRemoveHostAllow, "DELETE", "/v1/admin/host-allow?pattern=" + url.QueryEscape("*.lab.evg.internal"), nil, http.StatusOK},
		{opAddServerGroupMembers, "POST", "/v1/admin/server-groups/" + f.group + "/members", api.ServerGroupMembersRequest{ServerIDs: []string{f.prov.ID}}, http.StatusOK},
		{opAddServerTags, "PUT", "/v1/admin/servers/" + f.prov.ID + "/tags", api.ServerTagsRequest{Tags: []string{"web"}}, http.StatusOK},
		{opAddServerAccounts, "PUT", "/v1/admin/servers/" + f.prov.ID, addAcc, http.StatusOK},
		{opChangeServerEnv, "PUT", "/v1/admin/servers/" + f.prov.ID, env, http.StatusOK},
		{opChangeServerHostname, "PUT", "/v1/admin/servers/" + f.prov.ID, host, http.StatusOK},
		{opChangeNodeClient, "PUT", "/v1/admin/servers/" + f.prov.ID, upd, http.StatusOK},
		{opDeleteServer, "DELETE", "/v1/admin/servers/" + f.prov.ID, nil, http.StatusOK},
	}
}

// seedRemovableHostAllow stores the admin host_allow pattern that
// dangerous() removes (opRemoveHostAllow).
func (f *reauthFixture) seedRemovableHostAllow(t *testing.T) {
	t.Helper()
	if err := f.store.AddHostAllow(context.Background(), &registry.HostAllowEntry{Pattern: "*.lab.evg.internal",
		CreatedBy: "s-admin", CreatedAt: f.now}, 0, testHostAllowAudit); err != nil {
		t.Fatal(err)
	}
}

// Every dangerous operation is refused with a stale, future or missing
// auth_time, before any database write or Keycloak call.
func TestReauthRequiredForEveryDangerousOp(t *testing.T) {
	f := newReauthFixture(t)
	f.seedRemovableHostAllow(t)
	covered := map[reauthOp]bool{}
	for _, d := range f.dangerous() {
		covered[d.op] = true
		for tok, want := range map[string]struct {
			code    int
			errCode string
		}{
			"admin-old":      {http.StatusUnauthorized, api.ErrCodeReauthRequired},
			"admin-future":   {http.StatusUnauthorized, api.ErrCodeReauthRequired},
			"admin-noat":     {http.StatusForbidden, api.ErrCodeAuthTimeMissing},
			"admin-huge":     {http.StatusUnauthorized, api.ErrCodeReauthRequired},
			"admin-negative": {http.StatusForbidden, api.ErrCodeAuthTimeMissing},
		} {
			before := f.state(t)
			rec := do(t, f.h, d.method, d.path, tok, d.body)
			if rec.Code != want.code {
				t.Fatalf("%s %s as %s: %d %s", d.method, d.path, tok, rec.Code, rec.Body)
			}
			e := decode[api.ErrorResponse](t, rec)
			if e.Code != want.errCode || e.Error == "" {
				t.Errorf("%s as %s: body %+v", d.op, tok, e)
			}
			if want.code == http.StatusUnauthorized {
				wa := rec.Header().Get("WWW-Authenticate")
				if !strings.Contains(wa, `error="insufficient_user_authentication"`) || !strings.Contains(wa, `max_age="300"`) ||
					e.MaxAgeSeconds != 300 {
					t.Errorf("%s as %s: WWW-Authenticate %q, max_age_seconds %d", d.op, tok, wa, e.MaxAgeSeconds)
				}
			} else if e.MaxAgeSeconds != 0 || rec.Header().Get("WWW-Authenticate") != "" {
				t.Errorf("%s: auth_time_missing must not ask for a re-login loop: %+v", d.op, e)
			}
			if after := f.state(t); after != before {
				t.Fatalf("%s as %s changed state: %+v -> %+v", d.op, tok, before, after)
			}
		}
	}
	for _, op := range AdminReauthOps {
		if !covered[op] {
			t.Errorf("dangerous op %s not exercised", op)
		}
	}
	if len(covered) != len(AdminReauthOps) {
		t.Errorf("ops exercised %d, listed %d", len(covered), len(AdminReauthOps))
	}
	// A fresh login passes, at the max age and within the clock skew too.
	for i, d := range f.dangerous() {
		tok := []string{"admin", "admin-edge", "admin-skew"}[i%3]
		if rec := do(t, f.h, d.method, d.path, tok, d.body); rec.Code != d.okCode {
			t.Fatalf("%s as %s: %d %s", d.op, tok, rec.Code, rec.Body)
		}
	}
	// Nothing was ever sent to Keycloak with a refused admin's token.
	for _, tok := range f.kc.SeenTokens() {
		if tok == "admin-old" || tok == "admin-future" || tok == "admin-noat" || tok == "admin-huge" || tok == "admin-negative" {
			t.Fatalf("refused admin's token reached Keycloak")
		}
	}
}

// Non-dangerous operations never ask for a re-login: revocation and reads
// must work with any valid admin token.
func TestReauthNotRequiredForOtherOps(t *testing.T) {
	f := newReauthFixture(t)
	g := f.createGrant(t, api.GrantRequest{ServerID: f.prov.ID, Account: "deploy", SubjectType: "group", Subject: "ops"})
	plain := api.ServerRequest{Name: "web1", Hostname: "web1.evg.internal", Env: "dev", NodeClient: "sshtrust-node-web1"}
	for i, tok := range []string{"admin-old", "admin-noat", "admin-future"} {
		// With policy.host_allow on, a server without node_client is not
		// dangerous to create or move; without it, attaching a node_client
		// and moving its hostname are not either (no host certificates
		// follow the registry).
		hostAllow := i%2 == 0
		f.srv.Policy.HostAllow = nil
		plain.NodeClient = ""
		if hostAllow {
			f.srv.Policy.HostAllow = []string{"*.evg.internal"}
		}
		plain.Name = "web-" + strings.TrimPrefix(tok, "admin-")
		if !hostAllow {
			plain.NodeClient = "sshtrust-node-" + plain.Name
		}
		sv := decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", tok, plain))
		keep := plain
		keep.Hostname = "changed-" + plain.Name + ".evg.internal" // node_client unchanged
		f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, tok, keep)
		// Editing a server with a node without moving it stays plain.
		desc := api.ServerRequest{Name: "db1", Hostname: f.prov.Hostname, Env: "dev", Accounts: f.prov.Accounts,
			NodeClient: f.prov.NodeClient, Description: "sửa mô tả " + tok}
		f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+f.prov.ID, tok, desc)
		for _, p := range []string{"/v1/admin/servers", "/v1/admin/grants", "/v1/admin/features", "/v1/admin/devices",
			"/v1/admin/directory/users?q=kien", "/v1/admin/host-allow"} {
			f.mustDo(t, http.StatusOK, "GET", p, tok, nil)
		}
		f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/users/u9/revoke", tok, nil)
	}
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+g.ID, "admin-old", nil)
}

func TestReauthMaxAgeConfigurable(t *testing.T) {
	f := newReauthFixture(t)
	if got := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.ReauthMaxAgeSeconds != 300 {
		t.Errorf("default reauth_max_age_seconds = %d", got.ReauthMaxAgeSeconds)
	}
	f.srv.AdminReauthMaxAge = 10 * time.Minute
	if got := decode[api.FeaturesResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/features", "admin", nil)); got.ReauthMaxAgeSeconds != 600 {
		t.Errorf("reauth_max_age_seconds = %d", got.ReauthMaxAgeSeconds)
	}
	// 5m1s old is fine with 10m.
	f.mustDo(t, http.StatusCreated, "POST", sessPath(f.prov.ID), "admin-old", nil)
	f.now = f.now.Add(6 * time.Minute)
	rec := f.mustDo(t, http.StatusUnauthorized, "POST", sessPath(f.prov.ID), "admin-old", nil)
	if !strings.Contains(rec.Header().Get("WWW-Authenticate"), `max_age="600"`) || decode[api.ErrorResponse](t, rec).MaxAgeSeconds != 600 {
		t.Errorf("challenge: %v %s", rec.Header(), rec.Body)
	}
}

// The browser must be able to read the challenge cross-origin.
func TestReauthChallengeExposedToCORS(t *testing.T) {
	f := newReauthFixture(t)
	f.srv.CORSOrigins = []string{"https://admin.evg.vn"}
	h := f.srv.Handler()
	req := httptest.NewRequest("DELETE", "/v1/admin/servers/"+f.prov.ID, nil)
	req.Header.Set("Origin", "https://admin.evg.vn")
	req.Header.Set("Authorization", "Bearer admin-old")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || !strings.Contains(rec.Header().Get("Access-Control-Expose-Headers"), "WWW-Authenticate") {
		t.Fatalf("%d %v", rec.Code, rec.Header())
	}
}

// Keycloak refusing the admin (403: missing realm-management role) maps to
// 403 keycloak_forbidden; refusing the token (401) maps to 502. Nothing is
// left half-done, and neither token nor Keycloak body leaks.
func TestKeycloakRefusalMapping(t *testing.T) {
	f := newReauthFixture(t)
	toks := f.srv.Tokens.(fakeTokens)
	for _, tok := range []string{"admin-noroles", "admin-viewonly", "admin-unknown"} {
		toks[tok] = &authn.Identity{Subject: "s-" + tok, PreferredUsername: tok, AuthorizedParty: "sshtrust-admin",
			Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	}
	f.kc.Allow("admin-noroles", kctest.Roles{})
	f.kc.Allow("admin-viewonly", kctest.Roles{ViewUsers: true})
	// admin-unknown: Keycloak does not accept this token (401).

	type call struct {
		method, path string
		body         any
		role         string
	}
	calls := []call{
		{"POST", "/v1/admin/servers", provReq("db9", "sshtrust-node-db9"), roleManageClients},
		{"POST", sessPath(f.prov.ID), nil, roleManageClients},
		{"GET", "/v1/admin/directory/users?q=kien", nil, roleViewUsers},
		{"POST", "/v1/admin/grants", api.GrantRequest{ServerID: f.prov.ID, Account: "deploy", SubjectType: "user", Subject: "kien"}, roleViewUsers},
	}
	for _, c := range calls {
		for _, tok := range []string{"admin-noroles", "admin-viewonly", "admin-unknown"} {
			if tok == "admin-viewonly" && c.role == roleViewUsers {
				continue // has the role
			}
			before := f.state(t)
			rec := do(t, f.h, c.method, c.path, tok, c.body)
			e := decode[api.ErrorResponse](t, rec)
			if tok == "admin-unknown" {
				if rec.Code != http.StatusBadGateway || e.Code != api.ErrCodeKeycloakTokenRejected || !strings.Contains(e.Error, "đăng nhập lại") {
					t.Errorf("%s %s as %s: %d %+v", c.method, c.path, tok, rec.Code, e)
				}
			} else if rec.Code != http.StatusForbidden || e.Code != api.ErrCodeKeycloakForbidden ||
				!strings.Contains(e.Error, "realm-management/"+c.role) || e.Params["role"] != c.role {
				t.Errorf("%s %s as %s: %d %+v", c.method, c.path, tok, rec.Code, e)
			}
			if strings.Contains(rec.Body.String(), "leaky-detail") || strings.Contains(rec.Body.String(), "Bearer") {
				t.Errorf("body leaks Keycloak details: %s", rec.Body)
			}
			after := f.state(t)
			after.kcReq = before.kcReq // Keycloak was asked, and refused
			if after != before {
				t.Errorf("%s %s as %s changed state: %+v -> %+v", c.method, c.path, tok, before, after)
			}
		}
	}
	// Deleting a server is never blocked by Keycloak permissions (it revokes
	// certificates): the deletion stands, the note says what to clean up.
	r := decode[api.ServerDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+f.prov.ID, "admin-noroles", nil))
	if r.NodeClientRemoved || !strings.Contains(r.NodeClientNote, roleManageClients) || f.kc.ByClientID("sshtrust-node-db1") == nil {
		t.Errorf("delete as admin without manage-clients: %+v", r)
	}
	if f.serverCount(t) != 0 {
		t.Error("server deletion must stand")
	}
	if strings.Contains(f.log.String(), "leaky-detail") {
		t.Error("log contains the Keycloak response body")
	}
}

// Each admin's own token, and only it, reaches Keycloak; tokens never land
// in logs, audit or responses.
func TestAdminTokenForwardedToKeycloak(t *testing.T) {
	f := newReauthFixture(t)
	const tok2 = "eyJhbGciOiJSUzI1NiJ9.second-admin-raw-token.sig"
	f.srv.Tokens.(fakeTokens)[tok2] = &authn.Identity{Subject: "a2", PreferredUsername: "admin2", AuthorizedParty: "sshtrust-admin",
		Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix()}
	f.kc.Allow(tok2, kctest.AllRoles)
	before := len(f.kc.SeenTokens())
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", tok2, provReq("db2", "sshtrust-node-db2"))
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien", tok2, nil)
	_, sessTok := func() (api.InstallSessionResponse, string) {
		rec := f.mustDo(t, http.StatusCreated, "POST", sessPath(f.prov.ID), tok2, nil)
		resp := decode[api.InstallSessionResponse](t, rec)
		return resp, strings.TrimPrefix(resp.InstallURL, sessPublicURL+"/i/")
	}()
	seen := f.kc.SeenTokens()[before:]
	if len(seen) < 4 {
		t.Fatalf("seen %d calls", len(seen))
	}
	for _, s := range seen {
		if s != tok2 {
			t.Fatalf("Keycloak got another token than the requesting admin's")
		}
	}
	// The public install URL never uses any admin token.
	before = len(f.kc.SeenTokens())
	if rec := do(t, f.h, "GET", "/i/"+sessTok, "", nil); rec.Code != http.StatusOK {
		t.Fatalf("install: %d", rec.Code)
	}
	if len(f.kc.SeenTokens()) != before {
		t.Fatal("GET /i/{token} called Keycloak")
	}
	f.assertNoSecret(t, tok2)
	f.assertNoSecret(t, "second-admin-raw-token")
	// Non-admins never reach Keycloak, whatever they send.
	before = len(f.kc.SeenTokens())
	f.mustDo(t, http.StatusForbidden, "GET", "/v1/admin/directory/users?q=kien", "kien", nil)
	f.mustDo(t, http.StatusForbidden, "POST", "/v1/admin/servers", "node", provReq("db3", "sshtrust-node-db3"))
	if len(f.kc.SeenTokens()) != before {
		t.Fatal("non-admin request reached Keycloak")
	}
}

// H1/M3: with admin_portal_client and admin_elevated_client set, admin
// endpoints take only the portal's tokens, and dangerous operations only an
// elevated token with a recent login.
func TestElevatedAdminClient(t *testing.T) {
	f := newReauthFixture(t)
	f.seedRemovableHostAllow(t)
	f.srv.AdminPortalClient, f.srv.AdminElevatedClient = "sshtrust-admin", "sshtrust-admin-elevated"
	f.h = f.srv.Handler()
	toks := f.srv.Tokens.(fakeTokens)
	add := func(tok, azp string, authTime int64) {
		toks[tok] = &authn.Identity{Subject: "s-" + tok, PreferredUsername: tok, AuthorizedParty: azp,
			Groups: []string{"/sshtrust/admins"}, AuthTime: authTime}
		f.kc.Allow(tok, kctest.AllRoles)
	}
	now := f.now.Unix()
	add("admin-cli", "sshtrust-client", now)
	add("admin-elev", "sshtrust-admin-elevated", now)
	add("admin-elev-old", "sshtrust-admin-elevated", now-301)
	add("admin-elev-noat", "sshtrust-admin-elevated", 0)

	// M3: a token of another client (the CLI) is refused on every admin
	// endpoint, with a clear message, before any work.
	before := f.state(t)
	for _, p := range []string{"/v1/admin/servers", "/v1/admin/features", "/v1/admin/directory/users?q=kien", "/v1/admin/host-allow"} {
		rec := f.mustDo(t, http.StatusForbidden, "GET", p, "admin-cli", nil)
		if !strings.Contains(rec.Body.String(), "admin portal") {
			t.Errorf("%s: %s", p, rec.Body)
		}
	}
	for _, d := range f.dangerous() {
		f.mustDo(t, http.StatusForbidden, d.method, d.path, "admin-cli", d.body)
	}
	if f.state(t) != before {
		t.Fatal("CLI token changed state")
	}

	// The regular portal token (fresh login) works for ordinary operations,
	// including the user directory...
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers", "admin", nil)
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien", "admin", nil)
	// ...but never for a dangerous one: 401 reauth_required elevated=true,
	// nothing written, Keycloak not called.
	for _, d := range f.dangerous() {
		for _, tok := range []string{"admin", "admin-elev-old"} {
			before := f.state(t)
			rec := f.mustDo(t, http.StatusUnauthorized, d.method, d.path, tok, d.body)
			e := decode[api.ErrorResponse](t, rec)
			if e.Code != api.ErrCodeReauthRequired || !e.Elevated || e.MaxAgeSeconds != 300 ||
				!strings.Contains(rec.Header().Get("WWW-Authenticate"), "insufficient_user_authentication") {
				t.Errorf("%s as %s: %+v %v", d.op, tok, e, rec.Header())
			}
			if after := f.state(t); after != before {
				t.Fatalf("%s as %s changed state: %+v -> %+v", d.op, tok, before, after)
			}
		}
		// Elevated token without auth_time: configuration error, no loop.
		rec := f.mustDo(t, http.StatusForbidden, d.method, d.path, "admin-elev-noat", d.body)
		if e := decode[api.ErrorResponse](t, rec); e.Code != api.ErrCodeAuthTimeMissing {
			t.Errorf("%s: %+v", d.op, e)
		}
	}
	for _, tok := range f.kc.SeenTokens() {
		if tok == "admin-elev-old" || tok == "admin-cli" || tok == "admin-elev-noat" {
			t.Fatal("refused token reached Keycloak")
		}
	}
	// Elevated token with a recent login: every dangerous operation passes.
	for _, d := range f.dangerous() {
		if rec := do(t, f.h, d.method, d.path, "admin-elev", d.body); rec.Code != d.okCode {
			t.Fatalf("%s as admin-elev: %d %s", d.op, rec.Code, rec.Body)
		}
	}
}

// M2: approval is pending -> active only; a revoked device stays revoked.
func TestApproveOnlyPending(t *testing.T) {
	f := newReauthFixture(t)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+f.pending+"/approve", "admin", nil)
	rec := f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/devices/"+f.pending+"/approve", "admin", nil) // already active
	if !strings.Contains(rec.Body.String(), "active") {
		t.Errorf("body %s", rec.Body)
	}
	if err := f.store.SetDeviceStatus(context.Background(), f.pending, registry.StatusRevoked); err != nil {
		t.Fatal(err)
	}
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/devices/"+f.pending+"/approve", "admin", nil)
	if d, _ := f.store.GetDevice(context.Background(), f.pending); d.Status != registry.StatusRevoked {
		t.Fatalf("revoked device re-activated: %s", d.Status)
	}
	f.mustDo(t, http.StatusNotFound, "POST", "/v1/admin/devices/0123456789abcdef0123456789abcdef/approve", "admin", nil)
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{api.ActionDeviceApprove}, Limit: 10})
	if len(evs) != 1 {
		t.Errorf("approve audit events = %d, want 1", len(evs))
	}
}

// L1: the periodic cleanup clears expired sealed secrets and purges old
// sessions without waiting for a new session.
func TestInstallSessionPeriodicCleanup(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	f.newSession(t, sv.ID, map[string]any{"ttl_seconds": 60})
	if rows := f.store.InstallSessions(); len(rows) != 1 || rows[0].SecretCiphertext == nil {
		t.Fatalf("rows = %+v", rows)
	}
	ctx := context.Background()
	if c, p, err := CleanupInstallSessions(ctx, f.store, f.now); err != nil || c != 0 || p != 0 {
		t.Fatalf("before expiry: %d %d %v", c, p, err)
	}
	if c, p, err := CleanupInstallSessions(ctx, f.store, f.now.Add(time.Minute)); err != nil || c != 1 || p != 0 {
		t.Fatalf("at expiry: %d %d %v", c, p, err)
	}
	if rows := f.store.InstallSessions(); len(rows) != 1 || rows[0].SecretCiphertext != nil {
		t.Fatalf("expired session keeps its sealed secret: %+v", rows)
	}
	if c, p, err := CleanupInstallSessions(ctx, f.store, f.now.Add(25*time.Hour)); err != nil || c != 0 || p != 1 {
		t.Fatalf("purge: %d %d %v", c, p, err)
	}
	// The ticker runs it without any request.
	f.newSession(t, sv.ID, map[string]any{"ttl_seconds": 60})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	later := f.now.Add(2 * time.Minute)
	go func() {
		RunInstallSessionCleanup(runCtx, f.store, 5*time.Millisecond, func() time.Time { return later }, f.srv.Log)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rows := f.store.InstallSessions(); len(rows) == 1 && rows[0].SecretCiphertext == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if rows := f.store.InstallSessions(); len(rows) != 1 || rows[0].SecretCiphertext != nil {
		t.Fatalf("ticker did not clear the expired secret: %+v", rows)
	}
}

// H1 guard: a regular portal token carrying manage-clients (Keycloak
// misconfigured) is refused on every admin endpoint; elevated tokens may
// carry it.
func TestPortalTokenWithManageClientsRefused(t *testing.T) {
	f := newReauthFixture(t)
	f.seedRemovableHostAllow(t)
	f.srv.AdminPortalClient, f.srv.AdminElevatedClient = "sshtrust-admin", "sshtrust-admin-elevated"
	f.h = f.srv.Handler()
	toks := f.srv.Tokens.(fakeTokens)
	rm := func(roles ...string) map[string]authn.ClientRoles {
		return map[string]authn.ClientRoles{"realm-management": {Roles: roles}}
	}
	add := func(tok, azp string, ra map[string]authn.ClientRoles) {
		// Username unrelated to the raw token, so the log check is meaningful.
		toks[tok] = &authn.Identity{Subject: "s-" + azp, PreferredUsername: "alice", AuthorizedParty: azp,
			Groups: []string{"/sshtrust/admins"}, AuthTime: f.now.Unix(), ResourceAccess: ra}
		f.kc.Allow(tok, kctest.AllRoles)
	}
	const raw = "portal-token-with-manage-clients-raw"
	add(raw, "sshtrust-admin", rm("view-users", "manage-clients"))
	add("portal-ok", "sshtrust-admin", rm("view-users"))
	add("elev-ok", "sshtrust-admin-elevated", rm("view-users", "manage-clients"))

	before := f.state(t)
	for _, req := range []struct{ method, path string }{
		{"GET", "/v1/admin/servers"}, {"GET", "/v1/admin/directory/users?q=kien"}, {"POST", sessPath(f.prov.ID)},
	} {
		rec := f.mustDo(t, http.StatusForbidden, req.method, req.path, raw, nil)
		e := decode[api.ErrorResponse](t, rec)
		if e.Code != api.ErrCodePortalTokenOverprivileged || !strings.Contains(e.Error, "manage-clients") ||
			!strings.Contains(e.Error, "sshtrust-admin-elevated") {
			t.Errorf("%s %s: %+v", req.method, req.path, e)
		}
	}
	if f.state(t) != before {
		t.Fatal("overprivileged portal token changed state or reached Keycloak")
	}
	if !strings.Contains(f.log.String(), "level\":\"ERROR") || !strings.Contains(f.log.String(), "manage-clients") ||
		strings.Contains(f.log.String(), raw) {
		t.Errorf("log: %s", f.log.String())
	}
	// Without the role: fine. Elevated token with the role: fine.
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/directory/users?q=kien", "portal-ok", nil)
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers", "elev-ok", nil)
	f.mustDo(t, http.StatusCreated, "POST", sessPath(f.prov.ID), "elev-ok", nil)
	// No elevated client (allowed only with admin_api off): the portal
	// token is the only admin token, so the guard does not apply.
	f.srv.AdminElevatedClient = ""
	f.h = f.srv.Handler()
	f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers", raw, nil)
}

// L1: the cleanup runs once immediately at start, not only after the first
// interval.
func TestInstallSessionCleanupRunsAtStart(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	f.newSession(t, sv.ID, map[string]any{"ttl_seconds": 60})
	later := f.now.Add(2 * time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		RunInstallSessionCleanup(ctx, f.store, time.Hour, func() time.Time { return later }, f.srv.Log)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if rows := f.store.InstallSessions(); len(rows) == 1 && rows[0].SecretCiphertext == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	<-done
	if rows := f.store.InstallSessions(); len(rows) != 1 || rows[0].SecretCiphertext != nil {
		t.Fatalf("no cleanup at start (interval 1h): %+v", rows)
	}
}
