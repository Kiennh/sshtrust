package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

const (
	wlWorkflowRef = "evgcorp/app/.github/workflows/deploy.yml@refs/heads/main"
	wlSubject     = "repo:evgcorp/app:ref:refs/heads/main"
)

// fakeWLTokens stands in for authn.WorkloadVerifier: a token is a key of ids
// (verified identity) or of errs (the verifier's refusal).
type fakeWLTokens struct {
	ids  map[string]*authn.WorkloadIdentity
	errs map[string]error
}

func (f *fakeWLTokens) Verify(_ context.Context, raw string) (*authn.WorkloadIdentity, error) {
	if err, ok := f.errs[raw]; ok {
		return nil, err
	}
	if id, ok := f.ids[raw]; ok {
		cp := *id
		return &cp, nil
	}
	return nil, authn.ErrUnknownIssuer
}

// wlFx: a CA with workload access on, a dev, a staging and a prod server, one
// exec profile, and the tokens of every kind of caller.
type wlFx struct {
	t      *testing.T
	srv    *Server
	h      http.Handler
	store  *registry.MemoryStore
	now    time.Time
	wlTok  *fakeWLTokens
	stg    *registry.Server
	stg2   *registry.Server
	prod   *registry.Server
	userCA ssh.Signer
}

func newWLFx(t *testing.T) *wlFx {
	t.Helper()
	pol := &policy.Config{Sensitive: []string{"*:ops"}, RequiredACR: "2"}
	pol.Defaults()
	wc := &policy.WorkloadConfig{Enabled: true, Issuers: []policy.WorkloadIssuerConfig{
		{Name: "github", Kind: authn.IssuerGitHub, Issuer: "https://token.actions.githubusercontent.com", Audience: "sshtrust-ca",
			RequireClaims: map[string]string{"repository_owner": "evgcorp"}},
		{Name: "agents", Kind: authn.IssuerKeycloak, Issuer: "https://sso.example/realms/evg", Audience: "sshtrust-ca"},
	}}
	wc.Defaults()
	f := &wlFx{t: t, store: registry.NewMemoryStore(), now: time.Now(), userCA: signer(t)}
	f.wlTok = &fakeWLTokens{errs: map[string]error{}, ids: map[string]*authn.WorkloadIdentity{
		"gh-main": f.ghToken(wlSubject, wlWorkflowRef),
		"gh-pr":   f.ghToken("repo:evgcorp/app:pull_request", wlWorkflowRef),
		// A service account of Keycloak client "agent-1" (a legitimate workload).
		"kc-agent": f.kcToken("agent-1", "sa-agent-1"),
		// The service account of a node client, and of the admin portal client.
		"kc-node":  f.kcToken("sshtrust-node-stg1", "sa-node"),
		"kc-admin": f.kcToken("sshtrust-admin", "sa-admin"),
	}}
	f.srv = &Server{
		Tokens: fakeTokens{
			"user":    {Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "sshtrust-client", Groups: []string{"/ssh/dev-team"}},
			"admin":   {Subject: "a1", PreferredUsername: "admin", AuthorizedParty: "sshtrust-admin", Groups: []string{"/sshtrust/admins"}},
			"admin2":  {Subject: "a2", PreferredUsername: "admin2", AuthorizedParty: "sshtrust-admin", Groups: []string{"/sshtrust/admins"}},
			"owner":   {Subject: "a3", PreferredUsername: "kien", AuthorizedParty: "sshtrust-admin", Groups: []string{"/sshtrust/admins"}},
			"cli":     {Subject: "a1", PreferredUsername: "admin", AuthorizedParty: "sshtrust-cli", Groups: []string{"/sshtrust/admins"}},
			"sa":      {Subject: "sa9", PreferredUsername: "service-account-agent-1", AuthorizedParty: "agent-1", Groups: []string{"/sshtrust/admins"}},
			"sa-node": {Subject: "sa1", PreferredUsername: "service-account-sshtrust-node-stg1", AuthorizedParty: "sshtrust-node-stg1", Groups: []string{"/sshtrust/admins"}},
			"sa-host": {Subject: "sa2", PreferredUsername: "service-account-sshtrust-node-host", AuthorizedParty: "sshtrust-node-host"},
		},
		Issuer: ca.NewLocalIssuerFromSigners(f.userCA, signer(t)), Store: f.store, Policy: pol,
		AdminGroup: "/sshtrust/admins", AdminPortalClient: "sshtrust-admin", ClientID: "sshtrust-client",
		Workload: wc, WorkloadTokens: f.wlTok, Now: func() time.Time { return f.now },
	}
	pol.Hosts = []policy.HostRule{{Client: "sshtrust-node-host", Hostnames: []string{"*.evg.internal"}}}
	for _, tok := range []string{"admin", "admin2", "owner", "cli", "sa", "sa-node"} {
		f.relogin(tok)
	}
	ctx := context.Background()
	f.stg = &registry.Server{ID: registry.NewID(), Name: "web-stg-1", Hostname: "web-stg-1.evg.internal", Port: 22, Env: registry.EnvStaging,
		Accounts: []string{"deploy", "ops"}, NodeClient: "sshtrust-node-stg1", CreatedAt: f.now, UpdatedAt: f.now}
	f.stg2 = &registry.Server{ID: registry.NewID(), Name: "web-stg-2", Hostname: "web-stg-2.evg.internal", Port: 22, Env: registry.EnvDev,
		Accounts: []string{"deploy"}, CreatedAt: f.now, UpdatedAt: f.now}
	f.prod = &registry.Server{ID: registry.NewID(), Name: "web-prod-1", Hostname: "web-prod-1.evg.internal", Port: 22, Env: registry.EnvProd,
		Accounts: []string{"deploy", "root"}, CreatedAt: f.now, UpdatedAt: f.now}
	for _, s := range []*registry.Server{f.stg, f.stg2, f.prod} {
		if err := f.store.CreateServer(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	prof := &registry.ExecProfile{Name: "deploy-web", Description: "deploy", Argv: []string{"/usr/local/bin/deploy", "{service}"},
		Params: map[string]registry.ExecParam{"service": {Enum: []string{"web", "api"}}}, MaxRuntime: 600, CreatedBy: "admin"}
	if err := f.store.CreateExecProfileVersion(ctx, prof); err != nil {
		t.Fatal(err)
	}
	f.h = f.srv.Handler()
	return f
}

func (f *wlFx) relogin(tok string) {
	f.srv.Tokens.(fakeTokens)[tok].AuthTime = f.now.Unix()
}

func (f *wlFx) ghToken(sub, workflow string) *authn.WorkloadIdentity {
	return &authn.WorkloadIdentity{Issuer: "github", Kind: authn.IssuerGitHub, Subject: sub, IssuedAt: f.now, Claims: map[string]any{
		"sub": sub, "repository_owner": "evgcorp", "repository": "evgcorp/app", "job_workflow_ref": workflow,
		"ref": "refs/heads/main", "run_id": float64(4242), "actor": "kien"}}
}

func (f *wlFx) kcToken(azp, sub string) *authn.WorkloadIdentity {
	return &authn.WorkloadIdentity{Issuer: "agents", Kind: authn.IssuerKeycloak, Subject: sub, IssuedAt: f.now, Claims: map[string]any{
		"sub": sub, "azp": azp, "typ": "Bearer", "preferred_username": "service-account-" + azp}}
}

func (f *wlFx) do(method, path, tok string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	return do(f.t, f.h, method, path, tok, body)
}

func (f *wlFx) must(want int, method, path, tok string, body any) *httptest.ResponseRecorder {
	f.t.Helper()
	rec := f.do(method, path, tok, body)
	if rec.Code != want {
		f.t.Fatalf("%s %s as %s: %d (want %d): %s", method, path, tok, rec.Code, want, rec.Body)
	}
	return rec
}

func errCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	return decode[api.ErrorResponse](t, rec).Code
}

// enrollReq is a typical enrollment: a staging entry with a profile.
func enrollReq(name string, reqs ...api.WorkloadAccessRequest) api.WorkloadEnrollRequest {
	return api.WorkloadEnrollRequest{Name: name, Kind: "ci", Description: "deploys the app", Owner: "kien", Requests: reqs}
}

func stgAccess(name string) api.WorkloadAccessRequest {
	return api.WorkloadAccessRequest{Name: name, Server: "web-stg-1", Account: "deploy", Profile: "deploy-web", TTLSeconds: 300, Reason: "deploy staging"}
}

// enroll enrolls with token tok and returns the workload.
func (f *wlFx) enroll(tok string, req any) api.WorkloadResponse {
	f.t.Helper()
	return decode[api.WorkloadResponse](f.t, f.must(http.StatusOK, "POST", "/v1/workload/enroll", tok, req))
}

// adminWorkload reads the admin view of workload id (digests, votes).
func (f *wlFx) adminWorkload(id string) api.WorkloadResponse {
	f.t.Helper()
	return decode[api.WorkloadResponse](f.t, f.must(http.StatusOK, "GET", "/v1/admin/workloads/"+id, "admin", nil))
}

func (f *wlFx) accessOf(wl api.WorkloadResponse, name string) api.WorkloadAccessResponse {
	f.t.Helper()
	for _, a := range wl.Access {
		if a.Name == name {
			return a
		}
	}
	f.t.Fatalf("workload %s has no entry %s", wl.Name, name)
	return api.WorkloadAccessResponse{}
}

// approve approves entry name of workload id as admin tok with the digest of
// the current content, and returns the response.
func (f *wlFx) approve(tok, id, name, note string, narrow *api.WorkloadNarrowing) *httptest.ResponseRecorder {
	f.t.Helper()
	wl := f.adminWorkload(id)
	a := f.accessOf(wl, name)
	return f.do("POST", "/v1/admin/workloads/"+id+"/access/"+a.ID+"/approve", tok,
		api.WorkloadApproveRequest{Digest: a.Digest, Note: note, Narrow: narrow})
}

// activeWorkload enrolls the standard staging workload and has admin approve it.
func (f *wlFx) activeWorkload() api.WorkloadResponse {
	f.t.Helper()
	wl := f.enroll("gh-main", enrollReq("web-deploy", stgAccess("stg")))
	rec := f.approve("admin", wl.ID, "stg", "", nil)
	if rec.Code != http.StatusOK {
		f.t.Fatalf("approve: %d %s", rec.Code, rec.Body)
	}
	return f.adminWorkload(wl.ID)
}

// signReq builds a signed request with a fresh ephemeral key.
func (f *wlFx) signReq(access string, servers ...string) (api.WorkloadSignRequest, ssh.Signer) {
	f.t.Helper()
	key := signer(f.t)
	return f.signReqWith(key, access, servers...), key
}

func (f *wlFx) signReqWith(key ssh.Signer, access string, servers ...string) api.WorkloadSignRequest {
	f.t.Helper()
	ts := f.now.Unix()
	proof, err := api.Prove(key, api.WorkloadSignMessage(ts, access, servers, key.PublicKey()))
	if err != nil {
		f.t.Fatal(err)
	}
	return api.WorkloadSignRequest{Access: access, Servers: servers, SSHPublicKey: string(ssh.MarshalAuthorizedKey(key.PublicKey())), Timestamp: ts, Proof: proof}
}

func parseCert(t *testing.T, line string) *ssh.Certificate {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatal(err)
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		t.Fatalf("not a certificate: %T", pk)
	}
	return c
}

func (f *wlFx) revokedSerials() []uint64 {
	s, _ := f.store.RevokedSerials(context.Background(), f.now)
	return s
}

func (f *wlFx) auditActions(action string) []*registry.AuditEvent {
	evs, _ := f.store.QueryAudit(context.Background(), registry.AuditFilter{Actions: []string{action}, Limit: 500})
	return evs
}

var _ = strings.Contains
