package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

type accessFixture struct {
	srv   *Server
	h     http.Handler
	store *registry.MemoryStore
	now   time.Time
}

func newAccessFixture(t *testing.T) *accessFixture {
	t.Helper()
	pol := &policy.Config{Sensitive: []string{"root", "prod-*"}, RequiredACR: "2", SoftwareKeyDenied: []string{"prod-*"}}
	pol.Defaults()
	f := &accessFixture{store: registry.NewMemoryStore(), now: time.Now()}
	f.srv = &Server{
		Tokens: fakeTokens{
			"kien":   {Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "sshtrust-client", Groups: []string{"/ssh/dev-team"}, ACR: "2"},
			"lan":    {Subject: "u2", PreferredUsername: "lan", AuthorizedParty: "sshtrust-client", Groups: []string{"/ssh/ops"}},
			"admin":  {Subject: "a1", PreferredUsername: "admin", AuthorizedParty: "sshtrust-admin", Groups: []string{"/sshtrust/admins"}},
			"node":   {Subject: "sa1", PreferredUsername: "service-account-sshtrust-node-dev", AuthorizedParty: "sshtrust-node-dev"},
			"node2":  {Subject: "sa2", PreferredUsername: "service-account-sshtrust-node-db1", AuthorizedParty: "sshtrust-node-db1"},
			"nodeX":  {Subject: "saX", PreferredUsername: "service-account-sshtrust-node-x", AuthorizedParty: "sshtrust-node-x"},
			"spoof":  {Subject: "evil", PreferredUsername: "service-account-sshtrust-node-dev", AuthorizedParty: "sshtrust-node-dev"},
			"posing": {Subject: "u3", PreferredUsername: "mallory", AuthorizedParty: "sshtrust-node-dev"},
		},
		Issuer:     ca.NewLocalIssuerFromSigners(signer(t), signer(t)),
		Store:      f.store,
		Policy:     pol,
		AdminGroup: "/sshtrust/admins",
		// Required (config.Validate): admin endpoints take only tokens of
		// the admin portal's clients.
		AdminPortalClient: "sshtrust-admin",
		Now:               func() time.Time { return f.now },
	}
	pol.Hosts = []policy.HostRule{{Client: "sshtrust-node-dev", Subject: "sa1", Hostnames: []string{"*.dev.evg.internal"}}}
	f.relogin("admin")
	f.h = f.srv.Handler()
	return f
}

// relogin sets token's auth_time to now, as a fresh Keycloak login would:
// dangerous admin operations (reauth.go) need it.
func (f *accessFixture) relogin(token string) {
	f.srv.Tokens.(fakeTokens)[token].AuthTime = f.now.Unix()
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %T: %v (%s)", v, err, rec.Body)
	}
	return v
}

func (f *accessFixture) mustDo(t *testing.T, want int, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	rec := do(t, f.h, method, path, token, body)
	if rec.Code != want {
		t.Fatalf("%s %s as %s: got %d want %d: %s", method, path, token, rec.Code, want, rec.Body)
	}
	return rec
}

func (f *accessFixture) createServer(t *testing.T, req api.ServerRequest) api.ServerResponse {
	t.Helper()
	return decode[api.ServerResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", req))
}

func (f *accessFixture) createGrant(t *testing.T, req api.GrantRequest) api.GrantResponse {
	t.Helper()
	return decode[api.GrantResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/grants", "admin", req))
}

// enrollActive enrolls an unattested device for token's user and activates
// it. Whatever prot it declares, policy treats it as a software key.
func (f *accessFixture) enrollActive(t *testing.T, token string, prot registry.KeyProtection) (ssh.Signer, string) {
	t.Helper()
	return f.enrollDevice(t, token, prot, false)
}

// enrollAttested is enrollActive for a device whose attestation the CA
// verified (hardware-key privileges apply).
func (f *accessFixture) enrollAttested(t *testing.T, token string, prot registry.KeyProtection) (ssh.Signer, string) {
	t.Helper()
	return f.enrollDevice(t, token, prot, true)
}

func (f *accessFixture) enrollDevice(t *testing.T, token string, prot registry.KeyProtection, attested bool) (ssh.Signer, string) {
	t.Helper()
	device := signer(t)
	id, _ := f.srv.Tokens.(fakeTokens)[token]
	d := &registry.Device{
		ID: registry.DeviceID(device.PublicKey()), OwnerSub: id.Subject, OwnerUsername: id.PreferredUsername,
		Name: "laptop", Platform: registry.Linux, PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(device.PublicKey()))),
		KeyProtection: prot, Attested: attested, Status: registry.StatusActive, CreatedAt: f.now, LastSeenAt: f.now,
	}
	if err := f.store.CreateDevice(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return device, d.ID
}

// sign asks for a certificate on a fresh (software) user key.
func (f *accessFixture) sign(t *testing.T, token string, device ssh.Signer, deviceID string, principals []string) *httptest.ResponseRecorder {
	t.Helper()
	return f.signKey(t, token, device, deviceID, signer(t).PublicKey(), principals)
}

// issuedAt returns the clock reading at which LocalIssuer signed the
// authorized_keys-format cert: IssueUser sets ValidAfter to its now minus one
// minute, truncated to whole seconds. Use it instead of f.now, which the
// fixture captured earlier, when a test compares cert times with the server
// clock.
func issuedAt(t *testing.T, authorizedCert string) time.Time {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedCert))
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	c, ok := pk.(*ssh.Certificate)
	if !ok {
		t.Fatalf("not a certificate: %T", pk)
	}
	return time.Unix(int64(c.ValidAfter), 0).Add(time.Minute)
}

// signKey asks for a certificate on key, with a valid proof by device.
// Hardware-key privileges need key == the attested device key itself.
func (f *accessFixture) signKey(t *testing.T, token string, device ssh.Signer, deviceID string, key ssh.PublicKey, principals []string) *httptest.ResponseRecorder {
	t.Helper()
	ts := f.now.Unix()
	p, _ := api.Prove(device, api.SignMessage(ts, deviceID, key))
	return do(t, f.h, "POST", "/v1/ssh/sign", token, api.SignRequest{
		DeviceID: deviceID, SSHPublicKey: string(ssh.MarshalAuthorizedKey(key)),
		Principals: principals, Timestamp: ts, Proof: p,
	})
}

func (f *accessFixture) revoked(t *testing.T) []uint64 {
	t.Helper()
	s, err := f.store.RevokedSerials(context.Background(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

var sshd1 = api.ServerRequest{Name: "sshd-1", Hostname: "localhost", Port: 2222, Env: "dev",
	Accounts: []string{"ubuntu-dev", "deploy"}, NodeClient: "sshtrust-node-dev"}

func TestAdminEndpointsRequireAdmin(t *testing.T) {
	f := newAccessFixture(t)
	routes := []struct{ method, path string }{
		{"GET", "/v1/admin/servers"}, {"POST", "/v1/admin/servers"},
		{"GET", "/v1/admin/servers/0123456789abcdef0123456789abcdef"},
		{"PUT", "/v1/admin/servers/0123456789abcdef0123456789abcdef"},
		{"DELETE", "/v1/admin/servers/0123456789abcdef0123456789abcdef"},
		{"GET", "/v1/admin/grants"}, {"POST", "/v1/admin/grants"},
		{"DELETE", "/v1/admin/grants/0123456789abcdef0123456789abcdef"},
		{"GET", "/v1/admin/devices"}, {"GET", "/v1/admin/users"}, {"GET", "/v1/admin/users/kien/access"},
	}
	for _, rt := range routes {
		if rec := do(t, f.h, rt.method, rt.path, "", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s no token: %d", rt.method, rt.path, rec.Code)
		}
		if rec := do(t, f.h, rt.method, rt.path, "forged", nil); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s bad token: %d", rt.method, rt.path, rec.Code)
		}
		for _, tok := range []string{"kien", "node"} {
			if rec := do(t, f.h, rt.method, rt.path, tok, sshd1); rec.Code != http.StatusForbidden {
				t.Errorf("%s %s as %s: %d", rt.method, rt.path, tok, rec.Code)
			}
		}
	}
	if e := decode[api.ErrorResponse](t, do(t, f.h, "GET", "/v1/admin/servers", "forged", nil)); e.Error != "token không hợp lệ" {
		t.Errorf("401 message %q", e.Error)
	}
	if e := decode[api.ErrorResponse](t, do(t, f.h, "GET", "/v1/admin/servers", "kien", nil)); e.Error != "chỉ dành cho admin" {
		t.Errorf("403 message %q", e.Error)
	}
	if got, _ := f.store.ListServers(context.Background()); len(got) != 0 {
		t.Fatalf("non-admin created servers: %v", got)
	}
}

func TestAdminServerValidation(t *testing.T) {
	f := newAccessFixture(t)
	cases := map[string]api.ServerRequest{
		"name upper":        {Name: "SSHD", Hostname: "h", Env: "dev"},
		"name colon":        {Name: "a:b", Hostname: "h", Env: "dev"},
		"name too long":     {Name: strings.Repeat("a", 64), Hostname: "h", Env: "dev"},
		"hostname wildcard": {Name: "a", Hostname: "*.x.y", Env: "dev"},
		"hostname empty":    {Name: "a", Env: "dev"},
		"port":              {Name: "a", Hostname: "h", Port: 70000, Env: "dev"},
		"env":               {Name: "a", Hostname: "h", Env: "production"},
		"account bad":       {Name: "a", Hostname: "h", Env: "dev", Accounts: []string{"Root"}},
		"account colon":     {Name: "a", Hostname: "h", Env: "dev", Accounts: []string{"a:b"}},
		"account dup":       {Name: "a", Hostname: "h", Env: "dev", Accounts: []string{"x", "x"}},
		"account too long":  {Name: "a", Hostname: "h", Env: "dev", Accounts: []string{strings.Repeat("a", 33)}},
		"too many accounts": {Name: "a", Hostname: "h", Env: "dev", Accounts: manyAccounts(api.MaxAccountsPerServer + 1)},
		"description":       {Name: "a", Hostname: "h", Env: "dev", Description: strings.Repeat("x", api.MaxDescriptionLen+1)},
		"description ctrl":  {Name: "a", Hostname: "h", Env: "dev", Description: "a\x00b"},
		"node client":       {Name: "a", Hostname: "h", Env: "dev", NodeClient: "bad client"},
	}
	for name, req := range cases {
		if rec := do(t, f.h, "POST", "/v1/admin/servers", "admin", req); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body)
		}
	}
	// Unknown fields and oversize bodies are refused.
	rec := do(t, f.h, "POST", "/v1/admin/servers", "admin", map[string]any{"name": "a", "hostname": "h", "env": "dev", "admin": true})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d", rec.Code)
	}
	rec = do(t, f.h, "POST", "/v1/admin/servers", "admin", map[string]any{"name": "a", "hostname": "h", "env": "dev", "description": strings.Repeat("x", maxAdminBody)})
	if rec.Code != http.StatusBadRequest {
		t.Errorf("oversize: %d", rec.Code)
	}

	sv := f.createServer(t, sshd1)
	if sv.Port != 2222 || !slices.Equal(sv.Accounts, []string{"deploy", "ubuntu-dev"}) || len(sv.ID) != 32 {
		t.Fatalf("got %+v", sv)
	}
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", sshd1)
	def := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "Web1.Dev.Evg.Internal.", Env: "staging"})
	if def.Port != 22 || def.Hostname != "web1.dev.evg.internal" || len(def.Accounts) != 0 {
		t.Fatalf("got %+v", def)
	}
	f.mustDo(t, http.StatusNotFound, "GET", "/v1/admin/servers/nothex", "admin", nil)
	f.mustDo(t, http.StatusNotFound, "GET", "/v1/admin/servers/0123456789abcdef0123456789abcdef", "admin", nil)
	got := decode[api.ServerResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers/"+sv.ID, "admin", nil))
	if got.Name != "sshd-1" {
		t.Fatalf("got %+v", got)
	}
	list := decode[[]api.ServerResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/servers", "admin", nil))
	if len(list) != 2 || list[0].Name != "sshd-1" || list[1].Name != "web1" {
		t.Fatalf("got %+v", list)
	}
	// Rename is refused.
	ren := sshd1
	ren.Name = "sshd-2"
	f.mustDo(t, http.StatusBadRequest, "PUT", "/v1/admin/servers/"+sv.ID, "admin", ren)
	f.mustDo(t, http.StatusNotFound, "PUT", "/v1/admin/servers/0123456789abcdef0123456789abcdef", "admin", sshd1)
}

func manyAccounts(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("u%d", i)
	}
	return out
}

func TestAdminGrantValidation(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	past := f.now.Add(-time.Minute)
	far := f.now.Add(11 * 366 * 24 * time.Hour)
	cases := map[string]api.GrantRequest{
		"server id":        {ServerID: "x", Account: "deploy", SubjectType: "user", Subject: "kien"},
		"account regex":    {ServerID: sv.ID, Account: "Deploy", SubjectType: "user", Subject: "kien"},
		"account missing":  {ServerID: sv.ID, Account: "root", SubjectType: "user", Subject: "kien"},
		"subject type":     {ServerID: sv.ID, Account: "deploy", SubjectType: "team", Subject: "kien"},
		"user glob":        {ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kie*"},
		"user upper":       {ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "Kien"},
		"group path":       {ServerID: sv.ID, Account: "deploy", SubjectType: "group", Subject: "/ssh/dev-team"},
		"group glob":       {ServerID: sv.ID, Account: "deploy", SubjectType: "group", Subject: "dev-*"},
		"empty subject":    {ServerID: sv.ID, Account: "deploy", SubjectType: "user"},
		"expired":          {ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien", ExpiresAt: &past},
		"too far":          {ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien", ExpiresAt: &far},
		"reason too long":  {ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien", Reason: strings.Repeat("x", api.MaxReasonLen+1)},
		"reason ctrl char": {ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien", Reason: "\x1b[31m"},
	}
	for name, req := range cases {
		if rec := do(t, f.h, "POST", "/v1/admin/grants", "admin", req); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: got %d %s", name, rec.Code, rec.Body)
		}
	}
	f.mustDo(t, http.StatusNotFound, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: "0123456789abcdef0123456789abcdef", Account: "deploy", SubjectType: "user", Subject: "kien"})

	exp := f.now.Add(48 * time.Hour)
	g := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien.nguyen@evg.vn", ExpiresAt: &exp, Reason: "on-call"})
	if g.Principal != "sshd-1:deploy" || g.CreatedBy != "admin" || g.Expired || g.ExpiresAt == nil {
		t.Fatalf("got %+v", g)
	}
	f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/grants", "admin",
		api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien.nguyen@evg.vn"})
	// Same subject name as a group is a different grant.
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "group", Subject: "dev-team"})

	list := decode[[]api.GrantResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?subject_type=group", "admin", nil))
	if len(list) != 1 || list[0].Subject != "dev-team" || list[0].Server != "sshd-1" {
		t.Fatalf("got %+v", list)
	}
	list = decode[[]api.GrantResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?server_id="+sv.ID+"&subject=kien.nguyen@evg.vn", "admin", nil))
	if len(list) != 1 || list[0].ID != g.ID {
		t.Fatalf("got %+v", list)
	}
	// Subject filter is exact, never a prefix or glob.
	list = decode[[]api.GrantResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/grants?subject=kien", "admin", nil))
	if len(list) != 0 {
		t.Fatalf("got %+v", list)
	}
	f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/grants?server_id=zz", "admin", nil)
	f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/grants?subject_type=x", "admin", nil)
	f.mustDo(t, http.StatusNotFound, "DELETE", "/v1/admin/grants/0123456789abcdef0123456789abcdef", "admin", nil)
}

func TestSignIncludesGrantPrincipals(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: "group", Subject: "dev-team"})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "lan"})
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	rec := f.sign(t, "kien", device, devID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	sr := decode[api.SignResponse](t, rec)
	if !slices.Equal(sr.Principals, []string{"dev-team", "sshd-1:ubuntu-dev"}) {
		t.Fatalf("principals %v", sr.Principals)
	}
	// Requesting a principal granted to someone else yields nothing.
	if rec := f.sign(t, "kien", device, devID, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("foreign principal: %d %s", rec.Code, rec.Body)
	}
}

func TestSignProdGrantSoftwareKeyAndStepUp(t *testing.T) {
	f := newAccessFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "lan"})

	soft, softID := f.enrollActive(t, "kien", registry.KeySoftware)
	if rec := f.sign(t, "kien", soft, softID, []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("software key got prod principal: %d %s", rec.Code, rec.Body)
	}
	// Declaring tpm without verified attestation is no better than software.
	claimed, claimedID := f.enrollActive(t, "kien", registry.KeyTPM)
	if rec := f.sign(t, "kien", claimed, claimedID, []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("unattested tpm got prod principal: %d %s", rec.Code, rec.Body)
	}
	hw, hwID := f.enrollAttested(t, "kien", registry.KeyTPM)
	// M1: a key other than the attested device key is a software key, even
	// with a valid proof by the attested device.
	if rec := f.sign(t, "kien", hw, hwID, []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("other key on attested tpm got prod principal: %d %s", rec.Code, rec.Body)
	}
	rec := f.signKey(t, "kien", hw, hwID, hw.PublicKey(), []string{"db1:app"})
	if rec.Code != http.StatusOK {
		t.Fatalf("tpm: %d %s", rec.Code, rec.Body)
	}
	if sr := decode[api.SignResponse](t, rec); sr.ValidUntil.Sub(issuedAt(t, sr.Certificate)) > time.Hour+time.Minute {
		t.Fatalf("prod TTL too long: %v", sr.ValidUntil.Sub(issuedAt(t, sr.Certificate)))
	}
	// lan has no MFA (acr) -> step-up required.
	lanDev, lanID := f.enrollAttested(t, "lan", registry.KeyTPM)
	rec = f.signKey(t, "lan", lanDev, lanID, lanDev.PublicKey(), []string{"db1:app"})
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "step-up") {
		t.Fatalf("lan: %d %s", rec.Code, rec.Body)
	}
}

func TestRevocationPutsCertsOnKRL(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	other := f.createServer(t, api.ServerRequest{Name: "sshd-2", Hostname: "sshd-2.dev.evg.internal", Env: "dev", Accounts: []string{"ubuntu-dev"}})
	gUser := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	gLan := f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "lan"})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: "group", Subject: "dev-team"})
	f.createGrant(t, api.GrantRequest{ServerID: other.ID, Account: "ubuntu-dev", SubjectType: "group", Subject: "dev-team"})

	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	ld, lID := f.enrollActive(t, "lan", registry.KeyTPM)
	serialOf := func(rec *httptest.ResponseRecorder) uint64 {
		t.Helper()
		if rec.Code != http.StatusOK {
			t.Fatalf("sign: %d %s", rec.Code, rec.Body)
		}
		return decode[api.SignResponse](t, rec).Serial
	}
	kienDeploy := serialOf(f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}))
	lanDeploy := serialOf(f.sign(t, "lan", ld, lID, []string{"sshd-1:deploy"}))
	kienOther := serialOf(f.sign(t, "kien", kd, kID, []string{"sshd-2:ubuntu-dev"}))

	// 1. Deleting kien's user grant revokes only kien's cert with that principal.
	rr := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/grants/"+gUser.ID, "admin", nil))
	if rr.RevokedCerts != 1 || !slices.Equal(f.revoked(t), []uint64{kienDeploy}) {
		t.Fatalf("revoked %d %v", rr.RevokedCerts, f.revoked(t))
	}
	f.mustDo(t, http.StatusNotFound, "DELETE", "/v1/admin/grants/"+gUser.ID, "admin", nil)
	if rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}); rec.Code != http.StatusForbidden {
		t.Fatalf("revoked grant still signs: %d", rec.Code)
	}
	if gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{Subject: "lan"}); len(gs) != 1 || gs[0].ID != gLan.ID {
		t.Fatalf("lan grant must survive: %+v", gs)
	}

	// 2. Removing an account from the server revokes every cert carrying it.
	upd := sshd1
	upd.Accounts = []string{"ubuntu-dev"}
	ur := decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+sv.ID, "admin", upd))
	if !slices.Equal(ur.RemovedAccounts, []string{"deploy"}) || ur.RevokedCerts != 1 {
		t.Fatalf("update: %+v", ur)
	}
	if !slices.Contains(f.revoked(t), lanDeploy) {
		t.Fatalf("lan cert not revoked: %v", f.revoked(t))
	}
	if gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{ServerID: sv.ID, Subject: "lan"}); len(gs) != 0 {
		t.Fatalf("grant on removed account survived: %+v", gs)
	}

	// 3. Deleting a server revokes certs for all its principals, and nothing else.
	kienBoth := serialOf(f.sign(t, "kien", kd, kID, nil)) // dev-team, sshd-1:ubuntu-dev, sshd-2:ubuntu-dev
	dr := decode[api.RevocationResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+other.ID, "admin", nil))
	if dr.RevokedCerts != 2 || !slices.Contains(f.revoked(t), kienOther) || !slices.Contains(f.revoked(t), kienBoth) {
		t.Fatalf("delete server: %+v %v", dr, f.revoked(t))
	}
	f.mustDo(t, http.StatusNotFound, "GET", "/v1/admin/servers/"+other.ID, "admin", nil)
	if gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{ServerID: other.ID}); len(gs) != 0 {
		t.Fatalf("grants of deleted server survived: %+v", gs)
	}
}

func TestMyServersFiltered(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app", "root"}, Description: "Postgres chính"})
	hidden := f.createServer(t, api.ServerRequest{Name: "secret", Hostname: "secret.dev.evg.internal", Env: "dev", Accounts: []string{"x"}})
	exp := f.now.Add(time.Hour)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: "group", Subject: "dev-team"})
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: "user", Subject: "kien", ExpiresAt: &exp})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "root", SubjectType: "user", Subject: "kien"})
	f.createGrant(t, api.GrantRequest{ServerID: hidden.ID, Account: "x", SubjectType: "user", Subject: "lan"})
	short := f.now.Add(time.Minute)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien", ExpiresAt: &short})
	f.now = f.now.Add(2 * time.Minute) // the "deploy" grant is now expired

	f.mustDo(t, http.StatusUnauthorized, "GET", "/v1/servers", "", nil)
	out := decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "kien", nil))
	if len(out) != 2 || out[0].Name != "db1" || out[1].Name != "sshd-1" {
		t.Fatalf("got %+v", out)
	}
	root := out[0].Accounts
	if len(root) != 1 || root[0].Principal != "db1:root" || !root[0].Sensitive || !root[0].HardwareKeyRequired || root[0].Via != "user" {
		t.Fatalf("db1: %+v", root)
	}
	ud := out[1].Accounts
	if len(ud) != 1 || ud[0].Account != "ubuntu-dev" || ud[0].Via != "user" || ud[0].ExpiresAt != nil || ud[0].Sensitive {
		t.Fatalf("sshd-1: %+v", ud)
	}
	out = decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers?q=POSTGRES", "kien", nil))
	if len(out) != 1 || out[0].Name != "db1" {
		t.Fatalf("q: %+v", out)
	}
	f.mustDo(t, http.StatusBadRequest, "GET", "/v1/servers?q="+strings.Repeat("a", api.MaxQueryLen+1), "kien", nil)
	out = decode[[]api.MyServer](t, f.mustDo(t, http.StatusOK, "GET", "/v1/servers", "admin", nil))
	if len(out) != 0 {
		t.Fatalf("admin has no grants: %+v", out)
	}
}

func TestNodePrincipals(t *testing.T) {
	f := newAccessFixture(t)
	f.createServer(t, sshd1)
	// H1: one node_client serves one server; sharing it is refused (409),
	// on create and on update.
	shared := api.ServerRequest{Name: "sshd-3", Hostname: "sshd-3.dev.evg.internal", Env: "prod", Accounts: []string{"a", "b"}, NodeClient: "sshtrust-node-dev"}
	rec := f.mustDo(t, http.StatusConflict, "POST", "/v1/admin/servers", "admin", shared)
	if !strings.Contains(rec.Body.String(), "mỗi node_client chỉ được gắn một server") {
		t.Fatalf("409 message: %s", rec.Body)
	}
	shared.NodeClient = ""
	s3 := f.createServer(t, shared)
	shared.NodeClient = "sshtrust-node-dev"
	f.mustDo(t, http.StatusConflict, "PUT", "/v1/admin/servers/"+s3.ID, "admin", shared)
	f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}, NodeClient: "sshtrust-node-db1"})
	f.createServer(t, api.ServerRequest{Name: "orphan", Hostname: "orphan.dev.evg.internal", Env: "dev", Accounts: []string{"app"}})

	out := decode[api.NodePrincipalsResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "node", nil))
	if len(out.Servers) != 1 || out.Servers[0].Name != "sshd-1" {
		t.Fatalf("got %+v", out)
	}
	if got := out.Servers[0].Accounts["ubuntu-dev"]; !slices.Equal(got, []string{"sshd-1:ubuntu-dev"}) {
		t.Fatalf("got %+v", out.Servers[0])
	}
	out = decode[api.NodePrincipalsResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "node2", nil))
	if len(out.Servers) != 1 || out.Servers[0].Name != "db1" {
		t.Fatalf("got %+v", out)
	}
	rec = f.mustDo(t, http.StatusOK, "GET", "/v1/node/principals", "nodeX", nil)
	if strings.TrimSpace(rec.Body.String()) != `{"servers":[]}` {
		t.Fatalf("empty node: %s", rec.Body)
	}
	for _, tok := range []string{"kien", "admin", "posing", "spoof"} {
		f.mustDo(t, http.StatusForbidden, "GET", "/v1/node/principals", tok, nil)
	}
	f.mustDo(t, http.StatusUnauthorized, "GET", "/v1/node/principals", "", nil)
}

func TestAdminDevicesAndUsers(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	f.createGrant(t, api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"})
	kd, kID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.enrollActive(t, "lan", registry.KeyTPM)
	_ = f.store.SetDeviceStatus(context.Background(), kID, registry.StatusPending)
	_ = f.store.SetDeviceStatus(context.Background(), kID, registry.StatusActive)
	if rec := f.sign(t, "kien", kd, kID, []string{"sshd-1:deploy"}); rec.Code != http.StatusOK {
		t.Fatalf("sign: %d", rec.Code)
	}

	all := decode[[]api.DeviceResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices", "admin", nil))
	if len(all) != 2 || all[0].OwnerUsername == "" || all[0].OwnerSub == "" {
		t.Fatalf("got %+v", all)
	}
	mine := decode[[]api.DeviceResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/devices?owner=kien&status=active", "admin", nil))
	if len(mine) != 1 || mine[0].ID != kID {
		t.Fatalf("got %+v", mine)
	}
	f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/devices?status=weird", "admin", nil)
	// The user endpoint never exposes owner fields.
	own := f.mustDo(t, http.StatusOK, "GET", "/v1/devices", "kien", nil)
	if strings.Contains(own.Body.String(), "owner_") {
		t.Fatalf("owner fields leaked: %s", own.Body)
	}

	users := decode[[]api.UserSummary](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users", "admin", nil))
	if len(users) != 2 || users[0].Username != "kien" || users[0].Devices != 1 || users[0].ActiveDevices != 1 {
		t.Fatalf("got %+v", users)
	}
	acc := decode[api.UserAccessResponse](t, f.mustDo(t, http.StatusOK, "GET", "/v1/admin/users/kien/access", "admin", nil))
	if !slices.Equal(acc.Subs, []string{"u1"}) || len(acc.Grants) != 1 || acc.Grants[0].Principal != "sshd-1:deploy" ||
		len(acc.LiveCerts) != 1 || !slices.Contains(acc.LiveCerts[0].Principals, "sshd-1:deploy") {
		t.Fatalf("got %+v", acc)
	}
	f.mustDo(t, http.StatusBadRequest, "GET", "/v1/admin/users/Bad%20Name/access", "admin", nil)
}

func TestCORS(t *testing.T) {
	f := newAccessFixture(t)
	f.srv.CORSOrigins = []string{"https://admin.evg.vn"}
	h := f.srv.Handler()
	preflight := func(origin string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("OPTIONS", "/v1/admin/servers", nil)
		req.Header.Set("Origin", origin)
		req.Header.Set("Access-Control-Request-Method", "POST")
		req.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	rec := preflight("https://admin.evg.vn")
	if rec.Code != http.StatusNoContent || rec.Header().Get("Access-Control-Allow-Origin") != "https://admin.evg.vn" ||
		!strings.Contains(rec.Header().Get("Access-Control-Allow-Headers"), "Authorization") ||
		rec.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("preflight: %d %v", rec.Code, rec.Header())
	}
	for _, o := range []string{"https://evil.example", "https://admin.evg.vn.evil.example", "http://admin.evg.vn", "null"} {
		if rec := preflight(o); rec.Code != http.StatusForbidden || rec.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("preflight %s: %d %v", o, rec.Code, rec.Header())
		}
	}
	// Actual request: header only for the allowed origin; auth still enforced.
	req := httptest.NewRequest("GET", "/v1/admin/servers", nil)
	req.Header.Set("Origin", "https://admin.evg.vn")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized || rec.Header().Get("Access-Control-Allow-Origin") != "https://admin.evg.vn" ||
		rec.Header().Get("Access-Control-Expose-Headers") != "X-SSHTrust-Truncated, X-SSHTrust-Next-Cursor, X-Next-Cursor, X-Total-Count, WWW-Authenticate" {
		t.Fatalf("get: %d %v", rec.Code, rec.Header())
	}
	if e := decode[api.ErrorResponse](t, rec); e.Error != "thiếu bearer token" {
		t.Fatalf("401 message %q", e.Error)
	}
	req.Header.Set("Origin", "https://evil.example")
	req.Header.Set("Authorization", "Bearer admin")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Expose-Headers") != "" {
		t.Fatalf("evil origin got CORS header: %v", rec.Header())
	}
	// CORS disabled by default.
	off := newAccessFixture(t)
	req = httptest.NewRequest("OPTIONS", "/v1/admin/servers", nil)
	req.Header.Set("Origin", "https://admin.evg.vn")
	req.Header.Set("Access-Control-Request-Method", "GET")
	rec = httptest.NewRecorder()
	off.h.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Code == http.StatusNoContent {
		t.Fatalf("CORS must be off by default: %d %v", rec.Code, rec.Header())
	}
}

func TestSeedFromDevConfigIdempotent(t *testing.T) {
	_, file, _, _ := runtime.Caller(0)
	raw, err := os.ReadFile(filepath.Join(filepath.Dir(file), "..", "..", "configs", "ca.dev.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The dev file leaves the required keycloak.admin_portal_client to
	// `make real-config`, which inserts it after keycloak.audience.
	body := string(raw)
	if !strings.Contains(body, "\n  admin_portal_client:") {
		body = strings.Replace(body, "\n  audience:", "\n  admin_portal_client: sshtrust-admin\n  audience:", 1)
	}
	p := filepath.Join(t.TempDir(), "ca.yaml")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	f := newAccessFixture(t)
	for i := 0; i < 2; i++ {
		if err := f.srv.ApplySeed(context.Background(), cfg.Seed); err != nil {
			t.Fatal(err)
		}
	}
	svs, _ := f.store.ListServers(context.Background())
	if len(svs) != 1 || svs[0].Name != "sshd-1" || svs[0].Port != 2222 || svs[0].NodeClient != "sshtrust-node-dev" {
		t.Fatalf("servers %+v", svs)
	}
	gs, _ := f.store.ListGrants(context.Background(), registry.GrantFilter{})
	if len(gs) != 1 || gs[0].Subject != "dev-team" || gs[0].SubjectType != registry.SubjectGroup || gs[0].CreatedBy != "seed" {
		t.Fatalf("grants %+v", gs)
	}
	id := &authn.Identity{Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}}
	acc, _ := f.srv.accessOf(context.Background(), id, nil, f.now)
	if len(acc) != 1 || acc[0].Principal != "sshd-1:ubuntu-dev" {
		t.Fatalf("access %+v", acc)
	}
	bad := config.Seed{Grants: []config.SeedGrant{{Server: "nope", Account: "x", SubjectType: "user", Subject: "a"}}}
	if err := f.srv.ApplySeed(context.Background(), bad); err == nil {
		t.Fatal("seed with unknown server must fail")
	}
}
