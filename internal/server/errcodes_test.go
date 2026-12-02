package server

import (
	"context"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// wantErr checks status, the specific code and the exact params of an error
// response. The Vietnamese message must stay present: older clients show it.
func wantErr(t *testing.T, name string, rec *httptest.ResponseRecorder, status int, code string, params map[string]string) {
	t.Helper()
	if rec.Code != status {
		t.Errorf("%s: status %d, want %d: %s", name, rec.Code, status, rec.Body)
		return
	}
	e := decode[api.ErrorResponse](t, rec)
	if e.Code != code || e.Error == "" {
		t.Errorf("%s: code %q (error %q), want %q", name, e.Code, e.Error, code)
	}
	if len(params) == 0 && len(e.Params) != 0 || len(params) != 0 && !maps.Equal(e.Params, params) {
		t.Errorf("%s: params %v, want %v", name, e.Params, params)
	}
}

// The seven reasons an end user meets on POST /v1/ssh/sign each have their
// own code, with the HTTP status unchanged (403).
func TestSignRefusalCodes(t *testing.T) {
	f := newAccessFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "lan"})
	ctx := context.Background()
	bg := map[string]string{"hardware_backed": "false"}

	// 1. device not active (pending, then revoked), with its status.
	dev, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	for _, st := range []registry.DeviceStatus{registry.StatusPending, registry.StatusRevoked} {
		if err := f.store.SetDeviceStatus(ctx, devID, st); err != nil {
			t.Fatal(err)
		}
		wantErr(t, "status "+string(st), f.sign(t, "kien", dev, devID, nil), 403, api.ErrCodeDeviceNotActive, map[string]string{"status": string(st)})
	}
	// 2. unknown device.
	wantErr(t, "unknown device", f.sign(t, "kien", dev, strings.Repeat("ab", 16), nil), 403, api.ErrCodeUnknownDevice, nil)
	// 3. another user's device.
	other, otherID := f.enrollActive(t, "kien", registry.KeyTPM)
	wantErr(t, "another user's device", f.sign(t, "lan", other, otherID, nil), 403, api.ErrCodeDeviceNotOwned, nil)
	// 4. step-up: lan has no MFA (acr), asks a prod principal with a hardware key.
	lanDev, lanID := f.enrollAttested(t, "lan", registry.KeyTPM)
	wantErr(t, "step-up", f.signKey(t, "lan", lanDev, lanID, lanDev.PublicKey(), []string{"db1:app"}), 403, api.ErrCodeStepUpRequired, nil)
	// 5. no principal: a principal nobody granted, and a software key asking
	// a prod principal (hardware_backed tells the client which it was).
	wantErr(t, "principal beyond grants", f.sign(t, "kien", other, otherID, []string{"sshd-1:deploy"}), 403, api.ErrCodeNoPrincipals, bg)
	soft, softID := f.enrollActive(t, "kien", registry.KeySoftware)
	wantErr(t, "software key on prod", f.sign(t, "kien", soft, softID, []string{"db1:app"}), 403, api.ErrCodeNoPrincipals, bg)
	hw, hwID := f.enrollAttested(t, "kien", registry.KeyTPM)
	wantErr(t, "no principal on a hardware key", f.signKey(t, "kien", hw, hwID, hw.PublicKey(), []string{"sshd-1:deploy"}), 403, api.ErrCodeNoPrincipals,
		map[string]string{"hardware_backed": "true"})
	// 6. attestation required: enforce, device without platform attestation.
	f.srv.Policy.RequireAttestation = "enforce"
	wantErr(t, "enforce", f.sign(t, "kien", other, otherID, nil), 403, api.ErrCodeAttestationRequired, nil)
	f.srv.Policy.RequireAttestation = ""
	// Success keeps working: refusals did not change the decision.
	if rec := f.signKey(t, "kien", hw, hwID, hw.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusOK {
		t.Fatalf("hardware key on prod: %d %s", rec.Code, rec.Body)
	}
}

func TestSignProofAndInputCodes(t *testing.T) {
	f := newAccessFixture(t)
	dev, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	key := signer(t).PublicKey()
	post := func(body api.SignRequest) *httptest.ResponseRecorder {
		return do(t, f.h, "POST", "/v1/ssh/sign", "kien", body)
	}
	signedAt := func(ts int64, by ssh.Signer) api.SignRequest {
		p, _ := api.Prove(by, api.SignMessage(ts, devID, key))
		return api.SignRequest{DeviceID: devID, SSHPublicKey: string(ssh.MarshalAuthorizedKey(key)), Timestamp: ts, Proof: p}
	}
	skew := map[string]string{"max_skew_seconds": strconv.Itoa(int(api.MaxClockSkew / time.Second))}

	// Clock skew is its own code, whichever direction.
	wantErr(t, "old proof", post(signedAt(f.now.Add(-time.Hour).Unix(), dev)), 403, api.ErrCodeProofClockSkew, skew)
	wantErr(t, "future proof", post(signedAt(f.now.Add(time.Hour).Unix(), dev)), 403, api.ErrCodeProofClockSkew, skew)
	// Right time, wrong signer / garbage proof: invalid.
	wantErr(t, "other key's proof", post(signedAt(f.now.Unix(), signer(t))), 403, api.ErrCodeProofInvalid, nil)
	bad := signedAt(f.now.Unix(), dev)
	bad.Proof = "not-base64!"
	wantErr(t, "garbage proof", post(bad), 403, api.ErrCodeProofInvalid, nil)
	// Inputs checked before the device is looked up.
	notKey := signedAt(f.now.Unix(), dev)
	notKey.SSHPublicKey = "ssh-rsa AAAA"
	wantErr(t, "not a P-256 key", post(notKey), 400, api.ErrCodeInvalidPublicKey, map[string]string{"field": "ssh_public_key"})
	many := signedAt(f.now.Unix(), dev)
	for i := range 40 {
		many.Principals = append(many.Principals, "p"+strconv.Itoa(i))
	}
	wantErr(t, "too many principals", post(many), 400, api.ErrCodeTooManyPrincipals, map[string]string{"max": strconv.Itoa(maxRequestedPrincipals)})
	spaced := signedAt(f.now.Unix(), dev)
	spaced.Principals = []string{"a b"}
	wantErr(t, "principal with space", post(spaced), 400, api.ErrCodePrincipalInvalid, map[string]string{"max_len": strconv.Itoa(maxPrincipalLen)})
	// Body that is not JSON stays the generic code.
	rec := do(t, f.h, "POST", "/v1/ssh/sign", "kien", "{")
	wantErr(t, "bad json", rec, 400, api.ErrCodeBadRequest, nil)
}

func TestEnrollAndDeviceCodes(t *testing.T) {
	f := newAccessFixture(t)
	enroll := func(dev ssh.Signer, mut func(*api.EnrollRequest)) *httptest.ResponseRecorder {
		ts := f.now.Unix()
		p, _ := api.Prove(dev, api.EnrollMessage(ts, dev.PublicKey()))
		req := api.EnrollRequest{Name: "laptop", Platform: "linux", DevicePublicKey: string(ssh.MarshalAuthorizedKey(dev.PublicKey())),
			KeyProtection: "software", Timestamp: ts, Proof: p}
		if mut != nil {
			mut(&req)
		}
		return do(t, f.h, "POST", "/v1/devices", "kien", req)
	}
	d1 := signer(t)
	if rec := enroll(d1, nil); rec.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	wantErr(t, "again", enroll(d1, nil), 409, api.ErrCodeDeviceExists, nil)
	wantErr(t, "bad key", enroll(signer(t), func(r *api.EnrollRequest) { r.DevicePublicKey = "ssh-rsa AAAA" }), 400, api.ErrCodeInvalidPublicKey,
		map[string]string{"field": "device_public_key"})
	// The skew is checked before the signature, so a stale timestamp is a
	// clock problem the user can fix, not a "bad proof".
	wantErr(t, "old timestamp", enroll(signer(t), func(r *api.EnrollRequest) { r.Timestamp = f.now.Add(-time.Hour).Unix() }),
		400, api.ErrCodeProofClockSkew, map[string]string{"max_skew_seconds": strconv.Itoa(int(api.MaxClockSkew / time.Second))})
	wantErr(t, "wrong signer", enroll(signer(t), func(r *api.EnrollRequest) {
		other := signer(t)
		r.Proof, _ = api.Prove(other, api.EnrollMessage(r.Timestamp, other.PublicKey()))
	}), 400, api.ErrCodeProofInvalid, nil)
	wantErr(t, "platform", enroll(signer(t), func(r *api.EnrollRequest) { r.Platform = "beos" }), 400, api.ErrCodeUnknownPlatform, nil)
	wantErr(t, "key protection", enroll(signer(t), func(r *api.EnrollRequest) { r.KeyProtection = "magic" }), 400, api.ErrCodeInvalidKeyProtection, nil)
}

func TestEnrollPendingLimitAndDeviceEndpointCodes(t *testing.T) {
	f := newAccessFixture(t)
	enroll := func(dev ssh.Signer) *httptest.ResponseRecorder {
		ts := f.now.Unix()
		p, _ := api.Prove(dev, api.EnrollMessage(ts, dev.PublicKey()))
		return do(t, f.h, "POST", "/v1/devices", "kien", api.EnrollRequest{Name: "laptop", Platform: "linux",
			DevicePublicKey: string(ssh.MarshalAuthorizedKey(dev.PublicKey())), KeyProtection: "software", Timestamp: ts, Proof: p})
	}
	f.srv.Limits = Limits{EnrollPerHour: 1000}
	var first api.DeviceResponse
	for i := range maxPendingDevicesPerOwner {
		rec := enroll(signer(t))
		if rec.Code != http.StatusCreated {
			t.Fatalf("enroll %d: %d %s", i, rec.Code, rec.Body)
		}
		if i == 0 {
			first = decode[api.DeviceResponse](t, rec)
		}
	}
	wantErr(t, "pending limit", enroll(signer(t)), 409, api.ErrCodeTooManyPendingDevices, map[string]string{"max": strconv.Itoa(maxPendingDevicesPerOwner)})

	// Device endpoints: unknown, someone else's, approve when not pending.
	wantErr(t, "revoke unknown", do(t, f.h, "POST", "/v1/devices/"+strings.Repeat("cd", 16)+"/revoke", "kien", nil), 404, api.ErrCodeDeviceNotFound, nil)
	wantErr(t, "revoke other's", do(t, f.h, "POST", "/v1/devices/"+first.ID+"/revoke", "lan", nil), 403, api.ErrCodeDeviceNotOwned, nil)
	wantErr(t, "approve unknown", do(t, f.h, "POST", "/v1/admin/devices/"+strings.Repeat("cd", 16)+"/approve", "admin", nil), 404, api.ErrCodeDeviceNotFound, nil)
	f.mustDo(t, http.StatusNoContent, "POST", "/v1/admin/devices/"+first.ID+"/approve", "admin", nil)
	wantErr(t, "approve twice", do(t, f.h, "POST", "/v1/admin/devices/"+first.ID+"/approve", "admin", nil), 409, api.ErrCodeDeviceNotPending,
		map[string]string{"status": "active"})
}

func TestAuthAndAdminAccessCodes(t *testing.T) {
	f := newAccessFixture(t)
	wantErr(t, "no token", do(t, f.h, "GET", "/v1/devices", "", nil), 401, api.ErrCodeTokenMissing, nil)
	wantErr(t, "bad token", do(t, f.h, "GET", "/v1/devices", "forged", nil), 401, api.ErrCodeTokenInvalid, nil)
	wantErr(t, "not admin", do(t, f.h, "GET", "/v1/admin/servers", "kien", nil), 403, api.ErrCodeAdminOnly, nil)
	f.srv.Tokens.(fakeTokens)["cli-admin"] = &authn.Identity{Subject: "a2", PreferredUsername: "admin2", AuthorizedParty: "sshtrust-client", Groups: []string{"/sshtrust/admins"}}
	wantErr(t, "admin via the CLI client", do(t, f.h, "GET", "/v1/admin/servers", "cli-admin", nil), 403, api.ErrCodeAdminPortalOnly,
		map[string]string{"client": "sshtrust-client"})
	wantErr(t, "service account on a user endpoint", do(t, f.h, "GET", "/v1/devices", "node", nil), 403, api.ErrCodeServiceAccountToken, nil)
}

func TestServerAndGrantCodes(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, sshd1)
	post := func(path string, body any) *httptest.ResponseRecorder { return do(t, f.h, "POST", path, "admin", body) }
	wantErr(t, "server exists", post("/v1/admin/servers", api.ServerRequest{Name: "sshd-1", Hostname: "x.dev.evg.internal", Env: "dev", Accounts: []string{"a"}}),
		409, api.ErrCodeServerExists, map[string]string{"name": "sshd-1"})
	dup := sshd1
	dup.Name, dup.Hostname = "sshd-9", "sshd-9.dev.evg.internal"
	wantErr(t, "node_client in use", post("/v1/admin/servers", dup), 409, api.ErrCodeNodeClientInUse, map[string]string{"node_client": "sshtrust-node-dev"})
	clash := api.ServerRequest{Name: "sshd-8", Hostname: sshd1.Hostname, Env: "dev", Accounts: []string{"a"}, NodeClient: "sshtrust-node-8"}
	wantErr(t, "hostname in use", post("/v1/admin/servers", clash), 409, api.ErrCodeHostnameInUse, map[string]string{"hostname": "localhost", "server": "sshd-1"})
	tooMany := api.ServerRequest{Name: "big", Hostname: "big.dev.evg.internal", Env: "dev"}
	for i := range api.MaxAccountsPerServer + 1 {
		tooMany.Accounts = append(tooMany.Accounts, "a"+strconv.Itoa(i))
	}
	wantErr(t, "too many accounts", post("/v1/admin/servers", tooMany), 400, api.ErrCodeTooManyAccounts, map[string]string{"max": strconv.Itoa(api.MaxAccountsPerServer)})
	missing := "0123456789abcdef0123456789abcdef"
	wantErr(t, "server not found", do(t, f.h, "GET", "/v1/admin/servers/"+missing, "admin", nil), 404, api.ErrCodeServerNotFound, nil)
	wantErr(t, "server id malformed", do(t, f.h, "GET", "/v1/admin/servers/zz", "admin", nil), 404, api.ErrCodeServerNotFound, nil)
	wantErr(t, "rename", do(t, f.h, "PUT", "/v1/admin/servers/"+sv.ID, "admin",
		api.ServerRequest{Name: "other", Hostname: "localhost", Port: 2222, Env: "dev", Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-dev"}),
		400, api.ErrCodeServerRenameForbidden, nil)

	g := api.GrantRequest{ServerID: sv.ID, Account: "deploy", SubjectType: "user", Subject: "kien"}
	f.createGrant(t, g)
	wantErr(t, "grant exists", post("/v1/admin/grants", g), 409, api.ErrCodeGrantExists, nil)
	noAcct := g
	noAcct.Account = "nobody"
	wantErr(t, "account not on server", post("/v1/admin/grants", noAcct), 400, api.ErrCodeAccountNotOnServer, map[string]string{"server": "sshd-1", "account": "nobody"})
	root := api.GrantRequest{ServerID: sv.ID, Account: "root", SubjectType: "everyone"}
	wantErr(t, "everyone on root", post("/v1/admin/grants", root), 400, api.ErrCodeEveryoneSensitive, map[string]string{"account": "root"})
	wantErr(t, "grant not found", do(t, f.h, "DELETE", "/v1/admin/grants/"+missing, "admin", nil), 404, api.ErrCodeGrantNotFound, nil)
	wantErr(t, "group not found", do(t, f.h, "GET", "/v1/admin/server-groups/"+missing, "admin", nil), 404, api.ErrCodeServerGroupNotFound, nil)
	grp := api.ServerGroupRequest{Name: "web"}
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/server-groups", "admin", grp)
	wantErr(t, "group exists", post("/v1/admin/server-groups", grp), 409, api.ErrCodeServerGroupExists, map[string]string{"name": "web"})
}

// A generic validation failure keeps the generic code and no params.
func TestGenericRefusalsKeepGenericCodes(t *testing.T) {
	f := newAccessFixture(t)
	wantErr(t, "bad grant", do(t, f.h, "POST", "/v1/admin/grants", "admin", api.GrantRequest{ServerID: "zz"}), 400, api.ErrCodeBadRequest, nil)
	wantErr(t, "bad filter", do(t, f.h, "GET", "/v1/admin/grants?server_id=zz", "admin", nil), 400, api.ErrCodeBadRequest, nil)
}

func TestRateLimitCodesCarryRetryAfter(t *testing.T) {
	e := newAuthFailEnv(t, Limits{AuthFailedPerMinute: 1})
	e.req("203.0.113.9", "x")
	rec := e.req("203.0.113.9", "x")
	wantErr(t, "auth failures", rec, 429, api.ErrCodeAuthRateLimited, map[string]string{"retry_after_seconds": "60"})
	if rec.Header().Get("Retry-After") != "60" {
		t.Fatalf("Retry-After %q", rec.Header().Get("Retry-After"))
	}
	f := newAccessFixture(t)
	f.srv.Limits = Limits{SignPerMinute: 1}
	f.srv.lim = nil
	f.h = f.srv.Handler()
	dev, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	f.sign(t, "kien", dev, devID, nil)
	rec = f.sign(t, "kien", dev, devID, nil)
	wantErr(t, "sign rate limit", rec, 429, api.ErrCodeTooManyRequests, map[string]string{"retry_after_seconds": "60"})
}

func TestErrorParamsAreBoundedAndCleaned(t *testing.T) {
	long := strings.Repeat("é", 400) // 2 bytes each
	in := map[string]string{"a": "x\x1b[31mred\x00\n", "b": long, "bad": "ab\xffcd"}
	for i := range 20 {
		in["k"+strconv.Itoa(i)] = "v"
	}
	out := cleanParams(in)
	if len(out) != maxErrParams {
		t.Fatalf("%d params, want at most %d", len(out), maxErrParams)
	}
	for k, v := range out {
		if len(v) > maxErrParamLen || strings.ContainsAny(v, "\x1b\x00\n\xff") {
			t.Errorf("param %s not cleaned: %q", k, v)
		}
	}
	if got := cleanParams(map[string]string{"a": "x\x1b[31mred", "b": "é" + strings.Repeat("a", 300)}); got["a"] != "x[31mred" ||
		len(got["b"]) != maxErrParamLen || !utf8.ValidString(got["b"]) {
		t.Errorf("control characters not removed or value not cut on a rune boundary: %q", got)
	}
	if cleanParams(nil) != nil || cleanParams(map[string]string{}) != nil {
		t.Error("an empty set must be omitted from the response")
	}
}

// An empty code falls back to the generic code of the HTTP status.
func TestWriteErrParamsDefaultsToStatusCode(t *testing.T) {
	rec := httptest.NewRecorder()
	writeErrParams(rec, http.StatusBadGateway, "", "m", nil)
	if e := decode[api.ErrorResponse](t, rec); e.Code != api.ErrCodeBadGateway || e.Params != nil {
		t.Fatalf("%+v", e)
	}
}

func TestHostSignRefusalCodes(t *testing.T) {
	srv, _, _ := hostServer(t)
	h := srv.Handler()
	key := signer(t)
	now := time.Now().Unix()
	post := func(token string, body any) *httptest.ResponseRecorder {
		return do(t, h, "POST", "/v1/hosts/sign", token, body)
	}
	good := []string{"db1.prod.evg.internal"}

	wantErr(t, "human token", post("user", hostReq(t, key, good, now)), 403, api.ErrCodeNotNodeIdentity, nil)
	wantErr(t, "node outside policy.hosts", post("other-node", hostReq(t, key, good, now)), 403, api.ErrCodeNodeUnknown, nil)
	wantErr(t, "hostname outside the node's scope", post("node", hostReq(t, key, []string{"db1.dev.evg.internal"}, now)), 403, api.ErrCodeHostnameNotAllowed, nil)
	wantErr(t, "invalid hostname", post("node", hostReq(t, key, []string{"bad host"}, now)), 403, api.ErrCodeHostnameInvalid, nil)
	wantErr(t, "no hostnames", post("node", hostReq(t, key, nil, now)), 403, api.ErrCodeNoHostnames, nil)
	var many []string
	for i := range policy.MaxHostnames + 1 {
		many = append(many, "h"+strconv.Itoa(i)+".prod.evg.internal")
	}
	wantErr(t, "too many hostnames", post("node", hostReq(t, key, many, now)), 403, api.ErrCodeTooManyHostnames,
		map[string]string{"max": strconv.Itoa(policy.MaxHostnames)})
	skew := map[string]string{"max_skew_seconds": strconv.Itoa(int(api.MaxClockSkew / time.Second))}
	wantErr(t, "stale proof", post("node", hostReq(t, key, good, now-3600)), 403, api.ErrCodeProofClockSkew, skew)
	forged := hostReq(t, key, good, now)
	forged.Hostnames = []string{"db2.prod.evg.internal"} // proof covers db1 only
	wantErr(t, "proof over other hostnames", post("node", forged), 403, api.ErrCodeProofInvalid, nil)
	badKey := hostReq(t, key, good, now)
	badKey.HostPublicKey = "ssh-rsa AAAA"
	wantErr(t, "unparsable key", post("node", badKey), 400, api.ErrCodeInvalidPublicKey, map[string]string{"field": "host_public_key"})
}

// A node bound to a registry server and verified against it (no pinned sub
// here) gets the server's name with a refusal about that server's entry (its
// own server: nothing about other servers).
func TestHostSignRegistryRefusalCarriesServerName(t *testing.T) {
	f := newAccessFixture(t)
	sv := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"a"}, NodeClient: "sshtrust-node-web1"})
	f.srv.Tokens.(fakeTokens)["node-web1"] = &authn.Identity{Subject: "saw", PreferredUsername: "service-account-sshtrust-node-web1", AuthorizedParty: "sshtrust-node-web1"}
	// host_allow is empty in this fixture: the registry path is off.
	key := signer(t)
	rec := do(t, f.h, "POST", "/v1/hosts/sign", "node-web1", hostReq(t, key, []string{"web1.dev.evg.internal"}, f.now.Unix()))
	wantErr(t, "host_allow off", rec, 403, api.ErrCodeHostAllowOff, map[string]string{"server": sv.Name})
}

// L7: a refusal names the node's server only when the token was verified
// against that server and the code describes the server's own entry. Refusals
// of identity never carry it, so a token of the right client with the wrong
// sub (or a stale one) learns nothing about the server it is bound to.
func TestHostSignRefusalServerParamOnlyForVerifiedNode(t *testing.T) {
	f := newAccessFixture(t)
	ctx := context.Background()
	sv := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.dev.evg.internal", Env: "dev", Accounts: []string{"a"}, NodeClient: "sshtrust-node-web1"})
	if err := f.store.PinNodeClientSub(ctx, sv.ID, "sshtrust-node-web1", "saw"); err != nil {
		t.Fatal(err)
	}
	tokens := f.srv.Tokens.(fakeTokens)
	owner := &authn.Identity{Subject: "saw", PreferredUsername: "service-account-sshtrust-node-web1", AuthorizedParty: "sshtrust-node-web1", IssuedAt: f.now.Unix()}
	tokens["web1-owner"] = owner
	tokens["web1-wrongsub"] = &authn.Identity{Subject: "evil", PreferredUsername: "service-account-sshtrust-node-web1", AuthorizedParty: "sshtrust-node-web1", IssuedAt: f.now.Unix()}
	key := signer(t)
	sign := func(token string) *httptest.ResponseRecorder {
		return do(t, f.h, "POST", "/v1/hosts/sign", token, hostReq(t, key, []string{"web1.dev.evg.internal"}, f.now.Unix()))
	}
	named := map[string]string{"server": "web1"}

	// host_allow off: the owner gets its server's name, a wrong sub does not.
	wantErr(t, "host_allow_off, owner", sign("web1-owner"), 403, api.ErrCodeHostAllowOff, named)
	wantErr(t, "host_allow_off, wrong sub", sign("web1-wrongsub"), 403, api.ErrCodeHostAllowOff, nil)

	// host_allow on and covering the server: the wrong sub is a plain
	// node_subject_mismatch with no params at all.
	f.srv.Policy.HostAllow = []string{"*.dev.evg.internal"}
	rec := sign("web1-wrongsub")
	wantErr(t, "node_subject_mismatch", rec, 403, api.ErrCodeNodeSubjectMismatch, nil)
	if e := decode[api.ErrorResponse](t, rec); e.Params["server"] != "" {
		t.Errorf("node_subject_mismatch carries server %q", e.Params["server"])
	}

	// The owner's hostname outside host_allow: its own entry, so the name stays.
	f.srv.Policy.HostAllow = []string{"*.other.internal"}
	wantErr(t, "server_hostname_not_allowed, owner", sign("web1-owner"), 403, api.ErrCodeServerHostnameNotAllowed, named)
	wantErr(t, "server_hostname_not_allowed, wrong sub", sign("web1-wrongsub"), 403, api.ErrCodeNodeSubjectMismatch, nil)

	// A hostname shared with a server of another node: owner only.
	f.srv.Policy.HostAllow = []string{"*.dev.evg.internal"}
	f.srv.Policy.Hosts = append(f.srv.Policy.Hosts, policy.HostRule{Client: "sshtrust-node-other", Hostnames: []string{"web1.dev.evg.internal"}})
	wantErr(t, "server_hostname_shared, owner", sign("web1-owner"), 403, api.ErrCodeServerHostnameShared, named)
	wantErr(t, "server_hostname_shared, wrong sub", sign("web1-wrongsub"), 403, api.ErrCodeNodeSubjectMismatch, nil)
	f.srv.Policy.Hosts = f.srv.Policy.Hosts[:len(f.srv.Policy.Hosts)-1]

	// A token predating a secret rotation: node_token_rotated without the
	// server, on every node endpoint that can refuse it.
	if _, err := f.store.RotateNodeClient(ctx, sv.ID, "sshtrust-node-web1", f.now); err != nil {
		t.Fatal(err)
	}
	tokens["web1-owner"] = &authn.Identity{Subject: "saw", PreferredUsername: owner.PreferredUsername, AuthorizedParty: owner.AuthorizedParty, IssuedAt: f.now.Add(-time.Hour).Unix()}
	wantErr(t, "node_token_rotated", sign("web1-owner"), 403, api.ErrCodeNodeTokenRotated, nil)

	// Refusals of identity before any server is involved stay param-free.
	wantErr(t, "not_node_identity", do(t, f.h, "POST", "/v1/hosts/sign", "kien", hostReq(t, key, []string{"web1.dev.evg.internal"}, f.now.Unix())), 403, api.ErrCodeNotNodeIdentity, nil)
	wantErr(t, "node_unknown", do(t, f.h, "POST", "/v1/hosts/sign", "nodeX", hostReq(t, key, []string{"web1.dev.evg.internal"}, f.now.Unix())), 403, api.ErrCodeNodeUnknown, nil)
}

func TestNodeEndpointCodes(t *testing.T) {
	f := newAccessFixture(t)
	// "nodeX" is a service account no server and no policy.hosts rule names.
	rec := do(t, f.h, "POST", "/v1/node/events", "nodeX", api.NodeEventsRequest{})
	wantErr(t, "events of an unassigned node", rec, 403, api.ErrCodeNodeNotAssigned, nil)
	wantErr(t, "events with a user token", do(t, f.h, "POST", "/v1/node/events", "kien", api.NodeEventsRequest{}), 403, api.ErrCodeNotNodeIdentity, nil)
	f.srv.Issuer = ca.NewLocalIssuerFromSigners(signer(t), nil)
	wantErr(t, "host KRL without a Host CA", do(t, f.h, "GET", "/v1/krl/host", "", nil), 404, api.ErrCodeHostCAMissing, nil)
}

// No refusal path may fall back to matching the text of an error: the
// mapping of policy refusals is policy.ErrorCode.
func TestServerNeverReadsErrorText(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for i, line := range strings.Split(string(b), "\n") {
			if strings.Contains(line, `"policy:"`) || strings.Contains(line, "HasPrefix(err.Error()") {
				t.Errorf("%s:%d reads an error text to decide a code: %s", f, i+1, strings.TrimSpace(line))
			}
		}
	}
}

func TestKeycloakAndNodeClientCodes(t *testing.T) {
	// keycloak.admin_api off.
	off := newAccessFixture(t)
	wantErr(t, "provisioning with the Admin API off", do(t, off.h, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1")),
		400, api.ErrCodeKeycloakAdminAPIDisabled, nil)
	wantErr(t, "directory off", do(t, off.h, "GET", "/v1/admin/directory/users?q=kien", "admin", nil), 409, api.ErrCodeKeycloakAdminAPIDisabled, nil)

	f := newSessFixture(t)
	post := func(path string, body any) *httptest.ResponseRecorder { return do(t, f.h, "POST", path, "admin", body) }
	wantErr(t, "provision without node_client", post("/v1/admin/servers", provReq("db0", "")), 400, api.ErrCodeNodeClientRequired, nil)

	// Provisioning failures name the client and the server, and say whether
	// anything was left behind; never the Keycloak response or a secret.
	f.kc.Add("sshtrust-node-db1", nil)
	clean := func(client, server string) map[string]string {
		return map[string]string{"node_client": client, "server": server, "orphaned": "false", "rollback_failed": "false"}
	}
	wantErr(t, "client exists", post("/v1/admin/servers", provReq("db1", "sshtrust-node-db1")), 409, api.ErrCodeKeycloakClientExists,
		clean("sshtrust-node-db1", "db1"))
	f.kc.Set(func(k *kctest.Fake) { k.FailCreate = true })
	rec := post("/v1/admin/servers", provReq("db2", "sshtrust-node-db2"))
	wantErr(t, "create fails", rec, 502, api.ErrCodeNodeClientCreateFailed, clean("sshtrust-node-db2", "db2"))
	if strings.Contains(rec.Body.String(), "leaky") || strings.Contains(strings.ToLower(rec.Body.String()), "secret\":") {
		t.Errorf("Keycloak detail or secret in the error: %s", rec.Body)
	}
	f.kc.Set(func(k *kctest.Fake) { k.FailCreate = false })

	// Install sessions and secret rotation.
	sv := f.provisioned(t, "db3")
	missing := "0123456789abcdef0123456789abcdef"
	plain := f.createServer(t, api.ServerRequest{Name: "web1", Hostname: "web1.evg.internal", Env: "dev"})
	wantErr(t, "session: no node_client", post(sessPath(plain.ID), nil), 409, api.ErrCodeNodeClientMissing, map[string]string{"server": "web1"})
	wantErr(t, "rotate: no node_client", post(rotatePath(plain.ID), nil), 409, api.ErrCodeNodeClientMissing, map[string]string{"server": "web1"})
	f.kc.Add("sshtrust-node-hand", nil)
	hand := f.createServer(t, api.ServerRequest{Name: "hand1", Hostname: "h.evg.internal", Env: "dev", NodeClient: "sshtrust-node-hand"})
	notManaged := map[string]string{"node_client": "sshtrust-node-hand"}
	wantErr(t, "session: client not managed", post(sessPath(hand.ID), nil), 409, api.ErrCodeNodeClientNotManaged, notManaged)
	wantErr(t, "rotate: client not managed", post(rotatePath(hand.ID), nil), 409, api.ErrCodeNodeClientNotManaged, notManaged)
	wantErr(t, "session: unknown server", post(sessPath(missing), nil), 404, api.ErrCodeServerNotFound, nil)
	wantErr(t, "rotate: unknown server", post(rotatePath(missing), nil), 404, api.ErrCodeServerNotFound, nil)
	f.kc.Set(func(k *kctest.Fake) { k.FailFind = true })
	wantErr(t, "session: Keycloak down", post(sessPath(sv.ID), nil), 502, api.ErrCodeKeycloakUnavailable, nil)
	f.kc.Set(func(k *kctest.Fake) { k.FailFind = false })
	f.srv.NodeInstall.PublicURL = ""
	wantErr(t, "session: no public_url", post(sessPath(sv.ID), nil), 409, api.ErrCodePublicURLMissing, nil)
	f.srv.NodeInstall.PublicURL = sessPublicURL
	bad := &registry.Server{ID: registry.NewID(), Name: "bad1", Hostname: "b", Port: 22, Env: registry.EnvDev,
		NodeClient: "x$(reboot)", CreatedAt: f.now, UpdatedAt: f.now}
	if err := f.store.CreateServer(context.Background(), bad); err != nil {
		t.Fatal(err)
	}
	wantErr(t, "session: names not script-safe", post(sessPath(bad.ID), nil), 409, api.ErrCodeInstallNotScriptSafe, nil)
}
