package server

import (
	"context"
	"errors"
	"net/http"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"gopkg.in/yaml.v3"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// hostRevoked reports whether the Host CA KRL served by the CA revokes cert.
func (f *provFixture) hostRevoked(t *testing.T, cert *ssh.Certificate) bool {
	t.Helper()
	needSSHKeygen(t)
	f.srv.userKRL, f.srv.hostKRLCache = krlCache{}, krlCache{} // look past the 5 s cache
	rec := f.mustDo(t, http.StatusOK, "GET", "/v1/krl/host", "", nil)
	return krlRevokes(t, rec.Body.Bytes(), cert)
}

func (f *provFixture) putServer(t *testing.T, id string, req api.ServerRequest) api.ServerUpdateResponse {
	t.Helper()
	return decode[api.ServerUpdateResponse](t, f.mustDo(t, http.StatusOK, "PUT", "/v1/admin/servers/"+id, "admin", req))
}

func hostSerialSet(t *testing.T, f *provFixture) []uint64 {
	t.Helper()
	got, err := f.store.RevokedHostSerials(context.Background(), f.now)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	return got
}

// Security review M1: host certificates are revoked (Host CA KRL) when the
// server is deleted or its hostname / node_client changes, and when the node
// client secret is rotated; unrelated edits revoke nothing.
func TestHostCertsRevokedWhenServerChanges(t *testing.T) {
	f := newHostRegFixture(t)
	sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin",
		provReq("db1", "sshtrust-node-db1")))
	pinned := f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID
	f.nodeToken("db1", "sshtrust-node-db1", pinned)
	req := func() api.ServerRequest {
		return api.ServerRequest{Name: "db1", Hostname: "db1.evg.internal", Port: 22, Env: "dev", Accounts: []string{"deploy"}, NodeClient: "sshtrust-node-db1"}
	}

	cert1 := f.hostSign(t, http.StatusOK, "db1", "db1.evg.internal")
	if len(hostSerialSet(t, f)) != 0 || f.hostRevoked(t, cert1) {
		t.Fatal("fresh cert revoked")
	}

	// Port edit: nothing revoked.
	r := req()
	r.Port = 2222
	if up := f.putServer(t, sv.ID, r); up.RevokedHostCerts != 0 || f.hostRevoked(t, cert1) {
		t.Fatalf("port edit revoked host certs: %+v", up)
	}

	// Hostname change: the cert naming the old hostname is revoked.
	r.Hostname = "db1b.evg.internal"
	up := f.putServer(t, sv.ID, r)
	if up.RevokedHostCerts != 1 || !f.hostRevoked(t, cert1) {
		t.Fatalf("hostname change: %+v revoked=%v", up, f.hostRevoked(t, cert1))
	}
	if ev := f.lastAudit(t, api.ActionServerUpdate); ev.Detail["revoked_host_certs"] != int64(1) {
		t.Fatalf("audit %+v", ev.Detail)
	}

	// Rotating the node client secret revokes the certs the client obtained.
	cert2 := f.hostSign(t, http.StatusOK, "db1", "db1b.evg.internal")
	if f.hostRevoked(t, cert2) {
		t.Fatal("cert2 revoked early")
	}
	rot := decode[api.NodeClientSecretResponse](t, f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil))
	if rot.RevokedHostCerts != 1 || !f.hostRevoked(t, cert2) {
		t.Fatalf("rotation: %+v", rot)
	}
	if ev := f.lastAudit(t, api.ActionNodeClientRotateSecret); ev.Detail["revoked_host_certs"] != int64(1) || ev.Detail["revoke_host_certs_failed"] != nil {
		t.Fatalf("audit %+v", ev.Detail)
	}

	// The secret changed: tokens made before the rotation are refused, so the
	// node proceeds with a token issued after it.
	f.hostSign(t, http.StatusForbidden, "db1", "db1b.evg.internal")
	f.nodeTokenIAT("db1", "sshtrust-node-db1", pinned, f.now.Unix()+int64(policy.NodeTokenRotationSkew/time.Second)+1)

	// node_client change: certs of the old client.
	cert3 := f.hostSign(t, http.StatusOK, "db1", "db1b.evg.internal")
	f.kc.Add("sshtrust-node-db1c", nil)
	r.NodeClient = "sshtrust-node-db1c"
	up = f.putServer(t, sv.ID, r)
	if up.RevokedHostCerts != 1 || !f.hostRevoked(t, cert3) {
		t.Fatalf("node_client change: %+v", up)
	}

	// Delete: certs naming the hostname or from the node client.
	f.nodeToken("db1c", "sshtrust-node-db1c", "sub-db1c")
	// The new client is not pinned; its certificate for the server's hostname:
	cert4 := f.hostSign(t, http.StatusOK, "db1c", "db1b.evg.internal")
	del := decode[api.ServerDeleteResponse](t, f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+sv.ID, "admin", nil))
	if del.RevokedHostCerts != 1 || !f.hostRevoked(t, cert4) {
		t.Fatalf("delete: %+v", del)
	}
	if ev := f.lastAudit(t, api.ActionServerDelete); ev.Detail["revoked_host_certs"] != int64(1) {
		t.Fatalf("audit %+v", ev.Detail)
	}
	// The earlier revocations stayed.
	if got := hostSerialSet(t, f); len(got) != 4 {
		t.Fatalf("revoked serials %v, want 4", got)
	}
	// No user cert was touched, and the user KRL knows nothing of host certs.
	if s, _ := f.store.RevokedSerials(context.Background(), f.now); len(s) != 0 {
		t.Fatalf("user KRL has %v", s)
	}
}

// Certs of other servers/clients are left alone.
func TestHostCertRevocationIsScoped(t *testing.T) {
	f := newHostRegFixture(t)
	a := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("a1", "sshtrust-node-a1")))
	decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("b1", "sshtrust-node-b1")))
	f.nodeToken("a1", "sshtrust-node-a1", f.kc.ByClientID("sshtrust-node-a1").ServiceAccountUserID)
	f.nodeToken("b1", "sshtrust-node-b1", f.kc.ByClientID("sshtrust-node-b1").ServiceAccountUserID)
	certA := f.hostSign(t, http.StatusOK, "a1", "a1.evg.internal")
	certB := f.hostSign(t, http.StatusOK, "b1", "b1.evg.internal")
	f.mustDo(t, http.StatusOK, "DELETE", "/v1/admin/servers/"+a.ID, "admin", nil)
	if !f.hostRevoked(t, certA) || f.hostRevoked(t, certB) {
		t.Fatal("deleting server a1 must revoke only its host cert")
	}
}

// A failure to revoke host certs after the secret was rotated never loses
// the new secret; it is logged and audited.
func TestRotateSecretHostRevocationFailureIsReported(t *testing.T) {
	f := newHostRegFixture(t)
	sv := decode[api.ServerCreateResponse](t, f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1")))
	f.srv.Store = failingRotateStore{f.store}
	f.h = f.srv.Handler()
	rot := decode[api.NodeClientSecretResponse](t, f.mustDo(t, http.StatusOK, "POST", rotatePath(sv.ID), "admin", nil))
	if rot.NodeClientSecret == "" || rot.NodeClientSecret != f.kc.ByClientID("sshtrust-node-db1").Secret {
		t.Fatalf("new secret lost: %+v", rot)
	}
	ev := f.lastAudit(t, api.ActionNodeClientRotateSecret)
	if ev.Detail["revoke_host_certs_failed"] != true || !strings.Contains(f.log.String(), "record rotation and revoke host certs after rotation failed") {
		t.Fatalf("audit %+v log %s", ev.Detail, f.log)
	}
}

type failingRotateStore struct{ registry.Store }

func (failingRotateStore) RotateNodeClient(context.Context, string, string, time.Time) (int64, error) {
	return 0, errors.New("unreachable")
}

// The 0.13.0 contract: GET /v1/krl/host is public with 200/404/429, and the
// three server responses document revoked_host_certs.
func TestOpenAPIDocumentsHostKRL(t *testing.T) {
	b, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components struct {
			Schemas map[string]struct {
				Properties map[string]any `yaml:"properties"`
			} `yaml:"schemas"`
		} `yaml:"components"`
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	type operation struct {
		Security  *[]any         `yaml:"security"`
		Responses map[string]any `yaml:"responses"`
	}
	getOp := func(path string) (op operation, ok bool) {
		n, ok := doc.Paths[path]["get"]
		if !ok {
			return op, false
		}
		if err := n.Decode(&op); err != nil {
			t.Fatal(err)
		}
		return op, true
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/v1/krl", "/v1/krl/host"} {
		op, ok := getOp(path)
		if !ok {
			t.Fatalf("GET %s missing", path)
		}
		if op.Security != nil && len(*op.Security) > 0 {
			t.Errorf("GET %s must be public", path)
		}
		for _, code := range []string{"200", "429"} {
			if _, ok := op.Responses[code]; !ok {
				t.Errorf("GET %s lacks %s", path, code)
			}
		}
	}
	if op, _ := getOp("/v1/krl/host"); op.Responses["404"] == nil {
		t.Error("GET /v1/krl/host lacks 404 (no Host CA)")
	}
	for _, name := range []string{"ServerDeleteResponse", "ServerUpdateResponse", "NodeClientSecretResponse"} {
		if _, ok := doc.Components.Schemas[name].Properties["revoked_host_certs"]; !ok {
			t.Errorf("%s lacks revoked_host_certs", name)
		}
	}
}

// failHostIssueAudit fails only the host_cert.issue audit event.
type failHostIssueAudit struct{ *registry.MemoryStore }

func (s failHostIssueAudit) AppendAudit(ctx context.Context, e *registry.AuditEvent) (bool, error) {
	if e.Action == api.ActionHostCertIssue {
		return false, errors.New("db down")
	}
	return s.MemoryStore.AppendAudit(ctx, e)
}

// R4-04: a host certificate whose host_cert.issue audit event cannot be
// stored is not returned, and is revoked all the same (as /v1/ssh/sign does),
// so no live host certificate exists without its audit event.
func TestHostSignAuditFailureRevokesCert(t *testing.T) {
	f := newHostRegFixture(t)
	f.mustDo(t, http.StatusCreated, "POST", "/v1/admin/servers", "admin", provReq("db1", "sshtrust-node-db1"))
	f.nodeToken("db1", "sshtrust-node-db1", f.kc.ByClientID("sshtrust-node-db1").ServiceAccountUserID)
	f.srv.Store = failHostIssueAudit{f.store}
	rec := f.mustDo(t, http.StatusInternalServerError, "POST", "/v1/hosts/sign", "db1", hostReq(t, signer(t), []string{"db1.evg.internal"}, f.now.Unix()))
	if strings.Contains(rec.Body.String(), "cert-v01") {
		t.Fatalf("certificate leaked: %s", rec.Body)
	}
	if got := hostSerialSet(t, f); len(got) != 1 {
		t.Fatalf("unaudited host cert not revoked: %v", got)
	}
}
