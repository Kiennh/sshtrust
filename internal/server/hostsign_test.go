package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func hostServer(t *testing.T) (*Server, ssh.Signer, *registry.MemoryStore) {
	t.Helper()
	pol := &policy.Config{Hosts: []policy.HostRule{
		{Client: "sshtrust-node-prod", Hostnames: []string{"*.prod.evg.internal"}},
	}}
	pol.Defaults()
	hostCA := signer(t)
	store := registry.NewMemoryStore()
	return &Server{
		Tokens: fakeTokens{
			"node":       {Subject: "sa1", PreferredUsername: "service-account-sshtrust-node-prod", AuthorizedParty: "sshtrust-node-prod"},
			"other-node": {Subject: "sa2", PreferredUsername: "service-account-sshtrust-node-dev", AuthorizedParty: "sshtrust-node-dev"},
			"user":       {Subject: "u1", PreferredUsername: "kien", AuthorizedParty: "sshtrust-client", Groups: []string{"/ssh/prod-admin"}},
			"admin":      {Subject: "a1", PreferredUsername: "admin", AuthorizedParty: "sshtrust-client", Groups: []string{"/sshtrust/admins"}},
		},
		Issuer: ca.NewLocalIssuerFromSigners(signer(t), hostCA),
		Store:  store,
		Policy: pol,
		Limits: Limits{HostSignPerMinute: -1}, // many requests from one sub in table tests
	}, hostCA, store
}

func hostReq(t *testing.T, key ssh.Signer, hostnames []string, ts int64) api.HostSignRequest {
	t.Helper()
	proof, err := api.Prove(key, api.HostSignMessage(ts, hostnames, key.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	return api.HostSignRequest{
		HostPublicKey: string(ssh.MarshalAuthorizedKey(key.PublicKey())),
		Hostnames:     hostnames, Timestamp: ts, Proof: proof,
	}
}

func TestHostSignOK(t *testing.T) {
	srv, hostCA, store := hostServer(t)
	h := srv.Handler()
	hostKey := signer(t)
	rec := do(t, h, "POST", "/v1/hosts/sign", "node", hostReq(t, hostKey, []string{"DB1.prod.evg.internal"}, time.Now().Unix()))
	if rec.Code != http.StatusOK {
		t.Fatalf("host sign: %d %s", rec.Code, rec.Body)
	}
	var resp api.HostSignResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(resp.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert := pk.(*ssh.Certificate)
	if cert.CertType != ssh.HostCert {
		t.Fatalf("cert type %d", cert.CertType)
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] != "db1.prod.evg.internal" {
		t.Fatalf("principals %v", cert.ValidPrincipals)
	}
	if string(cert.Key.Marshal()) != string(hostKey.PublicKey().Marshal()) {
		t.Fatal("certified key is not the host key")
	}
	if string(cert.SignatureKey.Marshal()) != string(hostCA.PublicKey().Marshal()) {
		t.Fatal("host cert not signed by host CA")
	}
	ttl := time.Until(time.Unix(int64(cert.ValidBefore), 0))
	if ttl < 29*24*time.Hour || ttl > 30*24*time.Hour+time.Minute {
		t.Fatalf("ttl %s", ttl)
	}
	// Must verify as a host cert with the ssh client logic.
	checker := &ssh.CertChecker{IsHostAuthority: func(a ssh.PublicKey, _ string) bool {
		return string(a.Marshal()) == string(hostCA.PublicKey().Marshal())
	}}
	if err := checker.CheckCert("db1.prod.evg.internal", cert); err != nil {
		t.Fatalf("CheckCert: %v", err)
	}
	if resp.Serial != cert.Serial || len(resp.Hostnames) != 1 {
		t.Fatalf("response %+v", resp)
	}
	rec2 := store.HostCerts()
	if len(rec2) != 1 || rec2[0].Serial != cert.Serial || rec2[0].NodeClient != "sshtrust-node-prod" ||
		rec2[0].HostKeyFP != ssh.FingerprintSHA256(hostKey.PublicKey()) {
		t.Fatalf("audit record %+v", rec2)
	}
}

func TestHostSignDenied(t *testing.T) {
	srv, _, store := hostServer(t)
	h := srv.Handler()
	hostKey := signer(t)
	now := time.Now().Unix()
	good := []string{"db1.prod.evg.internal"}

	_, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	edKey, _ := ssh.NewSignerFromKey(edPriv)

	tampered := hostReq(t, hostKey, good, now)
	tampered.Hostnames = []string{"db2.prod.evg.internal"} // proof covers db1 only

	otherKey := hostReq(t, hostKey, good, now)
	otherKey.HostPublicKey = string(ssh.MarshalAuthorizedKey(signer(t).PublicKey())) // no proof for this key

	cases := []struct {
		name  string
		token string
		body  any
		want  int
	}{
		{"no token", "", hostReq(t, hostKey, good, now), http.StatusUnauthorized},
		{"bad token", "forged", hostReq(t, hostKey, good, now), http.StatusUnauthorized},
		{"human user token", "user", hostReq(t, hostKey, good, now), http.StatusForbidden},
		{"admin user token", "admin", hostReq(t, hostKey, good, now), http.StatusForbidden},
		{"node without rule", "other-node", hostReq(t, hostKey, good, now), http.StatusForbidden},
		{"hostname outside policy", "node", hostReq(t, hostKey, []string{"db1.dev.evg.internal"}, now), http.StatusForbidden},
		{"one hostname outside policy", "node", hostReq(t, hostKey, []string{"db1.prod.evg.internal", "evil.com"}, now), http.StatusForbidden},
		{"wildcard hostname", "node", hostReq(t, hostKey, []string{"*.prod.evg.internal"}, now), http.StatusForbidden},
		{"no hostnames", "node", hostReq(t, hostKey, nil, now), http.StatusForbidden},
		{"stale proof", "node", hostReq(t, hostKey, good, now-int64((api.MaxClockSkew+time.Minute).Seconds())), http.StatusForbidden},
		{"future proof", "node", hostReq(t, hostKey, good, now+int64((api.MaxClockSkew+time.Minute).Seconds())), http.StatusForbidden},
		{"hostnames tampered after signing", "node", tampered, http.StatusForbidden},
		{"key without proof of possession", "node", otherKey, http.StatusForbidden},
		{"garbage proof", "node", api.HostSignRequest{HostPublicKey: string(ssh.MarshalAuthorizedKey(hostKey.PublicKey())), Hostnames: good, Timestamp: now, Proof: "!!"}, http.StatusForbidden},
		{"ed25519 host key", "node", hostReq(t, edKey, good, now), http.StatusBadRequest},
		{"bad key", "node", api.HostSignRequest{HostPublicKey: "nope", Hostnames: good, Timestamp: now}, http.StatusBadRequest},
		{"bad json", "node", "not an object", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, h, "POST", "/v1/hosts/sign", tc.token, tc.body)
			if rec.Code != tc.want {
				t.Fatalf("want %d, got %d %s", tc.want, rec.Code, rec.Body)
			}
			if !strings.Contains(rec.Header().Get("Content-Type"), "json") {
				t.Fatalf("error body must be JSON")
			}
		})
	}
	if n := len(store.HostCerts()); n != 0 {
		t.Fatalf("denied requests must not issue certs, got %d", n)
	}
}

func TestHostSignCertificateAsKeyRejected(t *testing.T) {
	srv, _, _ := hostServer(t)
	h := srv.Handler()
	hostKey := signer(t)
	cert := &ssh.Certificate{Key: hostKey.PublicKey(), CertType: ssh.HostCert, ValidPrincipals: []string{"x"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer(t)); err != nil {
		t.Fatal(err)
	}
	req := hostReq(t, hostKey, []string{"db1.prod.evg.internal"}, time.Now().Unix())
	req.HostPublicKey = string(ssh.MarshalAuthorizedKey(cert))
	if rec := do(t, h, "POST", "/v1/hosts/sign", "node", req); rec.Code != http.StatusBadRequest {
		t.Fatalf("got %d", rec.Code)
	}
}

// M2: a rule pinned to the service account's sub, plus the client_id claim
// check, refuse tokens that merely mimic "service-account-<client>".
func TestHostSignServiceAccountPinning(t *testing.T) {
	srv, _, store := hostServer(t)
	srv.Policy = &policy.Config{Hosts: []policy.HostRule{
		{Client: "sshtrust-node-db1-prod", Subject: "sa-db1", Hostnames: []string{"db1.prod.evg.internal"}},
	}}
	srv.Policy.Defaults()
	const sa = "service-account-sshtrust-node-db1-prod"
	srv.Tokens = fakeTokens{
		"db1":       {Subject: "sa-db1", PreferredUsername: sa, AuthorizedParty: "sshtrust-node-db1-prod", ClientID: "sshtrust-node-db1-prod"},
		"impostor":  {Subject: "human-1", PreferredUsername: sa, AuthorizedParty: "sshtrust-node-db1-prod"},
		"cid-other": {Subject: "sa-db1", PreferredUsername: sa, AuthorizedParty: "sshtrust-node-db1-prod", ClientID: "sshtrust-client"},
		"cid-old":   {Subject: "sa-db1", PreferredUsername: sa, AuthorizedParty: "sshtrust-node-db1-prod", LegacyClientID: "sshtrust-client"},
	}
	h := srv.Handler()
	hostKey := signer(t)
	now := time.Now().Unix()
	good := []string{"db1.prod.evg.internal"}

	for _, tc := range []struct {
		name, token string
		hostnames   []string
		want        int
	}{
		{"impostor with same username, other sub", "impostor", good, http.StatusForbidden},
		{"client_id differs from azp", "cid-other", good, http.StatusForbidden},
		{"legacy clientId differs from azp", "cid-old", good, http.StatusForbidden},
		{"pinned node, sibling hostname", "db1", []string{"db2.prod.evg.internal"}, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := do(t, h, "POST", "/v1/hosts/sign", tc.token, hostReq(t, hostKey, tc.hostnames, now))
			if rec.Code != tc.want {
				t.Fatalf("want %d, got %d %s", tc.want, rec.Code, rec.Body)
			}
		})
	}
	if n := len(store.HostCerts()); n != 0 {
		t.Fatalf("denied requests must not issue certs, got %d", n)
	}
	rec := do(t, h, "POST", "/v1/hosts/sign", "db1", hostReq(t, hostKey, good, now))
	if rec.Code != http.StatusOK {
		t.Fatalf("pinned node: %d %s", rec.Code, rec.Body)
	}
}
