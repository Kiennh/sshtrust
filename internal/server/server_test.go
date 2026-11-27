package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

type fakeTokens map[string]*authn.Identity

func (f fakeTokens) Verify(_ context.Context, raw string) (*authn.Identity, error) {
	if id, ok := f[raw]; ok {
		return id, nil
	}
	return nil, errors.New("bad token")
}

func signer(t *testing.T) ssh.Signer {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func do(t *testing.T, h http.Handler, method, path, token string, body any) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestEnrollApproveSign(t *testing.T) {
	userCA := signer(t)
	pol := &policy.Config{}
	pol.Defaults()
	srv := &Server{
		Tokens: fakeTokens{
			"user":  {Subject: "u1", PreferredUsername: "kien", Groups: []string{"/ssh/dev-team"}},
			"admin": {Subject: "a1", PreferredUsername: "admin", AuthorizedParty: "sshtrust-admin", Groups: []string{"/sshtrust/admins"}, AuthTime: time.Now().Unix()},
		},
		Issuer:            ca.NewLocalIssuerFromSigners(userCA, signer(t)),
		Store:             registry.NewMemoryStore(),
		Policy:            pol,
		AdminGroup:        "/sshtrust/admins",
		AdminPortalClient: "sshtrust-admin",
	}
	h := srv.Handler()

	device, userKey := signer(t), signer(t)
	now := time.Now().Unix()
	proof, _ := api.Prove(device, api.EnrollMessage(now, device.PublicKey()))
	rec := do(t, h, "POST", "/v1/devices", "user", api.EnrollRequest{
		Name: "laptop", Platform: "linux", DevicePublicKey: string(ssh.MarshalAuthorizedKey(device.PublicKey())),
		KeyProtection: "tpm", Timestamp: now, Proof: proof,
	})
	if rec.Code != http.StatusCreated {
		t.Fatalf("enroll: %d %s", rec.Code, rec.Body)
	}
	var dev api.DeviceResponse
	json.Unmarshal(rec.Body.Bytes(), &dev)
	if dev.Status != "pending" {
		t.Fatalf("want pending, got %s", dev.Status)
	}

	signReq := func() *httptest.ResponseRecorder {
		ts := time.Now().Unix()
		p, _ := api.Prove(device, api.SignMessage(ts, dev.ID, userKey.PublicKey()))
		return do(t, h, "POST", "/v1/ssh/sign", "user", api.SignRequest{
			DeviceID: dev.ID, SSHPublicKey: string(ssh.MarshalAuthorizedKey(userKey.PublicKey())), Timestamp: ts, Proof: p,
		})
	}
	if rec := signReq(); rec.Code != http.StatusForbidden {
		t.Fatalf("pending device must be refused, got %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/v1/admin/devices/"+dev.ID+"/approve", "user", nil); rec.Code != http.StatusForbidden {
		t.Fatalf("non-admin approve: %d", rec.Code)
	}
	if rec := do(t, h, "POST", "/v1/admin/devices/"+dev.ID+"/approve", "admin", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("approve: %d", rec.Code)
	}

	rec = signReq()
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	var sr api.SignResponse
	json.Unmarshal(rec.Body.Bytes(), &sr)
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(sr.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	cert := pk.(*ssh.Certificate)
	if cert.KeyId != "kien@"+dev.ID || cert.ValidPrincipals[0] != "dev-team" {
		t.Fatalf("unexpected cert %q %v", cert.KeyId, cert.ValidPrincipals)
	}

	// Revoking the device must put the cert serial on the revocation list.
	if rec := do(t, h, "POST", "/v1/devices/"+dev.ID+"/revoke", "user", nil); rec.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d", rec.Code)
	}
	serials, _ := srv.Store.RevokedSerials(context.Background(), time.Now())
	if len(serials) != 1 || serials[0] != cert.Serial {
		t.Fatalf("revoked serials %v, want %d", serials, cert.Serial)
	}
	if rec := signReq(); rec.Code != http.StatusForbidden {
		t.Fatalf("revoked device must be refused, got %d", rec.Code)
	}
}
