package server

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// signRaw posts a sign request whose ssh_public_key is the raw string line;
// the proof is valid for key when key != nil.
func (f *accessFixture) signRaw(t *testing.T, token string, device ssh.Signer, deviceID, line string, key ssh.PublicKey) int {
	t.Helper()
	ts := f.now.Unix()
	proof := "AAAA"
	if key != nil {
		proof, _ = api.Prove(device, api.SignMessage(ts, deviceID, key))
	}
	return do(t, f.h, "POST", "/v1/ssh/sign", token, api.SignRequest{
		DeviceID: deviceID, SSHPublicKey: line, Timestamp: ts, Proof: proof,
	}).Code
}

// nonP256Keys returns authorized_keys lines the CA must refuse as
// ssh_public_key / device_public_key, with the parsed key when x/crypto/ssh
// can parse it (so the proof can be valid).
func nonP256Keys(t *testing.T) map[string]struct {
	line string
	key  ssh.PublicKey
} {
	t.Helper()
	out := map[string]struct {
		line string
		key  ssh.PublicKey
	}{}
	add := func(name string, k ssh.PublicKey) {
		out[name] = struct {
			line string
			key  ssh.PublicKey
		}{string(ssh.MarshalAuthorizedKey(k)), k}
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, _ := ssh.NewPublicKey(&rsaKey.PublicKey)
	add("rsa", rsaPub)
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	edSSH, _ := ssh.NewPublicKey(edPub)
	add("ed25519", edSSH)
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	p384Pub, _ := ssh.NewPublicKey(&p384.PublicKey)
	add("p384", p384Pub)
	// A certificate on a P-256 key: Type() is the -cert-v01 variant.
	cert := &ssh.Certificate{Key: signer(t).PublicKey(), CertType: ssh.UserCert, KeyId: "x",
		ValidPrincipals: []string{"dev-team"}, ValidBefore: ssh.CertTimeInfinity}
	if err := cert.SignCert(rand.Reader, signer(t)); err != nil {
		t.Fatal(err)
	}
	add("p256 cert", cert)
	// ssh-dss: x/crypto/ssh cannot even parse it any more.
	dss := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{ssh.KeyAlgoDSA, big.NewInt(23), big.NewInt(11), big.NewInt(4), big.NewInt(8)}) //nolint:staticcheck // DSA on purpose
	out["dsa"] = struct {
		line string
		key  ssh.PublicKey
	}{"ssh-dss " + base64.StdEncoding.EncodeToString(dss) + "\n", nil}
	// Two P-256 keys in one field.
	a, b := signer(t).PublicKey(), signer(t).PublicKey()
	out["two keys"] = struct {
		line string
		key  ssh.PublicKey
	}{string(ssh.MarshalAuthorizedKey(a)) + string(ssh.MarshalAuthorizedKey(b)), a}
	// Oversized line (valid key followed by a huge comment).
	big := signer(t).PublicKey()
	out["oversized"] = struct {
		line string
		key  ssh.PublicKey
	}{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(big))) + " " + strings.Repeat("c", 2000), big}
	return out
}

// Security review M1: ssh_public_key must be one plain ecdsa-sha2-nistp256
// key; RSA, DSA, Ed25519, other curves and certificates answer 400 even with
// a valid device proof, and no certificate is issued.
func TestSignRejectsNonP256Keys(t *testing.T) {
	f := newAccessFixture(t)
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	for name, k := range nonP256Keys(t) {
		if code := f.signRaw(t, "kien", device, devID, k.line, k.key); code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, code)
		}
	}
	certs, _ := f.store.LiveCertsForOwner(t.Context(), "u1", f.now)
	if len(certs) != 0 {
		t.Fatalf("%d certs issued for rejected keys", len(certs))
	}
	// A plain P-256 key with a comment still works.
	k := signer(t).PublicKey()
	if code := f.signRaw(t, "kien", device, devID, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))+" me@laptop", k); code != http.StatusOK {
		t.Fatalf("p256 with comment: %d", code)
	}
}

// Security review M1: on an attested hardware device, a certificate for any
// key other than the device key gets software treatment (TTL capped at
// software_key_ttl, prod refused); the device key itself keeps hardware
// treatment.
func TestSignOtherKeyOnAttestedDeviceIsSoftware(t *testing.T) {
	f := newAccessFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	hw, hwID := f.enrollAttested(t, "kien", registry.KeySecureEnclave)

	other := signer(t).PublicKey()
	if rec := f.signKey(t, "kien", hw, hwID, other, []string{"db1:app"}); rec.Code != http.StatusForbidden {
		t.Fatalf("other key got prod: %d %s", rec.Code, rec.Body)
	}
	rec := f.signKey(t, "kien", hw, hwID, other, []string{"dev-team"})
	if rec.Code != http.StatusOK {
		t.Fatalf("other key dev-team: %d %s", rec.Code, rec.Body)
	}
	if ttl := decode[api.SignResponse](t, rec).ValidUntil.Sub(f.now); ttl > time.Hour+time.Minute {
		t.Fatalf("other key TTL %v, want software cap 1h", ttl)
	}
	rec = f.signKey(t, "kien", hw, hwID, hw.PublicKey(), []string{"dev-team"})
	if rec.Code != http.StatusOK {
		t.Fatalf("device key dev-team: %d %s", rec.Code, rec.Body)
	}
	if ttl := decode[api.SignResponse](t, rec).ValidUntil.Sub(f.now); ttl < 8*time.Hour-time.Minute {
		t.Fatalf("device key TTL %v, want default 8h", ttl)
	}
	if rec := f.signKey(t, "kien", hw, hwID, hw.PublicKey(), []string{"db1:app"}); rec.Code != http.StatusOK {
		t.Fatalf("device key prod: %d %s", rec.Code, rec.Body)
	}
}
