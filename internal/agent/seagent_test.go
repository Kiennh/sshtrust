//go:build !windows

package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// seCert issues a user certificate for signer's key from a throwaway CA.
func seCert(t *testing.T, signer ssh.Signer, principals ...string) *ssh.Certificate {
	t.Helper()
	cert := &ssh.Certificate{
		Key: signer.PublicKey(), Serial: 7, CertType: ssh.UserCert, KeyId: "kien@dev-1",
		ValidPrincipals: principals,
		ValidAfter:      uint64(time.Now().Add(-time.Minute).Unix()),
		ValidBefore:     uint64(time.Now().Add(10 * time.Minute).Unix()),
	}
	if err := cert.SignCert(rand.Reader, p256(t)); err != nil {
		t.Fatal(err)
	}
	return cert
}

// userAuthData builds what ssh asks an agent to sign for public key auth.
func userAuthData(method, algo string, blob []byte, hostbound bool) []byte {
	var b []byte
	str := func(s []byte) { b = append(b, ssh.Marshal(struct{ S []byte }{s})...) }
	str([]byte("0123456789abcdef0123456789abcdef")) // session id
	b = append(b, 50)
	str([]byte("kien"))
	str([]byte("ssh-connection"))
	str([]byte(method))
	b = append(b, 1)
	str([]byte(algo))
	str(blob)
	if hostbound {
		str([]byte("hostkey-blob"))
	}
	return b
}

func startSE(t *testing.T) (*SEAgentServer, *ssh.Certificate, ssh.Signer, sshagent.ExtendedAgent) {
	t.Helper()
	ks, _ := newSEStore(t)
	signer, _, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	cert := seCert(t, signer, "sshd-1:ubuntu")
	srv, err := StartSEAgent(cert, signer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { srv.Close() })
	conn, err := net.Dial("unix", srv.Socket())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	return srv, cert, signer, sshagent.NewClient(conn).(sshagent.ExtendedAgent)
}

func TestSEAgentListsOnlyTheCertificate(t *testing.T) {
	_, cert, _, c := startSE(t)
	keys, err := c.List()
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys=%v err=%v", keys, err)
	}
	k := keys[0]
	if k.Format != "ecdsa-sha2-nistp256-cert-v01@openssh.com" || k.Comment != "kien@dev-1" || string(k.Blob) != string(cert.Marshal()) {
		t.Fatalf("listed key: %q %q", k.Format, k.Comment)
	}
}

func TestSEAgentSignsUserAuthForItsCertificate(t *testing.T) {
	_, cert, _, c := startSE(t)
	for _, tc := range []struct {
		method    string
		hostbound bool
	}{{"publickey", false}, {"publickey-hostbound-v00@openssh.com", true}} {
		data := userAuthData(tc.method, cert.Type(), cert.Marshal(), tc.hostbound)
		sig, err := c.Sign(cert, data)
		if err != nil {
			t.Fatalf("%s: %v", tc.method, err)
		}
		if sig.Format != "ecdsa-sha2-nistp256" {
			t.Fatalf("sig format %q", sig.Format)
		}
		if err := cert.Verify(data, sig); err != nil {
			t.Fatalf("%s: signature does not verify against the certificate: %v", tc.method, err)
		}
	}
	// Flags are RSA hash selectors: refused for this ECDSA key.
	if _, err := c.SignWithFlags(cert, userAuthData("publickey", cert.Type(), cert.Marshal(), false), sshagent.SignatureFlagRsaSha256); err == nil {
		t.Fatal("RSA flag must be refused")
	}
}

func TestSEAgentRefusesWhatItShouldNotSign(t *testing.T) {
	_, cert, signer, c := startSE(t)
	good := userAuthData("publickey", cert.Type(), cert.Marshal(), false)

	// Not a userauth request at all (e.g. a PoP message or arbitrary bytes).
	for name, data := range map[string][]byte{
		"arbitrary":      []byte("sshtrust-enroll-v1 whatever"),
		"empty":          nil,
		"truncated":      good[:len(good)-5],
		"wrong method":   userAuthData("password", cert.Type(), cert.Marshal(), false),
		"wrong algo":     userAuthData("publickey", "ssh-rsa", cert.Marshal(), false),
		"other key blob": userAuthData("publickey", cert.Type(), p256(t).PublicKey().Marshal(), false),
		"trailing bytes": append(append([]byte{}, good...), 0),
		"plain pub blob": userAuthData("publickey", signer.PublicKey().Type(), signer.PublicKey().Marshal(), false),
	} {
		if sig, err := c.Sign(cert, data); err == nil || sig != nil {
			t.Errorf("%s: signed (%v)", name, err)
		}
	}
	// The bare key is not served: no signature for it, even for the cert's data.
	if _, err := c.Sign(signer.PublicKey(), good); err == nil {
		t.Error("signed for the bare public key")
	}
	// A key other than the served certificate.
	other := p256(t).PublicKey()
	if _, err := c.Sign(other, userAuthData("publickey", other.Type(), other.Marshal(), false)); err == nil {
		t.Error("signed for an unrelated key")
	}
}

func TestSEAgentRefusesManagement(t *testing.T) {
	_, cert, _, c := startSE(t)
	if err := c.Add(sshagent.AddedKey{PrivateKey: mustECDSA(t)}); err == nil {
		t.Error("Add accepted")
	}
	if err := c.Remove(cert); err == nil {
		t.Error("Remove accepted")
	}
	if err := c.RemoveAll(); err == nil {
		t.Error("RemoveAll accepted")
	}
	if err := c.Lock([]byte("pw")); err == nil {
		t.Error("Lock accepted")
	}
	if err := c.Unlock([]byte("pw")); err == nil {
		t.Error("Unlock accepted")
	}
	// Signers is answered client-side from List, so check the agent itself.
	direct, err := newSEAgent(cert, mustSigner(t, cert))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := direct.Signers(); err == nil {
		t.Error("Signers accepted")
	}
	if _, err := c.Extension("session-bind@openssh.com", []byte("x")); err == nil {
		t.Error("Extension accepted")
	}
	// Still serving after all the refusals.
	if keys, err := c.List(); err != nil || len(keys) != 1 {
		t.Fatalf("agent broken after refusals: %v %v", keys, err)
	}
}

func TestSEAgentSocketPermissionsAndCleanup(t *testing.T) {
	srv, _, _, _ := startSE(t)
	sock := srv.Socket()
	dir := filepath.Dir(sock)
	if len(sock) > 100 {
		t.Fatalf("socket path too long for sun_path: %d", len(sock))
	}
	di, err := os.Stat(dir)
	if err != nil || di.Mode().Perm() != 0o700 {
		t.Fatalf("dir: %v %v", di, err)
	}
	si, err := os.Stat(sock)
	if err != nil || si.Mode().Perm() != 0o600 || si.Mode()&os.ModeSocket == 0 {
		t.Fatalf("socket: %v %v", si, err)
	}
	srv.Close()
	srv.Close() // idempotent
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Fatalf("temp dir still there: %v", err)
	}
	if _, err := net.Dial("unix", sock); err == nil {
		t.Fatal("socket still accepts connections")
	}
}

func TestSEAgentCloseDropsClients(t *testing.T) {
	srv, _, _, c := startSE(t)
	if _, err := c.List(); err != nil {
		t.Fatal(err)
	}
	srv.Close()
	if _, err := c.List(); err == nil {
		t.Fatal("client still served after Close")
	}
}

func TestNewSEAgentValidation(t *testing.T) {
	ks, _ := newSEStore(t)
	signer, _, _ := ks.UserKey()
	good := seCert(t, signer, "a:b")
	if _, err := StartSEAgent(nil, signer); err == nil {
		t.Error("nil cert accepted")
	}
	hostCert := *good
	hostCert.CertType = ssh.HostCert
	if _, err := StartSEAgent(&hostCert, signer); err == nil || !strings.Contains(err.Error(), "người dùng") {
		t.Errorf("host cert accepted: %v", err)
	}
	if _, err := StartSEAgent(good, p256(t)); err == nil || !strings.Contains(err.Error(), "không thuộc") {
		t.Errorf("cert for another key accepted: %v", err)
	}
}

func mustECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// mustSigner is a signer whose public key equals cert's key (only the public
// half matters for the direct Signers check).
func mustSigner(t *testing.T, cert *ssh.Certificate) ssh.Signer {
	t.Helper()
	return fixedPubSigner{cert.Key}
}

type fixedPubSigner struct{ pub ssh.PublicKey }

func (f fixedPubSigner) PublicKey() ssh.PublicKey { return f.pub }
func (f fixedPubSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	return nil, errors.New("not used")
}

// ssh expands ${VAR} in IdentityAgent, so a socket path must never contain '$'
// even when $TMPDIR does.
func TestSEAgentSocketPathHasNoDollar(t *testing.T) {
	weird := filepath.Join(t.TempDir(), "a$b")
	if err := os.MkdirAll(weird, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", weird)
	ks, _ := newSEStore(t)
	signer, _, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := StartSEAgent(seCert(t, signer, "s:a"), signer)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	if strings.Contains(srv.Socket(), "$") {
		t.Fatalf("socket path %q contains '$'", srv.Socket())
	}
}
