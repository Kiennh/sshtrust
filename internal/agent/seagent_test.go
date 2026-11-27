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

// expectClosed fails unless the server closes c within d.
func expectClosed(t *testing.T, c net.Conn, d time.Duration) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(d))
	buf := make([]byte, 16)
	if _, err := c.Read(buf); err == nil {
		t.Fatal("expected the agent to close the connection")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatalf("connection still open after %s", d)
	}
}

func TestSEAgentDropsIdleConnections(t *testing.T) {
	old := seAgentIdle
	seAgentIdle = 300 * time.Millisecond
	t.Cleanup(func() { seAgentIdle = old })
	srv, _, _, _ := startSE(t)

	silent, err := net.Dial("unix", srv.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	// A header that never completes hangs the same way.
	half, err := net.Dial("unix", srv.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer half.Close()
	half.Write([]byte{0, 0})
	expectClosed(t, silent, 3*time.Second)
	expectClosed(t, half, 3*time.Second)

	// The agent keeps serving new clients.
	c2, err := net.Dial("unix", srv.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	if keys, err := sshagent.NewClient(c2).List(); err != nil || len(keys) != 1 {
		t.Fatalf("agent not serving: %v %v", keys, err)
	}
}

func TestSEAgentActivityRefreshesDeadline(t *testing.T) {
	old := seAgentIdle
	seAgentIdle = 400 * time.Millisecond
	t.Cleanup(func() { seAgentIdle = old })
	_, _, _, c := startSE(t)
	for i := 0; i < 4; i++ { // 4 x 250 ms > one idle period
		time.Sleep(250 * time.Millisecond)
		if _, err := c.List(); err != nil {
			t.Fatalf("active connection dropped at round %d: %v", i, err)
		}
	}
}

func TestSEAgentRejectsOversizedPackets(t *testing.T) {
	srv, _, _, _ := startSE(t)
	for _, size := range []uint32{seAgentMaxPacket + 1, 16 << 20, 0xffffffff} {
		c, err := net.Dial("unix", srv.Socket())
		if err != nil {
			t.Fatal(err)
		}
		hdr := []byte{byte(size >> 24), byte(size >> 16), byte(size >> 8), byte(size)}
		c.Write(hdr)
		expectClosed(t, c, 3*time.Second)
		c.Close()
	}
	// Header split across writes is caught too.
	c, _ := net.Dial("unix", srv.Socket())
	c.Write([]byte{0x7f})
	time.Sleep(20 * time.Millisecond)
	c.Write([]byte{0xff, 0xff, 0xff})
	expectClosed(t, c, 3*time.Second)
	c.Close()

	// A packet exactly at the limit is not refused by the guard (the agent
	// itself answers failure to the unknown request type) and framing stays in
	// step for the request after it.
	c2, _ := net.Dial("unix", srv.Socket())
	defer c2.Close()
	body := make([]byte, seAgentMaxPacket)
	body[0] = 0xff // unknown message type
	pkt := append([]byte{0, 4, 0, 0}, body...)
	if _, err := c2.Write(pkt); err != nil {
		t.Fatal(err)
	}
	cl := sshagent.NewClient(c2)
	// The failure reply to the unknown request precedes the List answer, so
	// the first List may see it; the second must work.
	if _, err := cl.List(); err != nil {
		if keys, err := cl.List(); err != nil || len(keys) != 1 {
			t.Fatalf("framing lost after a max-size packet: %v %v", keys, err)
		}
	}
}

func TestSEAgentConnectionLimit(t *testing.T) {
	srv, _, _, _ := startSE(t) // startSE's own client already holds one slot
	type client struct {
		conn net.Conn
		ag   sshagent.Agent
	}
	var held []client
	defer func() {
		for _, c := range held {
			c.conn.Close()
		}
	}()
	list := func(c client) error {
		keys, err := c.ag.List()
		if err == nil && len(keys) != 1 {
			err = errors.New("unexpected key count")
		}
		return err
	}
	for i := 0; i < maxAgentConns-1; i++ {
		conn, err := net.Dial("unix", srv.Socket())
		if err != nil {
			t.Fatal(err)
		}
		c := client{conn, sshagent.NewClient(conn)}
		held = append(held, c)
		// A round trip proves the agent has accepted and registered it.
		if err := list(c); err != nil {
			t.Fatalf("conn %d: %v", i, err)
		}
	}
	extra, err := net.Dial("unix", srv.Socket())
	if err != nil {
		t.Fatal(err)
	}
	defer extra.Close()
	expectClosed(t, extra, 3*time.Second)
	// The connections already running are unaffected.
	for i, c := range held {
		if err := list(c); err != nil {
			t.Fatalf("held conn %d broken by the extra one: %v", i, err)
		}
	}
	// A freed slot is reusable.
	held[0].conn.Close()
	held = held[1:]
	deadline := time.Now().Add(3 * time.Second)
	for {
		conn, err := net.Dial("unix", srv.Socket())
		if err == nil {
			lerr := list(client{conn, sshagent.NewClient(conn)})
			conn.Close()
			if lerr == nil {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatal("slot not released after a client left")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
