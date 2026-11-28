package agent

import (
	"crypto/rand"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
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
