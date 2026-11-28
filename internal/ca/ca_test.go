package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func newSigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestIssueUserCertVerifiesWithCA(t *testing.T) {
	userCA, hostCA, userKey := newSigner(t), newSigner(t), newSigner(t)
	iss := NewLocalIssuerFromSigners(userCA, hostCA)

	cert, err := iss.IssueUser(context.Background(), UserCertRequest{
		PublicKey:  userKey.PublicKey(),
		KeyID:      "kien@dev-123",
		Principals: []string{"dev-team"},
		TTL:        8 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

	checker := ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return string(auth.Marshal()) == string(userCA.PublicKey().Marshal())
		},
	}
	if _, err := checker.Authenticate(connMeta{"dev-team"}, cert); err != nil {
		t.Fatalf("cert rejected: %v", err)
	}
	if _, err := checker.Authenticate(connMeta{"root"}, cert); err == nil {
		t.Fatal("cert accepted for principal it does not hold")
	}
}

func TestIssueUserRejectsIncomplete(t *testing.T) {
	iss := NewLocalIssuerFromSigners(newSigner(t), newSigner(t))
	if _, err := iss.IssueUser(context.Background(), UserCertRequest{}); err == nil {
		t.Fatal("expected error")
	}
}

type connMeta struct{ user string }

func (c connMeta) User() string        { return c.user }
func (connMeta) SessionID() []byte     { return nil }
func (connMeta) ClientVersion() []byte { return nil }
func (connMeta) ServerVersion() []byte { return nil }
func (connMeta) RemoteAddr() net.Addr  { return &net.TCPAddr{} }
func (connMeta) LocalAddr() net.Addr   { return &net.TCPAddr{} }

func TestLocalIssuerHostCAPublicKey(t *testing.T) {
	userCA, hostCA := newSigner(t), newSigner(t)
	iss := NewLocalIssuerFromSigners(userCA, hostCA)
	got := iss.HostCAPublicKey()
	if got == nil || !bytes.Equal(got.Marshal(), hostCA.PublicKey().Marshal()) {
		t.Fatal("HostCAPublicKey is not the host CA key")
	}
	if bytes.Equal(got.Marshal(), iss.UserCAPublicKey().Marshal()) {
		t.Fatal("HostCAPublicKey returned the user CA key")
	}
	if NewLocalIssuerFromSigners(userCA, nil).HostCAPublicKey() != nil {
		t.Fatal("no host signer must give nil, not panic")
	}
}
