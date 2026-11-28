package ca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

func writeCAKey(t *testing.T, dir, name string, k *ecdsa.PrivateKey) string {
	t.Helper()
	blk, err := ssh.MarshalPrivateKey(k, name)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, pemEncode(blk), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// One key must not be both the user CA and the host CA, even from two files.
func TestNewLocalIssuerRejectsSharedCAKey(t *testing.T) {
	dir := t.TempDir()
	k1, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k2, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	u := writeCAKey(t, dir, "user_ca", k1)
	hSame := writeCAKey(t, dir, "host_ca_copy", k1)
	hOther := writeCAKey(t, dir, "host_ca", k2)
	if _, err := NewLocalIssuer(u, hSame); err == nil {
		t.Fatal("same key in two files must be refused")
	}
	if _, err := NewLocalIssuer(u, u); err == nil {
		t.Fatal("same file twice must be refused")
	}
	if iss, err := NewLocalIssuer(u, hOther); err != nil || iss.HostCAPublicKey() == nil {
		t.Fatalf("distinct keys: %v", err)
	}
}

func pemEncode(b *pem.Block) []byte { return pem.EncodeToMemory(b) }
