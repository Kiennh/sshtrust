package api

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestHostSignMessageProof(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	host, _ := ssh.NewSignerFromKey(k)
	now := time.Now()
	ts := now.Unix()
	names := []string{"db1.prod.evg.internal", "10.0.0.5"}
	msg := HostSignMessage(ts, names, host.PublicKey())
	if !strings.HasPrefix(string(msg), "sshtrust-host-sign-v1\n") {
		t.Fatalf("message must be versioned: %q", msg)
	}
	proof, err := Prove(host, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyProof(host.PublicKey(), msg, ts, proof, now); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}
	// Order, content and domain separation all matter.
	for _, other := range [][]byte{
		HostSignMessage(ts, []string{names[1], names[0]}, host.PublicKey()),
		HostSignMessage(ts, names[:1], host.PublicKey()),
		HostSignMessage(ts+1, names, host.PublicKey()),
		SignMessage(ts, strings.Join(names, ","), host.PublicKey()),
	} {
		if bytes.Equal(other, msg) {
			t.Fatalf("messages collide: %q", other)
		}
		if err := VerifyProof(host.PublicKey(), other, ts, proof, now); err == nil {
			t.Fatalf("proof accepted for different message %q", other)
		}
	}
}
