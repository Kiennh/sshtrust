package ca

import (
	"context"
	"os/exec"
	"testing"
)

func TestBuildKRL(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	b, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), []uint64{1, 42})
	if err != nil {
		t.Fatal(err)
	}
	if len(b) < 8 || string(b[:8]) != "SSHKRL\n\x00" {
		t.Fatalf("not a KRL: %q", b[:8])
	}
}
