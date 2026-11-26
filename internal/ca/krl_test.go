package ca

import (
	"context"
	"encoding/binary"
	"os/exec"
	"testing"
	"time"
)

func needSSHKeygen(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
}

// krlHeader parses the fixed KRL header (PROTOCOL.krl): magic, format
// version, krl_version, generated_date.
func krlHeader(t *testing.T, b []byte) (version, generated uint64) {
	t.Helper()
	if len(b) < 8+4+8+8 || string(b[:8]) != "SSHKRL\n\x00" {
		t.Fatalf("not a KRL: %q", b)
	}
	if f := binary.BigEndian.Uint32(b[8:12]); f != 1 {
		t.Fatalf("format version %d", f)
	}
	return binary.BigEndian.Uint64(b[12:20]), binary.BigEndian.Uint64(b[20:28])
}

func TestBuildKRL(t *testing.T) {
	needSSHKeygen(t)
	b, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), []uint64{1, 42}, 1767225600)
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := krlHeader(t, b); v != 1767225600 {
		t.Fatalf("krl_version = %d, want 1767225600", v)
	}
}

func TestBuildKRLVersionIncreases(t *testing.T) {
	needSSHKeygen(t)
	pub := newSigner(t).PublicKey()
	t0 := time.Unix(1767225600, 0)
	var prev uint64
	for i, at := range []time.Time{t0, t0.Add(time.Second), t0.Add(time.Hour)} {
		b, err := BuildKRL(context.Background(), pub, nil, KRLVersion(at))
		if err != nil {
			t.Fatal(err)
		}
		v, _ := krlHeader(t, b)
		if v != uint64(at.Unix()) {
			t.Fatalf("krl_version = %d, want %d", v, at.Unix())
		}
		if i > 0 && v <= prev {
			t.Fatalf("krl_version not increasing: %d after %d", v, prev)
		}
		prev = v
	}
}

func TestBuildKRLRejectsZeroVersion(t *testing.T) {
	if _, err := BuildKRL(context.Background(), newSigner(t).PublicKey(), nil, 0); err == nil {
		t.Fatal("version 0 accepted")
	}
	if KRLVersion(time.Unix(0, 0)) == 0 || KRLVersion(time.Time{}) == 0 {
		t.Fatal("KRLVersion returned 0")
	}
}
