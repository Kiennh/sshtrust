package server

import (
	"encoding/binary"
	"net/http"
	"os/exec"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// GET /v1/krl must carry krl_version = generation time in unix seconds, so
// sshtrust-node can refuse a KRL older than the one it has installed.
func TestKRLVersionIsGenerationTime(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	pol := &policy.Config{}
	pol.Defaults()
	now := time.Unix(1767225600, 0)
	srv := &Server{
		Tokens: fakeTokens{}, Issuer: ca.NewLocalIssuerFromSigners(signer(t), signer(t)),
		Store: registry.NewMemoryStore(), Policy: pol,
		Now: func() time.Time { return now },
	}
	h := srv.Handler()
	var prev uint64
	for i := 0; i < 2; i++ {
		rec := do(t, h, "GET", "/v1/krl", "", nil)
		if rec.Code != http.StatusOK {
			t.Fatalf("krl: %d %s", rec.Code, rec.Body)
		}
		b := rec.Body.Bytes()
		if len(b) < 20 || string(b[:8]) != "SSHKRL\n\x00" {
			t.Fatalf("not a KRL: %q", b)
		}
		v := binary.BigEndian.Uint64(b[12:20])
		if v != uint64(now.Unix()) {
			t.Fatalf("krl_version = %d, want %d", v, now.Unix())
		}
		if i > 0 && v <= prev {
			t.Fatalf("krl_version not increasing: %d after %d", v, prev)
		}
		prev = v
		now = now.Add(time.Minute)
	}
}
