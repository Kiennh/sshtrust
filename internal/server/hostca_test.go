package server

import (
	"bytes"
	"net/http"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Clients pin host_ca as "@cert-authority * <host_ca>" in known_hosts, so it
// must be a single authorized_keys line (no trailing newline) for the host CA,
// never the user CA.
func TestSignReturnsHostCA(t *testing.T) {
	f := newAccessFixture(t)
	hostCA := signer(t)
	f.srv.HostCA = hostCA.PublicKey()
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	rec := f.sign(t, "kien", device, devID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	sr := decode[api.SignResponse](t, rec)
	want := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostCA.PublicKey())))
	if sr.HostCA != want {
		t.Fatalf("host_ca %q, want %q", sr.HostCA, want)
	}
	if strings.ContainsAny(sr.HostCA, "\r\n") {
		t.Fatalf("host_ca must be one line: %q", sr.HostCA)
	}
	pk, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(sr.HostCA))
	if err != nil || len(rest) != 0 {
		t.Fatalf("host_ca not an authorized_keys line: %v rest=%q", err, rest)
	}
	if pk.Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("host_ca type %s", pk.Type())
	}
	if sr.HostCA == sr.UserCA {
		t.Fatal("host_ca equals user_ca")
	}
}

func TestSignOmitsHostCAWhenUnset(t *testing.T) {
	f := newAccessFixture(t)
	device, devID := f.enrollActive(t, "kien", registry.KeyTPM)
	rec := f.sign(t, "kien", device, devID, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("sign: %d %s", rec.Code, rec.Body)
	}
	if bytes.Contains(rec.Body.Bytes(), []byte(`"host_ca"`)) {
		t.Fatalf("host_ca must be absent when the CA has none: %s", rec.Body)
	}
}
