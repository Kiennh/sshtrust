package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/server"
)

// R6-03: the answer of a sign is the CA's own word. A sign that comes back
// without host_ca means the CA publishes no Host CA now: the key stored from an
// earlier sign is removed, so that a retired Host CA is not trusted for ever. The
// read-only path never removes it.

// signAnswer changes the answer of every sign from now on, after the CA has
// signed: the client sees what a CA without a Host CA would answer.
func signAnswer(e *testEnv, change func(*api.SignResponse)) {
	base := e.a.sign
	e.a.sign = func(ctx context.Context, token string, principals []string) (*api.SignResponse, *ssh.Certificate, error) {
		resp, cert, err := base(ctx, token, principals)
		if err == nil && resp != nil {
			change(resp)
		}
		return resp, cert, err
	}
}

func knownHostsOf(e *testEnv) string { return filepath.Join(e.a.dir, "known_hosts") }

func exists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// signCert runs `cert -s sshd-1` and returns what it printed on errw; the
// output buffers are cleared afterwards.
func signCert(t *testing.T, e *testEnv) string {
	t.Helper()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("cert: exit %d\nerr: %s", code, e.errw)
	}
	warn := e.errw.String()
	e.reset()
	return warn
}

// The CA first has a Host CA, then answers a sign without one: the stored key is
// removed, the record says there is no Host CA, and the user is told why.
func TestHostCARemovedWhenSignAnswerDropsIt(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	signCert(t, e)
	if !exists(knownHostsOf(e)) {
		t.Fatal("no known_hosts after the first sign, which had a Host CA")
	}

	signAnswer(e, func(r *api.SignResponse) { r.HostCA = "" })
	warn := signCert(t, e)
	if exists(knownHostsOf(e)) {
		t.Fatal("known_hosts still trusts the Host CA that the CA stopped publishing")
	}
	st := agent.LoadHostCAState(e.a.dir)
	if st == nil || st.HasHostCA {
		t.Fatalf("record = %+v, want HasHostCA=false", st)
	}
	if !strings.Contains(warn, "CA không còn công bố Host CA") {
		t.Fatalf("no warning about the removed Host CA: %q", warn)
	}
}

// Reading the cache (no sign) keeps the stored key: the CA was not asked.
func TestHostCAKeptWhenNoSignHappens(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	signCert(t, e)
	signs := e.signs

	path, err := e.a.knownHostsPath()
	if err != nil {
		t.Fatal(err)
	}
	if path == "" || !exists(knownHostsOf(e)) {
		t.Fatal("the stored Host CA was removed by a read")
	}
	if e.signs != signs {
		t.Fatal("reading the cache asked the CA to sign")
	}
	if st := agent.LoadHostCAState(e.a.dir); st == nil || !st.HasHostCA {
		t.Fatalf("record = %+v, want HasHostCA=true", st)
	}
}

// When the CA publishes its Host CA again, the next sign stores it again.
func TestHostCARestoredWhenCAPublishesAgain(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	signCert(t, e)
	dropped := true
	signAnswer(e, func(r *api.SignResponse) {
		if dropped {
			r.HostCA = ""
		}
	})
	signCert(t, e)
	if exists(knownHostsOf(e)) {
		t.Fatal("the Host CA was not removed")
	}

	dropped = false
	signCert(t, e)
	raw, err := os.ReadFile(knownHostsOf(e))
	if err != nil {
		t.Fatalf("known_hosts not written again: %v", err)
	}
	if !strings.HasPrefix(string(raw), "@cert-authority ") {
		t.Fatalf("known_hosts = %q, want the Host CA line", raw)
	}
	if st := agent.LoadHostCAState(e.a.dir); st == nil || !st.HasHostCA {
		t.Fatalf("record = %+v, want HasHostCA=true", st)
	}
}

// A CA that never had a Host CA: the first answer without one changes nothing
// and says nothing about a removal.
func TestHostCANoWarningWhenNothingWasStored(t *testing.T) {
	e := newTestEnvWith(t, func(s *server.Server) { s.HostCA = nil })
	e.enrollApproved()
	e.seed()
	warn := signCert(t, e)
	if exists(knownHostsOf(e)) {
		t.Fatal("known_hosts written for a CA without a Host CA")
	}
	if strings.Contains(warn, "không còn công bố") {
		t.Fatalf("warning about a removal that never happened: %q", warn)
	}
}

// When the stored key cannot be removed (known_hosts is a symlink), the record
// keeps saying the CA has a Host CA, so that the next run asks again instead of
// trusting TOFU while the old key may still be there.
func TestHostCARecordKeptWhenRemovalFails(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	signCert(t, e)

	target := filepath.Join(t.TempDir(), "elsewhere")
	if err := os.WriteFile(target, []byte("x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(knownHostsOf(e)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, knownHostsOf(e)); err != nil {
		t.Skipf("symlinks not available: %v", err)
	}

	signAnswer(e, func(r *api.SignResponse) { r.HostCA = "" })
	warn := signCert(t, e)
	if !strings.Contains(warn, "không lưu được Host CA") {
		t.Fatalf("no warning about the failed removal: %q", warn)
	}
	if st := agent.LoadHostCAState(e.a.dir); st == nil || !st.HasHostCA {
		t.Fatalf("record = %+v, want HasHostCA=true kept", st)
	}
}
