package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/server"
)

// Tests for R5-02: the state dir (known_hosts, certificates, record) belongs to
// no CA in particular. After a change of ca_url the Host CA of the old CA must
// not be used, and a certificate of the old CA must not be reused.

// newOtherCA starts a second CA (its own user CA and Host CA) and enrolls the
// device of e there with e's device key. The discovery answer of that CA is
// written into e's state dir, as a cache of the new ca_url would be.
func newOtherCA(t *testing.T, e *testEnv, mutate func(*server.Server), pattern string) *testEnv {
	t.Helper()
	other := newTestEnvWith(t, mutate)
	other.a.ks = e.a.ks
	other.enrollApproved()
	other.seed()
	if err := agent.SaveDiscoveryCache(e.a.dir, &agent.DiscoveryCache{CAURL: other.api.URL, FetchedAt: time.Now(),
		ClientDiscovery: agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: pattern}}); err != nil {
		t.Fatal(err)
	}
	return other
}

// switchTo points e's app at the CA of other, as after a change of ca_url in
// config.json. The state dir, the device key and the token stay.
func switchTo(e, other *testEnv) {
	e.a.ca.BaseURL = other.api.URL
	e.a.discoverer.CAURL = other.api.URL
	e.a.hostKRL.CAURL = other.api.URL
	e.a.cfg.CAURL = other.api.URL
	e.a.cfg.DeviceID = other.a.cfg.DeviceID
	restartApp(e)
	e.reset()
}

// knownHostsKey is the key of the @cert-authority line in b ("" when none).
func knownHostsKey(b string) string {
	f := strings.Fields(b)
	if len(f) < 4 || f[0] != "@cert-authority" {
		return ""
	}
	return strings.Join(f[2:], " ")
}

func readOrEmpty(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The new CA has its own Host CA for a new pattern: the old key is replaced, and
// the new one is the only one stored. The certificate is asked again too.
func TestHostCAOldCAKeyNotUsedAfterCAChange(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	oldKH := readOrEmpty(t, knownHostsFile(e))
	oldKey := knownHostsKey(oldKH)
	if oldKey == "" {
		t.Fatalf("no Host CA learned from the first CA: %q", oldKH)
	}
	other := newOtherCA(t, e, nil, "10.0.0.5")
	switchTo(e, other)
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs == signs {
		t.Fatal("the new CA was not asked for a certificate")
	}
	kh := readOrEmpty(t, knownHostsFile(e))
	if k := knownHostsKey(kh); k == "" || k == oldKey {
		t.Fatalf("known_hosts holds %q, want the new CA's Host CA", kh)
	}
	if !strings.HasPrefix(kh, "@cert-authority 10.0.0.5,[10.0.0.5]:* ") {
		t.Fatalf("known_hosts does not follow the new pattern: %q", kh)
	}
	st := agent.LoadHostCAState(e.a.dir)
	if st == nil || st.CAURL != other.api.URL || !st.HasHostCA {
		t.Fatalf("record = %+v, want the new CA", st)
	}
	if !pinsHostCA(e) {
		t.Fatalf("host not pinned to the new CA: %s", e.out)
	}
}

// The new CA has no Host CA: the old CA's key must not stay in known_hosts, and
// the certified host is connected with the usual warning.
func TestHostCAOldKeyRemovedWhenNewCAHasNoHostCA(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	if readOrEmpty(t, knownHostsFile(e)) == "" {
		t.Fatal("no known_hosts learned from the first CA")
	}
	other := newOtherCA(t, e, func(s *server.Server) { s.HostCA = nil }, "10.0.0.5")
	switchTo(e, other)
	if code := sshOnce(e); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if kh := readOrEmpty(t, knownHostsFile(e)); kh != "" {
		t.Fatalf("the old CA's Host CA is still stored: %q", kh)
	}
	if pinsHostCA(e) {
		t.Fatalf("strict check with the old CA's key: %s", e.out)
	}
	st := agent.LoadHostCAState(e.a.dir)
	if st == nil || st.CAURL != other.api.URL || st.HasHostCA {
		t.Fatalf("record = %+v, want the new CA without Host CA", st)
	}
}

// A host the new CA does not certify keeps a certificate of the old CA that
// still covers it. That certificate is not reused: the new CA signs it again.
func TestCertOfOldCANotReusedAfterCAChange(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	path := agent.ServerCertPath(e.a.dir, "sshd-1", "ubuntu")
	before, err := agent.ReadCert(path)
	if err != nil {
		t.Fatal(err)
	}
	other := newOtherCA(t, e, nil, "10.0.0.6")
	switchTo(e, other)
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs == signs {
		t.Fatal("a certificate of the old CA was reused")
	}
	after, err := agent.ReadCert(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(after.SignatureKey.Marshal()) == string(before.SignatureKey.Marshal()) {
		t.Fatal("the certificate is still signed by the old CA")
	}
}
