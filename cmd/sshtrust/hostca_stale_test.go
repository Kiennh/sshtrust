package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/server"
)

// Tests for R5-01: a recorded "CA has no Host CA" answer is not trusted when the
// host_pattern changed since, or when it is older than hostCARecheckAfter. A
// certified host with no known_hosts then asks the CA again, while the
// certificate is still valid. A fresh answer for the same pattern costs no sign.

// editHostCARecord changes the Host CA record of e's state dir in place.
func editHostCARecord(t *testing.T, e *testEnv, edit func(*agent.HostCAState)) {
	t.Helper()
	st := agent.LoadHostCAState(e.a.dir)
	if st == nil {
		t.Fatal("no Host CA record to edit")
	}
	edit(st)
	if err := agent.SaveHostCAState(e.a.dir, st); err != nil {
		t.Fatal(err)
	}
}

// learnCert runs `cert -s sshd-1` once: a valid certificate and the record of
// the CA's answer.
func learnCert(t *testing.T, e *testEnv) {
	t.Helper()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("cert: exit %d\nerr: %s", code, e.errw)
	}
	e.reset()
}

// A record "no Host CA" for the current pattern and fresh: the CA is not asked
// again, and the certified host connects with the warning as before.
func TestHostCAFreshNoHostCARecordDoesNotResign(t *testing.T) {
	e := newTestEnvWith(t, func(s *server.Server) { s.HostCA = nil })
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	if st := agent.LoadHostCAState(e.a.dir); st == nil || st.HasHostCA {
		t.Fatalf("record = %+v, want HasHostCA=false", st)
	}
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs != signs {
		t.Fatal("a fresh 'no Host CA' record asked the CA again")
	}
	if !strings.Contains(e.errw.String(), "CA không có Host CA") {
		t.Fatalf("no warning: %s", e.errw)
	}
}

// The record says "no Host CA" for another host_pattern: the CA is asked again,
// it answers with a Host CA, and the host is pinned from then on.
func TestHostCAPatternChangedAsksCAAgain(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	editHostCARecord(t, e, func(st *agent.HostCAState) {
		st.HasHostCA = false
		st.HostPattern = "old.example.com"
	})
	if err := os.Remove(knownHostsFile(e)); err != nil {
		t.Fatal(err)
	}
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs == signs {
		t.Fatal("the pattern changed, but the CA was not asked again while the certificate is valid")
	}
	if !pinsHostCA(e) {
		t.Fatalf("host still trusted by TOFU: %s", e.out)
	}
	st := agent.LoadHostCAState(e.a.dir)
	if st == nil || !st.HasHostCA || st.HostPattern != harnessHostPattern {
		t.Fatalf("record = %+v, want the Host CA and the current pattern", st)
	}
	// The answer is fresh now: the next run must not ask again.
	signs = e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("second run: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs != signs {
		t.Fatal("second run asked the CA again")
	}
}

// The record is older than hostCARecheckAfter and the CA has a Host CA: the
// certified host gets its Host CA back.
func TestHostCAExpiredRecordAsksCAAgain(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	editHostCARecord(t, e, func(st *agent.HostCAState) {
		st.HasHostCA = false
		st.CheckedAt = time.Now().Add(-hostCARecheckAfter - time.Hour)
	})
	if err := os.Remove(knownHostsFile(e)); err != nil {
		t.Fatal(err)
	}
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs == signs {
		t.Fatal("an expired record did not ask the CA again")
	}
	if !pinsHostCA(e) {
		t.Fatalf("host still trusted by TOFU: %s", e.out)
	}
}

// The CA really has no Host CA and the record expired: one sign per expiry, not
// one per run.
func TestHostCAExpiredNoHostCAResignsOncePerExpiry(t *testing.T) {
	e := newTestEnvWith(t, func(s *server.Server) { s.HostCA = nil })
	e.enrollApproved()
	e.seed()
	learnCert(t, e)
	old := time.Now().Add(-hostCARecheckAfter - time.Hour)
	editHostCARecord(t, e, func(st *agent.HostCAState) { st.CheckedAt = old })
	signs := e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 1: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs != signs+1 {
		t.Fatalf("run 1 signed %d times, want 1", e.signs-signs)
	}
	if st := agent.LoadHostCAState(e.a.dir); st == nil || !st.CheckedAt.After(old) {
		t.Fatalf("record not renewed: %+v", st)
	}
	signs = e.signs
	if code := sshOnce(e); code != 0 {
		t.Fatalf("run 2: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if e.signs != signs {
		t.Fatal("run 2 asked the CA again within the recheck interval")
	}
}
