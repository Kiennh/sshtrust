package node

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func fev(kind, acct, addr, keyID, serial string, at time.Time) Event {
	return Event{At: at, Kind: kind, Account: acct, RemoteAddr: addr, KeyID: keyID, Serial: serial}
}

func adm(l *FailedLimiter, ev Event) bool { return l.Admit(&ev) }

const trustedFP = "SHA256:trustedtrustedtrustedtrustedtrustedtru"

func TestFailedLimiter(t *testing.T) {
	t0 := time.Date(2026, 11, 26, 9, 0, 5, 0, time.UTC)
	l := &FailedLimiter{PerWindow: 3, Log: quiet(), Trusted: func(fp string) bool { return fp == trustedFP }}

	// Identical (account, addr) repeats within a window collapse to one event.
	if !adm(l, fev("login_failed", "root", "1.1.1.1", "", "", t0)) {
		t.Fatal("first failure must pass")
	}
	for i := 0; i < 50; i++ {
		if adm(l, fev("login_failed", "root", "1.1.1.1", "", "", t0.Add(time.Duration(i)*time.Second/2))) {
			t.Fatal("repeat not coalesced")
		}
	}
	// Different address / account are separate, up to the cap.
	if !adm(l, fev("login_failed", "root", "2.2.2.2", "", "", t0)) || !adm(l, fev("login_failed", "admin", "1.1.1.1", "", "", t0)) {
		t.Fatal("distinct failures must pass")
	}
	if adm(l, fev("login_failed", "admin", "3.3.3.3", "", "", t0)) {
		t.Fatal("cap exceeded but event passed")
	}
	// Logins and failures with a cert of a TRUSTED CA are never limited, even when the cap is hit.
	tf := func(serial string) Event {
		e := fev("login_failed", "root", "1.1.1.1", "k@d", serial, t0)
		e.CAFingerprint = trustedFP
		return e
	}
	for i := 0; i < 10; i++ {
		if !adm(l, fev("login", "ubuntu", "1.1.1.1", "k@d", "1", t0)) {
			t.Fatal("login limited")
		}
		if !adm(l, tf(fmt.Sprint(i))) {
			t.Fatal("trusted-CA cert failure limited")
		}
	}
	// Next window: counters reset, the same key passes again.
	if !adm(l, fev("login_failed", "root", "1.1.1.1", "", "", t0.Add(time.Minute))) {
		t.Fatal("new window must reset")
	}
	// Slightly older event after the bucket moved on counts in the current window.
	if adm(l, fev("login_failed", "root", "1.1.1.1", "", "", t0.Add(59*time.Second))) {
		t.Fatal("out-of-order repeat not coalesced")
	}
}

func TestFailedLimiterBoundedAndDisable(t *testing.T) {
	l := &FailedLimiter{}
	t0 := time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
	passed := 0
	for i := 0; i < 5000; i++ {
		if adm(l, fev("login_failed", fmt.Sprintf("u%d", i), "9.9.9.9", "", "", t0)) {
			passed++
		}
	}
	if passed != DefaultFailedPerWindow || len(l.seen) > DefaultFailedPerWindow {
		t.Fatalf("passed %d, state %d", passed, len(l.seen))
	}
	off := &FailedLimiter{PerWindow: -1}
	for i := 0; i < 1000; i++ {
		if !adm(off, fev("login_failed", "x", "1.1.1.1", "", "", t0)) {
			t.Fatal("disabled limiter dropped an event")
		}
	}
}

func TestShipperAppliesFailedLimiter(t *testing.T) {
	src := newChanSource()
	p := &fakePoster{}
	state := filepath.Join(t.TempDir(), "s")
	stop := runShipper(t, fastShipper(src, p, state))
	<-src.from
	mk := func(kind, acct string, off int64) Item {
		it := item(acct, off)
		it.Ev.Kind = kind
		it.Ev.At = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)
		it.Ev.Finalize()
		return it
	}
	for i := 1; i <= 5; i++ {
		src.feed <- mk("login_failed", "root", int64(i)) // 5 identical scanner failures
	}
	ok := mk("login", "ubuntu-dev", 6)
	ok.Ev.KeyID, ok.Ev.Serial = "kien@d", "5"
	src.feed <- ok
	waitFor(t, "delivery", func() bool { return len(p.accounts()) == 2 })
	waitFor(t, "state", func() bool { return statePos(t, state).Offset == 6 })
	stop()
	if got := p.accounts(); got[0] != "root" || got[1] != "ubuntu-dev" {
		t.Fatalf("%v", got)
	}
}

// Medium-1: certs minted by an unknown CA (fresh serial/key_id each time) must not
// exhaust the quota or slip through as "has a cert".
func TestFailedLimiterForeignCA(t *testing.T) {
	t0 := time.Date(2026, 11, 26, 9, 0, 5, 0, time.UTC)
	l := &FailedLimiter{PerWindow: 3, Log: quiet(), Trusted: func(fp string) bool { return fp == trustedFP }}
	passed := 0
	for i := 0; i < 500; i++ {
		e := fev("login_failed", "root", "6.6.6.6", fmt.Sprintf("evil%d@d", i), fmt.Sprint(i), t0)
		e.CAFingerprint = "SHA256:attackerattackerattackerattackerattacke"
		if l.Admit(&e) {
			passed++
			if e.KeyID != "" || e.Serial != "" || e.CAFingerprint != "" {
				t.Fatalf("foreign cert fields were sent: %+v", e)
			}
		}
	}
	if passed != 1 {
		t.Fatalf("same (account, addr) must coalesce regardless of serial/key_id: %d passed", passed)
	}
	// Many distinct accounts with foreign certs are capped.
	for i := 0; i < 500; i++ {
		e := fev("login_failed", fmt.Sprintf("u%d", i), "7.7.7.7", "x@y", fmt.Sprint(i), t0)
		e.CAFingerprint = "SHA256:attackerattackerattackerattackerattacke"
		if l.Admit(&e) {
			passed++
		}
	}
	if passed != 3 {
		t.Fatalf("cap not applied to foreign-CA failures: %d", passed)
	}
	// A failure without CA fingerprint but with key_id/serial is untrusted too; the trusted CA is untouched.
	e := fev("login_failed", "root", "8.8.8.8", "k@d", "1", t0)
	if l.Admit(&e) || e.KeyID != "" {
		t.Fatal("cert failure without a known CA must be limited and stripped")
	}
	good := fev("login_failed", "root", "6.6.6.6", "kien@d", "9", t0)
	good.CAFingerprint = trustedFP
	if !l.Admit(&good) || good.KeyID != "kien@d" || good.Serial != "9" {
		t.Fatalf("trusted CA failure must pass unchanged: %+v", good)
	}
	// No Trusted func: nothing is trusted.
	nl := &FailedLimiter{PerWindow: 1}
	e1 := fev("login_failed", "a", "1.1.1.1", "k", "1", t0)
	e1.CAFingerprint = trustedFP
	e2 := fev("login_failed", "b", "1.1.1.1", "k", "2", t0)
	e2.CAFingerprint = trustedFP
	if !nl.Admit(&e1) || nl.Admit(&e2) {
		t.Fatal("without a keyring everything is limited")
	}
}

func TestCAKeyring(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "user_ca.pub")
	k := NewCAKeyring(path)
	if k.Trusted("SHA256:x") || k.Trusted("") {
		t.Fatal("empty keyring trusts nothing")
	}
	a, fpA := pubLine(t)
	b, fpB := pubLine(t)
	if err := os.WriteFile(path, a, 0o644); err != nil {
		t.Fatal(err)
	}
	if !k.Trusted(fpA) || k.Trusted(fpB) {
		t.Fatal("A only")
	}
	// Rotation: file replaced, picked up.
	if err := os.WriteFile(path, append(append([]byte{}, a...), b...), 0o644); err != nil {
		t.Fatal(err)
	}
	if !k.Trusted(fpA) || !k.Trusted(fpB) {
		t.Fatal("A and B after reload")
	}
	// A corrupt or missing file keeps the previous set.
	os.WriteFile(path, []byte("garbage\n"), 0o644)
	if !k.Trusted(fpA) {
		t.Fatal("corrupt file must not drop trust")
	}
	os.Remove(path)
	if !k.Trusted(fpB) {
		t.Fatal("missing file must not drop trust")
	}
}
