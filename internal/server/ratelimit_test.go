package server

import (
	"fmt"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWindowLimiterKeyCap(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	l := newWindowLimiterCap(2, time.Minute, 3)
	for i := range 3 {
		if ok, _ := l.allow(fmt.Sprintf("k%d", i), t0); !ok {
			t.Fatalf("k%d refused", i)
		}
	}
	// Full: new keys share one overflow bucket (limit 2 for all of them).
	for i := 3; i < 5; i++ {
		if ok, _ := l.allow(fmt.Sprintf("k%d", i), t0); !ok {
			t.Fatalf("overflow k%d refused within shared budget", i)
		}
	}
	if ok, _ := l.allow("k99", t0); ok {
		t.Fatal("overflow bucket must be limited")
	}
	if !l.hasRoom("k0", t0) || l.hasRoom("k100", t0) {
		t.Fatal("hasRoom must follow the same slot as allow")
	}
	// Tracked keys keep their own budget while full.
	if ok, _ := l.allow("k0", t0); !ok {
		t.Fatal("tracked key lost its budget")
	}
	if n := len(l.buckets); n > 3+1 {
		t.Fatalf("map grew to %d", n)
	}
	// Many more keys: still bounded.
	for i := range 1000 {
		l.allow(fmt.Sprintf("x%d", i), t0.Add(time.Second))
	}
	if n := len(l.buckets); n > 3+1 {
		t.Fatalf("map grew to %d", n)
	}
	// Once buckets expire, new keys get their own bucket again.
	t1 := t0.Add(time.Minute + time.Second)
	if ok, _ := l.allow("fresh", t1); !ok {
		t.Fatal("fresh key after expiry refused")
	}
	if _, ok := l.buckets["fresh"]; !ok {
		t.Fatal("fresh key must get its own bucket after expired ones are swept")
	}
}

func TestWindowLimiterCapSweepsExpiredFirst(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	l := newWindowLimiterCap(1, time.Minute, 2)
	l.allow("old", t0)
	l.allow("mid", t0.Add(30*time.Second))
	// "old" expired, "mid" not, and the periodic sweep has not run yet
	// (lastSweep = t0): the full path must drop "old" for "new".
	t1 := t0.Add(61 * time.Second)
	if ok, _ := l.allow("new", t1); !ok {
		t.Fatal("new refused")
	}
	if _, ok := l.buckets["new"]; !ok {
		t.Fatal("new must replace the expired bucket, not overflow")
	}
	if _, ok := l.buckets["mid"]; !ok {
		t.Fatal("unexpired bucket must stay")
	}
}

func TestWindowLimiterDisabledKeepsNoState(t *testing.T) {
	l := newWindowLimiterCap(-1, time.Minute, 1)
	for i := range 100 {
		if ok, _ := l.allow(fmt.Sprintf("k%d", i), time.Now()); !ok {
			t.Fatal("disabled limiter refused")
		}
	}
	if len(l.buckets) != 0 {
		t.Fatalf("disabled limiter stored %d buckets", len(l.buckets))
	}
}

func TestPublicLimitersCapped(t *testing.T) {
	var lim Limits
	lim.applyDefaults()
	ls := newLimiters(lim)
	if ls.install.maxKeys != publicMaxKeys || ls.binary.maxKeys != publicMaxKeys {
		t.Fatalf("public caps %d/%d", ls.install.maxKeys, ls.binary.maxKeys)
	}
	if ls.sign.maxKeys != defaultMaxKeys {
		t.Fatalf("sign cap %d", ls.sign.maxKeys)
	}
	// Rotating IPv6 addresses inside many /64s: bounded by the cap.
	now := time.Now()
	for i := range publicMaxKeys + 500 {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = fmt.Sprintf("[2001:db8:%x:%x::1]:1", i>>16, i&0xffff)
		ls.binary.allow((&Server{}).ipKey(r), now)
	}
	if n := len(ls.binary.buckets); n > publicMaxKeys+1 {
		t.Fatalf("binary limiter grew to %d", n)
	}
}

func TestIPKey(t *testing.T) {
	cases := map[string]string{
		"192.0.2.1:1234":             "192.0.2.1",
		"[::ffff:192.0.2.1]:1234":    "192.0.2.1",
		"[2001:db8:a:b:1:2:3:4]:443": "2001:db8:a:b::/64",
		"[2001:db8:a:b::ffff]:443":   "2001:db8:a:b::/64",
		"[fe80::1%eth0]:22":          "fe80::/64",
		"[::1]:8443":                 "::/64",
		"not-an-addr":                "not-an-addr",
	}
	for in, want := range cases {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = in
		if got := (&Server{}).ipKey(r); got != want {
			t.Errorf("ipKey(%q) = %q, want %q", in, got, want)
		}
	}
	// X-Forwarded-For is never trusted.
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "192.0.2.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.5")
	if got := (&Server{}).ipKey(r); got != "192.0.2.1" {
		t.Errorf("XFF changed key: %q", got)
	}
}
