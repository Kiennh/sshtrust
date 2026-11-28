package ca

import (
	"context"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Lease bounds (review V3/V4): values from Vault are clamped, renewal never
// loops faster than tokenRetryFloor, and only a confirmed explicit max TTL
// stops renewal.

const tenYears = time.Duration(maxVaultSeconds) * time.Second

func TestSecondsClamped(t *testing.T) {
	cases := map[int64]time.Duration{
		math.MinInt64:     0,
		-1:                0,
		0:                 0,
		1:                 time.Second,
		2764800:           768 * time.Hour,
		maxVaultSeconds:   tenYears,
		1 << 40:           tenYears, // used to give a negative Duration
		20211507185753197: tenYears, // used to wrap to 512ns
		math.MaxInt64:     tenYears,
	}
	for in, want := range cases {
		if got := seconds(in); got != want {
			t.Fatalf("seconds(%d) = %v, want %v", in, got, want)
		}
	}
}

func TestTokenRenewalHugeLeaseClamped(t *testing.T) {
	for _, lease := range []string{"1099511627776", "20211507185753197", "9223372036854775807"} {
		t.Run(lease, func(t *testing.T) {
			f := &tokenVault{
				lookup: func() (int, string) { return 200, periodicLookup },
				renew: func(int) (int, string) {
					return 200, `{"auth":{"lease_duration":` + lease + `,"renewable":true}}`
				},
			}
			v, clk, buf := newTokenIssuer(t, f)
			runUntilRenews(t, v, f, clk, 2)
			if len(clk.sleeps) < 3 || clk.sleeps[1] != tenYears/2 || clk.sleeps[2] != tenYears/2 {
				t.Fatalf("sleeps = %v, want half of the 10-year clamp after each renewal", clk.sleeps)
			}
			if strings.Contains(buf.String(), `"level":"WARN"`) {
				t.Fatalf("unexpected WARN: %s", buf)
			}
		})
	}
}

func TestTokenRenewalFloorForTinyLease(t *testing.T) {
	// Period 4s (or Vault granting 1s): never renew more often than
	// tokenRetryFloor.
	for _, lease := range []int{4, 1} {
		f := &tokenVault{
			lookup: func() (int, string) {
				return 200, `{"data":{"ttl":4,"renewable":true,"period":4,"creation_ttl":4,"policies":["default","sshtrust-ca"]}}`
			},
			renew: func(int) (int, string) { return 200, renewOK(lease) },
		}
		v, clk, _ := newTokenIssuer(t, f)
		runUntilRenews(t, v, f, clk, 5)
		for i, d := range clk.sleeps[1:] {
			if d < tokenRetryFloor {
				t.Fatalf("lease %d: sleep[%d] = %v below floor (all: %v)", lease, i+1, d, clk.sleeps)
			}
		}
	}
}

// countingLookup returns body for the first lookup-self and then later(n)
// for the n-th re-lookup (n >= 1).
func countingLookup(n *int, later func(n int) (int, string)) func() (int, string) {
	return func() (int, string) {
		*n++
		if *n == 1 {
			return 200, periodicLookup
		}
		return later(*n - 1)
	}
}

func TestTokenRenewalShortLeaseWithoutExplicitMaxContinues(t *testing.T) {
	// Periodic 768h token, but a mount max_ttl caps every renewal to 1h:
	// renewal must go on (at lease/2), with a single WARN.
	var lookups int
	f := &tokenVault{
		lookup: countingLookup(&lookups, func(int) (int, string) { return 200, periodicLookup }),
		renew:  func(int) (int, string) { return 200, renewOK(3600) },
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 4)
	if f.renewCount() != 4 {
		t.Fatalf("renewals = %d, want 4 (renewal must not stop)", f.renewCount())
	}
	for i, d := range clk.sleeps[1:] {
		if d != 30*time.Minute {
			t.Fatalf("sleep[%d] = %v, want 30m (all: %v)", i+1, d, clk.sleeps)
		}
	}
	if lookups != 1+4 {
		t.Fatalf("lookups = %d, want one per short lease plus the initial one", lookups)
	}
	out := buf.String()
	if n := buf.count("vault granted a shorter lease"); n != 1 {
		t.Fatalf("short-lease WARN %d times, want 1: %s", n, out)
	}
	if strings.Contains(out, "reached its maximum TTL") {
		t.Fatalf("must not claim max TTL without explicit_max_ttl: %s", out)
	}
	assertNoToken(t, out)
}

func TestTokenRenewalShortLeaseWarnsAgainAfterRecovery(t *testing.T) {
	var lookups int
	f := &tokenVault{
		lookup: countingLookup(&lookups, func(int) (int, string) { return 200, periodicLookup }),
		renew: func(n int) (int, string) {
			if n == 2 {
				return 200, renewOK(2764800) // full period again
			}
			return 200, renewOK(3600)
		},
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 3)
	if n := buf.count("vault granted a shorter lease"); n != 2 {
		t.Fatalf("short-lease WARN %d times, want 2 (one per streak): %s", n, buf)
	}
}

func TestTokenRenewalShortLeaseLookupFailsContinues(t *testing.T) {
	var lookups int
	f := &tokenVault{
		lookup: countingLookup(&lookups, func(int) (int, string) { return 503, `{"errors":["Vault is sealed"]}` }),
		renew:  func(int) (int, string) { return 200, renewOK(3600) },
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 3)
	if f.renewCount() != 3 {
		t.Fatalf("renewals = %d, want 3", f.renewCount())
	}
	out := buf.String()
	if !strings.Contains(out, "vault granted a shorter lease") || !strings.Contains(out, "Vault is sealed") {
		t.Fatalf("WARN must carry the lookup error: %s", out)
	}
	assertNoToken(t, out)
}

func TestTokenRenewalZeroLeaseBacksOff(t *testing.T) {
	// lease_duration 0 (or negative) without an explicit max: no busy loop,
	// the delays follow the retry backoff.
	for _, lease := range []int{0, -5} {
		t.Run(strconv.Itoa(lease), func(t *testing.T) {
			var lookups int
			f := &tokenVault{
				lookup: countingLookup(&lookups, func(int) (int, string) { return 200, periodicLookup }),
				renew:  func(int) (int, string) { return 200, renewOK(lease) },
			}
			v, clk, buf := newTokenIssuer(t, f)
			runUntilRenews(t, v, f, clk, 5)
			want := []time.Duration{384 * time.Hour, 30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, tokenRetryMax}
			if len(clk.sleeps) != len(want) {
				t.Fatalf("sleeps = %v, want %v", clk.sleeps, want)
			}
			for i, d := range want {
				if clk.sleeps[i] != d {
					t.Fatalf("sleeps = %v, want %v", clk.sleeps, want)
				}
			}
			if n := buf.count("vault granted a shorter lease"); n != 1 {
				t.Fatalf("WARN %d times, want 1: %s", n, buf)
			}
		})
	}
}

func TestTokenRenewalZeroLeaseWithExplicitMaxStops(t *testing.T) {
	// The cap (issue_time+1h) falls exactly at the first renewal (t=30m), so
	// a lease of 0 there is the real maximum TTL (W1: a cap that is still far
	// away no longer counts, see TestTokenRenewalFarExplicitMaxContinues).
	issue := time.Date(2026, 11, 27, 23, 30, 0, 0, time.UTC)
	f := &tokenVault{
		lookup: func() (int, string) {
			return 200, `{"data":{"ttl":3600,"renewable":true,"explicit_max_ttl":3600,"creation_ttl":3600,
				"issue_time":"` + issue.Format(time.RFC3339Nano) + `","policies":["default","sshtrust-ca"]}}`
		},
		renew: func(int) (int, string) { return 200, renewOK(0) },
	}
	v, _, buf := newTokenIssuer(t, f)
	done := make(chan struct{})
	go func() { v.RunTokenRenewal(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal must stop when the explicit max TTL is confirmed")
	}
	if f.renewCount() != 1 || !strings.Contains(buf.String(), "reached its maximum TTL") {
		t.Fatalf("renewals=%d, log: %s", f.renewCount(), buf)
	}
}
