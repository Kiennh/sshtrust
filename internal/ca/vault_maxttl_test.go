package ca

import (
	"context"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Review W1: explicit_max_ttl > 0 alone must not stop renewal; only a real
// cap (issue_time+explicit_max_ttl) that the new expiry reaches does.

var maxTTLIssue = time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC) // newTokenIssuer's clock start

// periodicWithMax is a periodic token (period/ttl in seconds) with an explicit
// max TTL and the given issue_time.
func periodicWithMax(period, explicitMax int, issueTime string) string {
	p := strconv.Itoa(period)
	return `{"data":{"ttl":` + p + `,"renewable":true,"period":` + p + `,"explicit_max_ttl":` + strconv.Itoa(explicitMax) +
		`,"creation_ttl":` + p + `,"issue_time":"` + issueTime + `","policies":["default","sshtrust-ca"]}}`
}

func runToEnd(t *testing.T, v *VaultIssuer) {
	t.Helper()
	done := make(chan struct{})
	go func() { v.RunTokenRenewal(context.Background()); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("renewal loop did not stop")
	}
}

func TestTokenRenewalFarExplicitMaxContinues(t *testing.T) {
	// Periodic 768h token, explicit max 1 year away, Vault grants a 1h lease
	// (mount/system max_ttl or a transient state): renewal must go on with a
	// single short-lease WARN, never claim the max TTL was reached.
	const year = 365 * 24 * 3600
	f := &tokenVault{
		lookup: func() (int, string) {
			return 200, periodicWithMax(2764800, year, maxTTLIssue.Format(time.RFC3339Nano))
		},
		renew: func(int) (int, string) { return 200, renewOK(3600) },
	}
	v, clk, buf := newTokenIssuer(t, f)
	runUntilRenews(t, v, f, clk, 4)
	if f.renewCount() != 4 {
		t.Fatalf("renewals = %d, want 4 (renewal must not stop)", f.renewCount())
	}
	out := buf.String()
	if n := buf.count("vault granted a shorter lease"); n != 1 {
		t.Fatalf("short-lease WARN %d times, want 1: %s", n, out)
	}
	if n := buf.count(`"level":"WARN"`); n != 1 {
		t.Fatalf("WARN %d times, want exactly the short-lease one: %s", n, out)
	}
	if strings.Contains(out, "reached its maximum TTL") {
		t.Fatalf("far explicit max must not stop renewal: %s", out)
	}
	if !strings.Contains(out, `"max_expires_at":"2027-11-28T00:00:00Z"`) {
		t.Fatalf("WARN must show the real cap: %s", out)
	}
	assertNoToken(t, out)
}

func TestTokenRenewalNearExplicitMaxStops(t *testing.T) {
	// Period/ttl 1h, renewal at t=30m grants the full 1h: expires 1h30m. The
	// cap is issue_time+5400s+extra. Reached when expires >= cap - tolerance.
	for _, tc := range []struct {
		name      string
		extra     int // seconds added to the 5400s cap
		wantStops bool
	}{
		{"expiry at the cap", 0, true},
		{"within tolerance", int(tokenCapTolerance / time.Second), true}, // expires == cap - tolerance
		{"just outside tolerance", int(tokenCapTolerance/time.Second) + 1, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := &tokenVault{
				lookup: func() (int, string) {
					return 200, periodicWithMax(3600, 5400+tc.extra, maxTTLIssue.Format(time.RFC3339Nano))
				},
				renew: func(int) (int, string) { return 200, renewOK(3600) },
			}
			v, clk, buf := newTokenIssuer(t, f)
			if !tc.wantStops {
				runUntilRenews(t, v, f, clk, 1)
				if f.renewCount() != 1 || strings.Contains(buf.String(), "reached its maximum TTL") {
					t.Fatalf("renewals=%d, must not stop: %s", f.renewCount(), buf)
				}
				return
			}
			runToEnd(t, v)
			out := buf.String()
			capAt := maxTTLIssue.Add(time.Duration(5400+tc.extra) * time.Second).Format(time.RFC3339)
			if f.renewCount() != 1 || !strings.Contains(out, "reached its maximum TTL") ||
				!strings.Contains(out, `"max_expires_at":"`+capAt+`"`) || !strings.Contains(out, `"expires_at":"2026-11-28T01:30:00Z"`) {
				t.Fatalf("renewals=%d, want stop with max_expires_at %s: %s", f.renewCount(), capAt, out)
			}
			assertNoToken(t, out)
		})
	}
}

func TestTokenRenewalExplicitMaxUnknownIssueTimeContinues(t *testing.T) {
	// explicit_max_ttl > 0 but the cap cannot be computed: a short lease must
	// not stop renewal (safer to keep renewing than to let the token die).
	for _, issue := range []string{"", "not-a-time"} {
		t.Run("issue_time="+issue, func(t *testing.T) {
			f := &tokenVault{
				lookup: func() (int, string) { return 200, periodicWithMax(2764800, 7200, issue) },
				renew:  func(int) (int, string) { return 200, renewOK(3600) },
			}
			v, clk, buf := newTokenIssuer(t, f)
			runUntilRenews(t, v, f, clk, 3)
			out := buf.String()
			if f.renewCount() != 3 || strings.Contains(out, "reached its maximum TTL") {
				t.Fatalf("renewals=%d, must not stop: %s", f.renewCount(), out)
			}
			if n := buf.count("vault granted a shorter lease"); n != 1 {
				t.Fatalf("short-lease WARN %d times, want 1: %s", n, out)
			}
		})
	}
}

func TestTokenRenewalFloorViaLookupBranch(t *testing.T) {
	// Short leases of a large-period token are suspected of hitting the cap
	// and go through lookup-self; the next renewal must still wait at least
	// tokenRetryFloor (lease/2 would be 1s).
	const year = 365 * 24 * 3600
	for name, lookup := range map[string]string{
		"no explicit max":  periodicLookup,
		"far explicit max": periodicWithMax(2764800, year, maxTTLIssue.Format(time.RFC3339Nano)),
	} {
		t.Run(name, func(t *testing.T) {
			var lookups int
			f := &tokenVault{
				lookup: func() (int, string) { lookups++; return 200, lookup },
				renew:  func(int) (int, string) { return 200, renewOK(2) },
			}
			v, clk, _ := newTokenIssuer(t, f)
			runUntilRenews(t, v, f, clk, 4)
			if lookups < 1+4 {
				t.Fatalf("lookups = %d, want the lookup-self branch taken for every short lease", lookups)
			}
			if len(clk.sleeps) < 5 {
				t.Fatalf("sleeps = %v", clk.sleeps)
			}
			for i, d := range clk.sleeps[1:] {
				if d < tokenRetryFloor {
					t.Fatalf("sleep[%d] = %v below the %v floor (all: %v)", i+1, d, tokenRetryFloor, clk.sleeps)
				}
			}
		})
	}
}
