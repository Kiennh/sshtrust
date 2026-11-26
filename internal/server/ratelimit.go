package server

import (
	"sync"
	"time"
)

// Limits caps request rates per key. Zero fields take the defaults below;
// a negative value disables that limit.
//
// LIMITATION: counters live in the memory of each CA replica. With N
// replicas behind a load balancer the effective limit is up to N times the
// configured value, and counters reset on restart. That is enough to stop a
// single misbehaving token from flooding signing or the audit table; a
// shared limiter (e.g. at the load balancer) is needed for exact quotas.
type Limits struct {
	SignPerMinute      int // POST /v1/ssh/sign per Keycloak sub
	HostSignPerMinute  int // POST /v1/hosts/sign per sub
	DenyAuditPerMinute int // denial audit events stored per sub (rest: log only)
	// Node event budgets per node client, by kind, so that failed logins
	// (attacker-driven: anyone can present a cert from a foreign CA) can
	// never use up the budget of successful logins. Events over budget are
	// dropped; duplicates (idempotent resends) cost nothing.
	NodeEventsPerMinute int // ssh.login
	NodeEventsPerHour   int
	NodeFailedPerMinute int // ssh.login_failed
	NodeFailedPerHour   int
}

const (
	defaultSignPerMinute       = 30
	defaultHostSignPerMinute   = 10
	defaultDenyAuditPerMinute  = 20
	defaultNodeEventsPerMinute = 600
	defaultNodeEventsPerHour   = 20000
	defaultNodeFailedPerMinute = 120
	defaultNodeFailedPerHour   = 2000
)

func (l *Limits) applyDefaults() {
	set := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	set(&l.SignPerMinute, defaultSignPerMinute)
	set(&l.HostSignPerMinute, defaultHostSignPerMinute)
	set(&l.DenyAuditPerMinute, defaultDenyAuditPerMinute)
	set(&l.NodeEventsPerMinute, defaultNodeEventsPerMinute)
	set(&l.NodeEventsPerHour, defaultNodeEventsPerHour)
	set(&l.NodeFailedPerMinute, defaultNodeFailedPerMinute)
	set(&l.NodeFailedPerHour, defaultNodeFailedPerHour)
}

// windowLimiter is a fixed-window counter per key.
type windowLimiter struct {
	max    int // <= 0: unlimited
	window time.Duration

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	start time.Time
	n     int
}

func newWindowLimiter(max int, window time.Duration) *windowLimiter {
	return &windowLimiter{max: max, window: window, buckets: map[string]*bucket{}}
}

// allowN consumes up to n units for key at now and returns how many were
// granted (0..n). first is true when this call is the first in the current
// window to be refused anything, so callers can log once per window.
func (l *windowLimiter) allowN(key string, n int, now time.Time) (granted int, first bool) {
	if l == nil || l.max <= 0 {
		return n, false
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Sub(l.lastSweep) > l.window {
		for k, b := range l.buckets {
			if now.Sub(b.start) >= l.window {
				delete(l.buckets, k)
			}
		}
		l.lastSweep = now
	}
	b := l.buckets[key]
	if b == nil || now.Sub(b.start) >= l.window {
		b = &bucket{start: now}
		l.buckets[key] = b
	}
	granted = min(n, max(0, l.max-b.n))
	first = granted < n && b.n <= l.max
	b.n += n
	return granted, first
}

// hasRoom reports whether key has budget left at now, consuming nothing.
func (l *windowLimiter) hasRoom(key string, now time.Time) bool {
	if l == nil || l.max <= 0 {
		return true
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.buckets[key]
	return b == nil || now.Sub(b.start) >= l.window || b.n < l.max
}

func (l *windowLimiter) allow(key string, now time.Time) (ok, first bool) {
	g, f := l.allowN(key, 1, now)
	return g == 1, f
}

type limiters struct {
	sign, hostSign, denyAudit *windowLimiter
	// node event budgets: [0] ssh.login, [1] ssh.login_failed
	nodeMinute, nodeHour [2]*windowLimiter
}

// nodeBudget is a per-kind node event budget (minute + hour windows).
type nodeBudget struct{ minute, hour *windowLimiter }

func (b nodeBudget) hasRoom(key string, now time.Time) bool {
	return b.minute.hasRoom(key, now) && b.hour.hasRoom(key, now)
}

func (b nodeBudget) consume(key string, now time.Time) {
	b.minute.allowN(key, 1, now)
	b.hour.allowN(key, 1, now)
}

func (l *limiters) node(failed bool) nodeBudget {
	i := 0
	if failed {
		i = 1
	}
	return nodeBudget{l.nodeMinute[i], l.nodeHour[i]}
}

func newLimiters(l Limits) *limiters {
	return &limiters{
		sign:       newWindowLimiter(l.SignPerMinute, time.Minute),
		hostSign:   newWindowLimiter(l.HostSignPerMinute, time.Minute),
		denyAudit:  newWindowLimiter(l.DenyAuditPerMinute, time.Minute),
		nodeMinute: [2]*windowLimiter{newWindowLimiter(l.NodeEventsPerMinute, time.Minute), newWindowLimiter(l.NodeFailedPerMinute, time.Minute)},
		nodeHour:   [2]*windowLimiter{newWindowLimiter(l.NodeEventsPerHour, time.Hour), newWindowLimiter(l.NodeFailedPerHour, time.Hour)},
	}
}
