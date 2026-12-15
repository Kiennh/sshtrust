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
	SignPerMinute int // POST /v1/ssh/sign per Keycloak sub
	// EnrollPerHour: POST /v1/devices per Keycloak sub. Enrolling is rare;
	// this bounds how fast one account can fill the devices table (pending
	// devices are further capped per owner, see maxPendingDevicesPerOwner).
	EnrollPerHour      int
	HostSignPerMinute  int // POST /v1/hosts/sign per sub
	DenyAuditPerMinute int // denial audit events stored per sub (rest: log only)
	// DirectorySearchPerMinute: GET /v1/admin/directory/users per admin sub.
	// Enough for type-ahead search; bounds how fast a (stolen) admin token
	// can page through the Keycloak user list and the load on Keycloak.
	DirectorySearchPerMinute int
	// HostAllowWritePerMinute: POST and DELETE /v1/admin/host-allow per
	// admin sub (together). Generous for manual use; bounds scripted churn.
	HostAllowWritePerMinute int
	// WorkloadPerMinute: requests per workload (issuer + sub) on /v1/workload/*,
	// per minute (workload.requests_per_minute; default 30).
	WorkloadPerMinute int
	// WorkloadEnrollPerIssuerPerMinute: POST /v1/workload/enroll per token
	// issuer, so one platform tenant cannot fill the pending queue (default 30).
	WorkloadEnrollPerIssuerPerMinute int
	// WorkloadEnrollFailPerMinute: enroll requests of one workload (issuer +
	// sub) that ended in a refusal, per minute (default 5). Bounds probing of
	// the server inventory through the enroll answers (M4).
	WorkloadEnrollFailPerMinute int
	// Node event budgets per node client, by kind, so that failed logins
	// (attacker-driven: anyone can present a cert from a foreign CA) can
	// never use up the budget of successful logins. Events over budget are
	// dropped; duplicates (idempotent resends) cost nothing.
	NodeEventsPerMinute int // ssh.login
	NodeEventsPerHour   int
	NodeFailedPerMinute int // ssh.login_failed
	NodeFailedPerHour   int
	// Public node bootstrap routes, per client IP (IPv6: per /64, see
	// ipKey). The key is the TCP peer address unless the peer is in
	// Server.TrustedProxies (http.trusted_proxies), in which case it is the
	// client from X-Forwarded-For. Behind a proxy WITHOUT trusted_proxies
	// every request shares one key and one anonymous client can use up the
	// budget for everyone: set trusted_proxies, or limit these paths at the
	// proxy/LB and keep these as a backstop, or disable them (negative).
	//
	// InstallPerMinute: GET /install.sh, /i/{token} and /dl/SHA256SUMS
	// (small responses).
	InstallPerMinute int
	// ClientConfigPerMinute: GET /v1/client-config. Its own budget, so that
	// clients polling it cannot starve /install.sh (or the reverse).
	ClientConfigPerMinute int
	// BinaryPerMinute: GET /dl/sshtrust-node-linux-{amd64,arm64} (several MB
	// each); far lower so one IP cannot drain bandwidth.
	BinaryPerMinute int
	// KRLPerMinute: GET /v1/krl and /v1/krl/host together (public; a node
	// polls them every few minutes, and many nodes may share one NAT address).
	KRLPerMinute int
	// AuthFailedPerMinute: requests that FAIL bearer authentication (no
	// bearer, bad or expired token) per client IP (same key as the routes
	// above), on every endpoint behind s.auth. Past it the failed request
	// gets 429 instead of 401; requests with a valid token are never counted
	// or refused (authfail.go). Default 120; negative = off.
	AuthFailedPerMinute int
}

const (
	defaultSignPerMinute        = 30
	defaultEnrollPerHour        = 20
	defaultHostSignPerMinute    = 10
	defaultDenyAuditPerMinute   = 20
	defaultDirectoryPerMinute   = 60
	defaultHostAllowPerMinute   = 30
	defaultNodeEventsPerMinute  = 600
	defaultNodeEventsPerHour    = 20000
	defaultNodeFailedPerMinute  = 120
	defaultNodeFailedPerHour    = 2000
	defaultInstallPerMinute     = 120
	defaultClientConfigPerMin   = 120
	defaultBinaryPerMinute      = 10
	defaultKRLPerMinute         = 120
	defaultAuthFailedPerMinute  = 120
	defaultWorkloadPerMinute    = 30
	defaultWorkloadEnrollIssuer = 30
	defaultWorkloadEnrollFail   = 5

	// defaultMaxKeys caps the buckets held by one limiter. Authenticated
	// limiters are keyed by Keycloak sub / node client, so real deployments
	// stay far below it; it only bounds memory against key churn.
	defaultMaxKeys = 100_000
	// publicMaxKeys caps limiters keyed by client IP on unauthenticated
	// routes, where an attacker controls key churn (IPv6 addresses).
	publicMaxKeys = 10_000
	// overflowKey is the shared bucket for new keys while a limiter is full.
	// It cannot collide with a real key: those are subs, client IDs or IPs.
	overflowKey = "\x00overflow"
)

func (l *Limits) applyDefaults() {
	set := func(v *int, d int) {
		if *v == 0 {
			*v = d
		}
	}
	set(&l.SignPerMinute, defaultSignPerMinute)
	set(&l.EnrollPerHour, defaultEnrollPerHour)
	set(&l.HostSignPerMinute, defaultHostSignPerMinute)
	set(&l.DenyAuditPerMinute, defaultDenyAuditPerMinute)
	set(&l.DirectorySearchPerMinute, defaultDirectoryPerMinute)
	set(&l.HostAllowWritePerMinute, defaultHostAllowPerMinute)
	set(&l.NodeEventsPerMinute, defaultNodeEventsPerMinute)
	set(&l.NodeEventsPerHour, defaultNodeEventsPerHour)
	set(&l.NodeFailedPerMinute, defaultNodeFailedPerMinute)
	set(&l.NodeFailedPerHour, defaultNodeFailedPerHour)
	set(&l.InstallPerMinute, defaultInstallPerMinute)
	set(&l.ClientConfigPerMinute, defaultClientConfigPerMin)
	set(&l.BinaryPerMinute, defaultBinaryPerMinute)
	set(&l.KRLPerMinute, defaultKRLPerMinute)
	set(&l.AuthFailedPerMinute, defaultAuthFailedPerMinute)
	set(&l.WorkloadPerMinute, defaultWorkloadPerMinute)
	set(&l.WorkloadEnrollPerIssuerPerMinute, defaultWorkloadEnrollIssuer)
	set(&l.WorkloadEnrollFailPerMinute, defaultWorkloadEnrollFail)
}

// windowLimiter is a fixed-window counter per key, holding at most maxKeys
// buckets. When full, expired buckets are dropped first; if it is still
// full, every key without a bucket shares overflowKey's bucket (same max).
// Keys already tracked keep their own budget, so key churn (e.g. rotating
// IPv6 addresses) cannot grow memory or evict honest clients; new clients
// may be limited together with the churn until buckets expire (<= window).
type windowLimiter struct {
	max     int // <= 0: unlimited
	window  time.Duration
	maxKeys int // > 0

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
	// oldest is <= the start of every bucket in buckets (exact after a
	// sweep), so a full limiter with nothing expired skips the O(n) scan.
	oldest time.Time
}

type bucket struct {
	start time.Time
	n     int
}

func newWindowLimiter(max int, window time.Duration) *windowLimiter {
	return newWindowLimiterCap(max, window, defaultMaxKeys)
}

func newWindowLimiterCap(limit int, window time.Duration, maxKeys int) *windowLimiter {
	return &windowLimiter{max: limit, window: window, maxKeys: max(1, maxKeys), buckets: map[string]*bucket{}}
}

// sweep drops expired buckets and recomputes oldest. Caller holds mu.
func (l *windowLimiter) sweep(now time.Time) {
	l.oldest = now
	for k, b := range l.buckets {
		if now.Sub(b.start) >= l.window {
			delete(l.buckets, k)
		} else if b.start.Before(l.oldest) {
			l.oldest = b.start
		}
	}
	l.lastSweep = now
}

// full reports whether no new key fits. overflowKey does not count.
func (l *windowLimiter) full() bool {
	n := len(l.buckets)
	if _, ok := l.buckets[overflowKey]; ok {
		n--
	}
	return n >= l.maxKeys
}

// slot returns the key whose bucket accounts for key: key itself, or
// overflowKey when key is untracked and the limiter is full even after
// dropping expired buckets. Caller holds mu.
func (l *windowLimiter) slot(key string, now time.Time) string {
	if now.Sub(l.lastSweep) > l.window {
		l.sweep(now)
	}
	if _, ok := l.buckets[key]; ok || !l.full() {
		return key
	}
	if now.Sub(l.oldest) >= l.window {
		l.sweep(now)
		if !l.full() {
			return key
		}
	}
	return overflowKey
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
	key = l.slot(key, now)
	b := l.buckets[key]
	if b == nil || now.Sub(b.start) >= l.window {
		if len(l.buckets) == 0 {
			l.oldest = now
		}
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
	b := l.buckets[l.slot(key, now)]
	return b == nil || now.Sub(b.start) >= l.window || b.n < l.max
}

func (l *windowLimiter) allow(key string, now time.Time) (ok, first bool) {
	g, f := l.allowN(key, 1, now)
	return g == 1, f
}

type limiters struct {
	sign, hostSign, denyAudit *windowLimiter
	// enroll: POST /v1/devices, keyed by sub, hourly window.
	enroll *windowLimiter
	// directory: GET /v1/admin/directory/users, keyed by admin sub.
	directory *windowLimiter
	// hostAllow: POST/DELETE /v1/admin/host-allow, keyed by admin sub.
	hostAllow *windowLimiter
	// install: /install.sh, /i/{token}, /dl/SHA256SUMS; binary:
	// /dl/sshtrust-node-*; clientConfig: /v1/client-config (own budget).
	// Keyed by ipKey, capped at publicMaxKeys.
	install, binary, clientConfig *windowLimiter
	// krl: GET /v1/krl and /v1/krl/host, keyed by ipKey, own budget.
	krl *windowLimiter
	// authFailed: failed bearer authentication, keyed by ipKey, capped at
	// publicMaxKeys. authLog / authLogAll gate the log line of those
	// failures per IP and globally (authfail.go).
	authFailed          *windowLimiter
	authLog, authLogAll *logGate
	// workload: /v1/workload/*, keyed by issuer+sub; workloadEnrollIssuer:
	// enroll, keyed by issuer name.
	workload, workloadEnrollIssuer, workloadEnrollFail *windowLimiter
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
		sign:                 newWindowLimiter(l.SignPerMinute, time.Minute),
		enroll:               newWindowLimiter(l.EnrollPerHour, time.Hour),
		hostSign:             newWindowLimiter(l.HostSignPerMinute, time.Minute),
		denyAudit:            newWindowLimiter(l.DenyAuditPerMinute, time.Minute),
		directory:            newWindowLimiter(l.DirectorySearchPerMinute, time.Minute),
		hostAllow:            newWindowLimiter(l.HostAllowWritePerMinute, time.Minute),
		install:              newWindowLimiterCap(l.InstallPerMinute, time.Minute, publicMaxKeys),
		binary:               newWindowLimiterCap(l.BinaryPerMinute, time.Minute, publicMaxKeys),
		clientConfig:         newWindowLimiterCap(l.ClientConfigPerMinute, time.Minute, publicMaxKeys),
		krl:                  newWindowLimiterCap(l.KRLPerMinute, time.Minute, publicMaxKeys),
		authFailed:           newWindowLimiterCap(l.AuthFailedPerMinute, time.Minute, publicMaxKeys),
		authLog:              newLogGate(authLogPerIP, authLogWindow, publicMaxKeys),
		authLogAll:           newLogGate(authLogGlobal, authLogWindow, 1),
		workload:             newWindowLimiter(l.WorkloadPerMinute, time.Minute),
		workloadEnrollIssuer: newWindowLimiterCap(l.WorkloadEnrollPerIssuerPerMinute, time.Minute, 1000),
		workloadEnrollFail:   newWindowLimiterCap(l.WorkloadEnrollFailPerMinute, time.Minute, 10000),
		nodeMinute:           [2]*windowLimiter{newWindowLimiter(l.NodeEventsPerMinute, time.Minute), newWindowLimiter(l.NodeFailedPerMinute, time.Minute)},
		nodeHour:             [2]*windowLimiter{newWindowLimiter(l.NodeEventsPerHour, time.Hour), newWindowLimiter(l.NodeFailedPerHour, time.Hour)},
	}
}
