package node

import (
	"log/slog"
	"time"
)

// Defaults of FailedLimiter.
const (
	DefaultFailedWindow    = time.Minute
	DefaultFailedPerWindow = 60
)

type failedKey struct{ account, addr string }

// FailedLimiter keeps scanners from flooding the CA with login_failed events
// (internet noise: one line per guess).
//
//   - Successful logins are never touched (sshd only accepted them because the
//     cert was signed by a CA it trusts).
//   - Failures whose certificate was signed by a TRUSTED user CA (CAFingerprint
//     is in Trusted) are never touched: only our own CA can mint those, so they
//     are rare and the ones that matter. A cert signed by any other CA proves
//     nothing: an attacker can mint unlimited certs, each with a fresh
//     serial and key_id, so those failures are treated like plain ones and
//     their key_id/serial/ca_fingerprint are stripped (attacker-chosen, and
//     they must not influence what the CA records or how events coalesce).
//   - Within one window (by event time, 1 minute) identical (account, remote
//     address) failures are coalesced into the first one. The NodeEvent schema
//     has no count field, so the number of suppressed repeats is only logged
//     locally.
//   - At most PerWindow distinct non-cert failures are sent per window; the
//     rest are dropped and counted in the log.
//
// State is bounded (at most PerWindow keys). Not safe for concurrent use.
type FailedLimiter struct {
	Window    time.Duration // default 1m
	PerWindow int           // default 60; <0 disables the limiter
	Log       *slog.Logger
	// Trusted reports whether a CA fingerprint is a trusted user CA; nil = none.
	Trusted func(fp string) bool

	bucket     int64
	seen       map[failedKey]int
	sent       int
	coalesced  int
	overCapped int
}

// Admit reports whether ev should be sent. It may clear the certificate fields
// of ev (failures with an untrusted CA), so callers must send the modified ev.
func (l *FailedLimiter) Admit(ev *Event) bool {
	if ev.Kind != "login_failed" {
		return true
	}
	if ev.CAFingerprint != "" && l.Trusted != nil && l.Trusted(ev.CAFingerprint) {
		return true
	}
	ev.KeyID, ev.Serial, ev.CAFingerprint = "", "", ""
	if l.PerWindow < 0 {
		return true
	}
	win, max := l.Window, l.PerWindow
	if win <= 0 {
		win = DefaultFailedWindow
	}
	if max == 0 {
		max = DefaultFailedPerWindow
	}
	b := ev.At.UnixNano() / int64(win)
	if l.seen == nil || b > l.bucket {
		l.flush()
		l.bucket, l.seen = b, map[failedKey]int{}
	}
	// Events older than the current bucket (slightly out of order) count in it.
	k := failedKey{ev.Account, ev.RemoteAddr}
	if n, ok := l.seen[k]; ok {
		l.seen[k] = n + 1
		l.coalesced++
		return false
	}
	if l.sent >= max {
		l.overCapped++
		return false
	}
	l.seen[k] = 1
	l.sent++
	return true
}

func (l *FailedLimiter) flush() {
	if l.Log != nil && (l.coalesced > 0 || l.overCapped > 0) {
		l.Log.Info("login_failed events without certificate reduced", "coalesced_repeats", l.coalesced, "dropped_over_limit", l.overCapped, "sent", l.sent)
	}
	l.sent, l.coalesced, l.overCapped = 0, 0, 0
}
