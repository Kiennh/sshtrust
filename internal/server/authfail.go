package server

import (
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// Authentication failures (R6-01a). Anyone can send requests with a wrong
// bearer token, so each failure must cost neither a log line nor unbounded
// memory: the log of this path is gated (logGate) per client IP and globally,
// and failures are counted per IP (Limits.AuthFailedPerMinute) to answer 429
// once an address keeps failing. Only FAILED requests are counted or refused:
// a valid token is always verified and served, whatever the address's history.
const (
	authLogWindow = time.Minute
	// authLogPerIP lines per IP key and window; authLogGlobal lines per
	// window for all keys together (bounds the log under address churn).
	authLogPerIP  = 1
	authLogGlobal = 300
	authLogAll    = "*"
)

// logGate lets at most burst events per key and window through and counts the
// ones it refused. The first event of a new window reports how many were
// refused in the key's previous window. It holds at most maxKeys keys (+1 for
// overflowKey, shared by new keys while full), so key churn cannot grow it.
type logGate struct {
	burst   int
	window  time.Duration
	maxKeys int

	mu      sync.Mutex
	entries map[string]*gateEntry
	// oldest is <= the start of every entry (exact after a sweep): a full
	// gate with nothing expired skips the O(n) scan, so churn of new keys
	// costs O(1) per event.
	oldest time.Time
}

type gateEntry struct {
	start      time.Time
	emitted    int
	suppressed int
}

func newLogGate(burst int, window time.Duration, maxKeys int) *logGate {
	return &logGate{burst: burst, window: window, maxKeys: max(1, maxKeys), entries: map[string]*gateEntry{}}
}

// allow reports whether the event of key at now may be logged. When it opens
// a new window, prev is the number of events refused in the key's last one.
func (g *logGate) allow(key string, now time.Time) (ok bool, prev int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	e := g.entries[key]
	if e == nil && len(g.entries) >= g.maxKeys {
		// Full: expired entries go first (their refused counts are dropped,
		// which only loses the "suppressed" figure of idle keys).
		if now.Sub(g.oldest) >= g.window {
			g.oldest = now
			for k, x := range g.entries {
				if now.Sub(x.start) >= g.window {
					delete(g.entries, k)
				} else if x.start.Before(g.oldest) {
					g.oldest = x.start
				}
			}
		}
		if len(g.entries) >= g.maxKeys {
			key = overflowKey
			e = g.entries[key]
		}
	}
	if e == nil || now.Sub(e.start) >= g.window {
		if e != nil {
			prev = e.suppressed
		}
		if len(g.entries) == 0 {
			g.oldest = now
		}
		g.entries[key] = &gateEntry{start: now, emitted: 1}
		return true, prev
	}
	if e.emitted < g.burst {
		e.emitted++
		return true, 0
	}
	e.suppressed++
	return false, 0
}

// logAuthFailure logs one authentication failure of client key, subject to
// the per-IP and global gates.
func (s *Server) logAuthFailure(ctx context.Context, level slog.Level, msg, key string, now time.Time, attrs ...any) {
	ok, prev := s.lim.authLog.allow(key, now)
	if !ok {
		return
	}
	gok, gprev := s.lim.authLogAll.allow(authLogAll, now)
	if !gok {
		return
	}
	if prev > 0 {
		attrs = append(attrs, "suppressed_previous", prev)
	}
	if gprev > 0 {
		attrs = append(attrs, "suppressed_global_previous", gprev)
	}
	s.Log.Log(ctx, level, msg, attrs...)
}

// authFailed answers a request that failed authentication: 401, or 429 once
// the client IP exhausted Limits.AuthFailedPerMinute failures this window.
// errMsg is the (already redacted) server-side reason; errCode and clientMsg
// are what the client sees on 401.
func (s *Server) authFailed(w http.ResponseWriter, r *http.Request, level slog.Level, logMsg, errMsg, errCode, clientMsg string) {
	s.authFailedStatus(w, r, level, logMsg, errMsg, http.StatusUnauthorized, errCode, clientMsg, nil)
}

// authFailedStatus is authFailed for a refusal that is not a 401 (a verified
// workload token that is valid but not acceptable, e.g. another tenant): the
// failure still counts against the client IP and is still gated in the log.
func (s *Server) authFailedStatus(w http.ResponseWriter, r *http.Request, level slog.Level, logMsg, errMsg string, status int, errCode, clientMsg string, params map[string]string) {
	key := s.ipKey(r)
	now := s.Now()
	within, _ := s.lim.authFailed.allow(key, now)
	attrs := make([]any, 0, 10)
	if errMsg != "" {
		attrs = append(attrs, "err", errMsg)
	}
	attrs = append(attrs, "path", r.URL.Path, "method", r.Method, "remote", s.clientIP(r))
	if !within {
		attrs = append(attrs, "rate_limited", true)
	}
	s.logAuthFailure(r.Context(), level, logMsg, key, now, attrs...)
	if within {
		writeErrParams(w, status, errCode, clientMsg, params)
		return
	}
	retry := strconv.Itoa(int(s.lim.authFailed.window / time.Second))
	w.Header().Set("Retry-After", retry)
	writeErrParams(w, http.StatusTooManyRequests, api.ErrCodeAuthRateLimited,
		"quá nhiều lần xác thực thất bại từ địa chỉ này, hãy thử lại sau ít phút", map[string]string{"retry_after_seconds": retry})
}
