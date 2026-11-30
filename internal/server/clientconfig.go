package server

import (
	"context"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/policy"
)

// knownHostsPatternRe: characters a host_allow pattern may contain to be
// written verbatim into a known_hosts `@cert-authority` line. Validation
// (policy.validateHostAllowPattern / validateHostPattern) already guarantees
// it; this re-check keeps ',', '!', whitespace and newlines out even if that
// ever loosens.
var knownHostsPatternRe = regexp.MustCompile(`^[A-Za-z0-9.*?:-]+$`)

const (
	// maxHostPatternLen: clients refuse a longer host_pattern, so a longer
	// list is not served at all (see hostPattern).
	maxHostPatternLen = 1024
	// hostPatternCacheTTL bounds how stale host_pattern can be after a change
	// made on ANOTHER replica (or directly in the database). On the replica
	// that handles an admin host-allow add/remove the cache is dropped at once.
	hostPatternCacheTTL = 5 * time.Second
)

// hostPatternCache holds the computed host_pattern for hostPatternCacheTTL so
// that many client IPs do not multiply database reads. The mutex is held
// while computing: concurrent misses wait for one read instead of each
// making their own, and invalidate (called after an admin write has
// returned) either runs before a compute starts or waits for it and then
// clears its possibly older result, so a stale value never outlives the
// change that invalidated it. Errors are never cached. The zero value is
// ready to use.
type hostPatternCache struct {
	mu      sync.Mutex
	val     string
	expires time.Time
	valid   bool
}

func (c *hostPatternCache) get(now time.Time, compute func() (string, error)) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.valid && now.Before(c.expires) {
		return c.val, nil
	}
	v, err := compute()
	if err != nil {
		c.valid = false
		return "", err
	}
	c.val, c.expires, c.valid = v, now.Add(hostPatternCacheTTL), true
	return v, nil
}

func (c *hostPatternCache) invalidate() {
	c.mu.Lock()
	c.valid = false
	c.mu.Unlock()
}

// clientConfig serves GET /v1/client-config (API 0.11.0, ?platform= since 0.12.0): public, unauthenticated, like
// /v1/ca/user.pub. A client (CLI, macOS app) configured with only the CA URL
// reads the OIDC login parameters and the known_hosts pattern from here
// before it has any token.
//
// issuer and client_id are already public: keycloak.issuer is the OIDC
// discovery URL every login redirect shows, and the clientId of the public
// PKCE client has no secret (the token it yields is still refused by
// s.admin, see config.validateClientID).
//
// host_pattern is NOT harmless inventory-wise: it covers every name the CA
// may issue a host certificate for (hostPattern), and host_allow and
// policy.hosts accept exact hostnames and IP literals, so anyone who can
// reach this URL may learn the exact names/IPs of those machines, not only
// wildcard zones. That is the price of a client that needs nothing but the
// CA URL; expose_host_pattern: false (Server.HideHostPattern) omits the
// field. Hostnames of registry servers that are not covered by host_allow
// are never served (a registry server needs a host_allow match to get a host
// certificate at all, so it is already covered by the pattern if it has one).
//
// Rate limited per client IP with its own limiter (not shared with
// /install.sh); host_pattern comes from a short cache (hostPatternCacheTTL),
// dropped at once when an admin changes host-allow on this replica.
func (s *Server) clientConfig(w http.ResponseWriter, r *http.Request) {
	if s.OIDCIssuer == "" || s.ClientID == "" {
		// Not wired (tests, embedded use): fail closed rather than serve a
		// half configuration a client would then try to log in with.
		http.NotFound(w, r)
		return
	}
	if s.rateLimited(w, s.lim.clientConfig, "client-config", s.ipKey(r)) {
		return
	}
	// platform picks the public PKCE client only; issuer and host_pattern do
	// not depend on it (so the host_pattern cache does not either).
	clientID := s.ClientID
	switch p := r.URL.Query().Get("platform"); p {
	case "", api.PlatformDesktop:
	case api.PlatformIOS:
		if s.IOSClientID != "" {
			clientID = s.IOSClientID
		}
	default:
		writeErr(w, http.StatusBadRequest, "platform không hợp lệ: chỉ nhận desktop hoặc ios")
		return
	}
	var pattern string
	if !s.HideHostPattern {
		var err error
		pattern, err = s.hostPatterns.get(s.Now(), func() (string, error) { return s.hostPattern(r.Context()) })
		if err != nil {
			s.internal(w, err)
			return
		}
	}
	// Only the acr value itself is exposed; "none" (step-up disabled) and
	// empty mean "nothing to request" and the field is omitted.
	var requiredACR string
	if s.Policy != nil && s.Policy.RequiredACR != policy.ACRNone {
		requiredACR = s.Policy.RequiredACR
	}
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	writeJSON(w, http.StatusOK, api.ClientConfigResponse{
		Issuer:      s.OIDCIssuer,
		ClientID:    clientID,
		HostPattern: pattern,
		RequiredACR: requiredACR,
	})
}

// hostPattern computes the host_pattern: every name the CA may certify as a
// host, i.e. the effective host_allow (config order, then admin patterns by
// pattern) followed by the hostnames of policy.hosts (config order, lowercased),
// without duplicates (case-insensitive), joined by ",". Entries that are not
// safe in a known_hosts line are skipped with a WARN. Empty list = "" (the
// field is omitted; it is never "*").
//
// A list over maxHostPatternLen is not served at all (WARN, "" returned):
// clients reject it anyway, and cutting it would hand out a trust scope that
// looks complete but silently leaves hosts out. Omitting makes the client
// fall back to its own default (asking the user), which is what happened
// before this endpoint existed. Reduce the list with broader globs.
func (s *Server) hostPattern(ctx context.Context) (string, error) {
	allow, _, err := s.effectiveHostAllow(ctx)
	if err != nil {
		return "", err
	}
	cands := append([]string(nil), allow...)
	if s.Policy != nil {
		for _, rule := range s.Policy.Hosts {
			for _, h := range rule.Hostnames {
				cands = append(cands, strings.ToLower(h))
			}
		}
	}
	seen := make(map[string]bool, len(cands))
	safe := make([]string, 0, len(cands))
	for _, p := range cands {
		k := strings.ToLower(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		if knownHostsPatternRe.MatchString(p) {
			safe = append(safe, p)
		} else {
			s.Log.Warn("client-config: host pattern not usable in known_hosts, skipped", "pattern", p)
		}
	}
	out := strings.Join(safe, ",")
	if len(out) > maxHostPatternLen {
		s.Log.Warn("client-config: host_pattern longer than the client limit, field omitted; use broader patterns",
			"length", len(out), "max", maxHostPatternLen, "patterns", len(safe))
		return "", nil
	}
	return out, nil
}
