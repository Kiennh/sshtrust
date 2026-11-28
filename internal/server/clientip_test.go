package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func prefixes(t *testing.T, ss ...string) []netip.Prefix {
	t.Helper()
	var out []netip.Prefix
	for _, s := range ss {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

func xffReq(remote string, xff ...string) *http.Request {
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = remote
	for _, v := range xff {
		r.Header.Add("X-Forwarded-For", v)
	}
	return r
}

// Security review M2: X-Forwarded-For is read only when the peer is a
// trusted proxy, and then only the part the proxies added.
func TestClientIPTrustedProxies(t *testing.T) {
	trusted := prefixes(t, "172.18.0.0/16", "10.0.0.0/8", "fd00::/8")
	cases := []struct {
		name    string
		trusted []netip.Prefix
		remote  string
		xff     []string
		ip, key string
	}{
		{"no trusted proxies: XFF ignored", nil, "172.18.0.2:5000", []string{"203.0.113.9"}, "172.18.0.2", "172.18.0.2"},
		{"untrusted peer forging XFF is ignored", trusted, "198.51.100.7:5000", []string{"203.0.113.9"}, "198.51.100.7", "198.51.100.7"},
		{"untrusted peer forging a trusted-looking XFF", trusted, "198.51.100.7:5000", []string{"10.1.1.1"}, "198.51.100.7", "198.51.100.7"},
		{"trusted peer, single hop", trusted, "172.18.0.2:5000", []string{"203.0.113.9"}, "203.0.113.9", "203.0.113.9"},
		{"trusted peer, no XFF", trusted, "172.18.0.2:5000", nil, "172.18.0.2", "172.18.0.2"},
		{"client-forged left entry is ignored", trusted, "172.18.0.2:5000", []string{"1.2.3.4, 203.0.113.9"}, "203.0.113.9", "203.0.113.9"},
		{"multiple hops, rightmost untrusted", trusted, "172.18.0.2:5000", []string{"1.1.1.1, 203.0.113.9, 10.9.9.9, 172.18.0.7"}, "203.0.113.9", "203.0.113.9"},
		{"several header lines", trusted, "172.18.0.2:5000", []string{"1.1.1.1", "203.0.113.9, 10.9.9.9"}, "203.0.113.9", "203.0.113.9"},
		{"all hops trusted: peer", trusted, "172.18.0.2:5000", []string{"10.1.1.1, 172.18.0.9"}, "172.18.0.2", "172.18.0.2"},
		{"ipv6 client", trusted, "172.18.0.2:5000", []string{"2001:db8:a:b:1:2:3:4"}, "2001:db8:a:b:1:2:3:4", "2001:db8:a:b::/64"},
		{"ipv6 trusted peer and hop", trusted, "[fd00::5]:5000", []string{"2001:db8:a:b::1, fd00::9"}, "2001:db8:a:b::1", "2001:db8:a:b::/64"},
		{"ipv4-mapped client folds to ipv4", trusted, "172.18.0.2:5000", []string{"::ffff:203.0.113.9"}, "203.0.113.9", "203.0.113.9"},
		{"ipv4-mapped trusted peer", trusted, "[::ffff:10.0.0.4]:5000", []string{"203.0.113.9"}, "203.0.113.9", "203.0.113.9"},
		{"ipv6 zone dropped", trusted, "172.18.0.2:5000", []string{"fe80::1%eth0"}, "fe80::1", "fe80::/64"},
		{"garbage element: peer", trusted, "172.18.0.2:5000", []string{"203.0.113.9, not-an-ip"}, "172.18.0.2", "172.18.0.2"},
		{"garbage left of the client is never parsed", trusted, "172.18.0.2:5000", []string{"garbage, 203.0.113.9"}, "203.0.113.9", "203.0.113.9"},
		{"empty element: peer", trusted, "172.18.0.2:5000", []string{"203.0.113.9,"}, "172.18.0.2", "172.18.0.2"},
		{"empty header value: peer", trusted, "172.18.0.2:5000", []string{""}, "172.18.0.2", "172.18.0.2"},
		{"ip:port element is malformed: peer", trusted, "172.18.0.2:5000", []string{"203.0.113.9:443"}, "172.18.0.2", "172.18.0.2"},
		{"too many hops: peer", trusted, "172.18.0.2:5000", []string{strings.Repeat("10.0.0.1,", 40) + "203.0.113.9"}, "172.18.0.2", "172.18.0.2"},
		{"peer without port", trusted, "172.18.0.2", []string{"203.0.113.9"}, "203.0.113.9", "203.0.113.9"},
		{"unparsable peer: raw string", trusted, "pipe", []string{"203.0.113.9"}, "pipe", "pipe"},
	}
	for _, c := range cases {
		s := &Server{TrustedProxies: c.trusted}
		r := xffReq(c.remote, c.xff...)
		if got := s.clientIP(r); got != c.ip {
			t.Errorf("%s: clientIP = %q, want %q", c.name, got, c.ip)
		}
		if got := s.ipKey(r); got != c.key {
			t.Errorf("%s: ipKey = %q, want %q", c.name, got, c.key)
		}
	}
}

// Behind a trusted proxy each real client has its own budget; an untrusted
// peer cannot mint budgets by forging X-Forwarded-For.
func TestRateLimitPerForwardedClient(t *testing.T) {
	srv := clientConfigServer(t, nil, []string{"*.dev.evg.internal"}, nil, Limits{ClientConfigPerMinute: 2})
	srv.TrustedProxies = prefixes(t, "172.18.0.0/16")
	h := srv.Handler()
	get := func(remote, xff string) int {
		req := httptest.NewRequest("GET", "/v1/client-config", nil)
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	// One outside client behind the proxy exhausts only its own budget.
	for range 2 {
		if c := get("172.18.0.2:1", "203.0.113.1"); c != http.StatusOK {
			t.Fatalf("first requests: %d", c)
		}
	}
	if c := get("172.18.0.2:1", "203.0.113.1"); c != http.StatusTooManyRequests {
		t.Fatalf("over budget: %d", c)
	}
	if c := get("172.18.0.2:1", "203.0.113.2"); c != http.StatusOK {
		t.Fatalf("another client behind the same proxy must not be limited: %d", c)
	}
	// Forging XFF through the proxy (client-supplied left entry) buys nothing.
	if c := get("172.18.0.2:1", "9.9.9.9, 203.0.113.1"); c != http.StatusTooManyRequests {
		t.Fatalf("forged left entry gave a fresh budget: %d", c)
	}
	// A direct, untrusted peer is keyed by its own address.
	for range 2 {
		get("198.51.100.5:1", "203.0.113.50")
	}
	if c := get("198.51.100.5:1", "203.0.113.51"); c != http.StatusTooManyRequests {
		t.Fatalf("untrusted peer rotated XFF to a new budget: %d", c)
	}
}
