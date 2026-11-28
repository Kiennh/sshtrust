package server

import (
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// maxForwardedHops bounds how many X-Forwarded-For elements are examined. A
// longer chain is treated as malformed (the peer address is used), so a
// client cannot make the walk expensive with a huge header.
const maxForwardedHops = 32

// peerAddr returns the normalized TCP peer address of r (IPv4-mapped IPv6
// unmapped, zone dropped); ok is false when RemoteAddr is not an IP address.
func peerAddr(r *http.Request) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	return parseAddr(host)
}

func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

func inPrefixes(ps []netip.Prefix, a netip.Addr) bool {
	for _, p := range ps {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// forwardedClient walks the X-Forwarded-For chain from the right (the hop
// added by the proxy nearest to us) and returns the first address that is
// NOT a trusted proxy: everything to its left was supplied by that hop or
// its client and is attacker-controlled, so it is never read. ok is false
// when the header is absent, malformed (an element that is not a bare IP, an
// empty element, too many elements) or consists only of trusted proxies; the
// caller then falls back to the peer address.
func forwardedClient(values []string, trusted []netip.Prefix) (netip.Addr, bool) {
	if len(values) == 0 {
		return netip.Addr{}, false
	}
	elems := strings.Split(strings.Join(values, ","), ",")
	if len(elems) > maxForwardedHops {
		return netip.Addr{}, false
	}
	for i := len(elems) - 1; i >= 0; i-- {
		a, ok := parseAddr(elems[i])
		if !ok {
			return netip.Addr{}, false
		}
		if !inPrefixes(trusted, a) {
			return a, true
		}
	}
	return netip.Addr{}, false
}

// clientAddr is the address of the client of r: the TCP peer, except that
// when the peer is one of s.TrustedProxies (http.trusted_proxies) the
// client is taken from X-Forwarded-For (see forwardedClient). With no trusted
// proxies configured (the default) X-Forwarded-For is never read.
func (s *Server) clientAddr(r *http.Request) (netip.Addr, bool) {
	peer, ok := peerAddr(r)
	if !ok || !inPrefixes(s.TrustedProxies, peer) {
		return peer, ok
	}
	if a, ok := forwardedClient(r.Header.Values("X-Forwarded-For"), s.TrustedProxies); ok {
		return a, true
	}
	return peer, true
}

// rawPeerHost is the pre-parse fallback for a RemoteAddr that is not an IP.
func rawPeerHost(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// clientIP is the client address for audit records (remote_addr) and logs.
func (s *Server) clientIP(r *http.Request) string {
	if a, ok := s.clientAddr(r); ok {
		return a.String()
	}
	return rawPeerHost(r)
}

// ipKey is the rate-limit key for unauthenticated per-IP limits: the client
// address (clientAddr; X-Forwarded-For is read only from trusted proxies,
// otherwise it is client-controlled and ignored). IPv4 and IPv4-mapped IPv6
// use the address; other IPv6 addresses are grouped by /64, the smallest
// prefix normally assigned to one subscriber, so rotating addresses inside
// it gains nothing.
func (s *Server) ipKey(r *http.Request) string {
	a, ok := s.clientAddr(r)
	if !ok {
		return rawPeerHost(r)
	}
	if a.Is4() {
		return a.String()
	}
	p, _ := a.Prefix(64)
	return p.String()
}
