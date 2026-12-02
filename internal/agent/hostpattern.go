package agent

import "strings"

// HostPatternOverlap reports whether two host_pattern values (comma-separated
// globs, `!` for negation, see HostCertified) may both match the same host. The
// answer is conservative: when the patterns cannot be proven disjoint it is
// true, because two CAs that can both certify one host must not both be
// trusted for it (multi-CA rule, docs/vi/dev/plans/multi-ca.md, "Nguyên tắc" 3).
//
// Negated tokens are ignored: they only narrow a pattern, so ignoring them can
// report an overlap that does not really exist, never miss one. The returned
// tokens are the first overlapping pair, for the error message.
func HostPatternOverlap(a, b string) (ta, tb string, overlap bool) {
	as, bs := patternTokens(a), patternTokens(b)
	for _, x := range as {
		for _, y := range bs {
			if tokenOverlap(x, y) {
				return x, y, true
			}
		}
	}
	return "", "", false
}

// patternTokens splits a host_pattern into its positive, lowercase tokens.
func patternTokens(p string) []string {
	var out []string
	for _, t := range strings.Split(p, ",") {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || strings.HasPrefix(t, "!") {
			continue
		}
		out = append(out, t)
	}
	return out
}

func hasWildcard(s string) bool { return strings.ContainsAny(s, "*?") }

// tokenOverlap decides whether two positive tokens can match a common host.
func tokenOverlap(x, y string) bool {
	switch {
	case x == y:
		return true
	case !hasWildcard(x) && !hasWildcard(y):
		return false
	case !hasWildcard(x):
		return globMatch(y, x)
	case !hasWildcard(y):
		return globMatch(x, y)
	}
	// Both are wildcards. The common case, "*.suffix", is decided exactly: a
	// host matching both must end with both suffixes, so one must end with the
	// other. Anything else is treated as overlapping.
	sx, okx := leadingStarSuffix(x)
	sy, oky := leadingStarSuffix(y)
	if okx && oky {
		return strings.HasSuffix(sx, sy) || strings.HasSuffix(sy, sx)
	}
	return true
}

// leadingStarSuffix returns s without its leading "*" when s is exactly
// "*" followed by literal text (no other wildcard).
func leadingStarSuffix(s string) (string, bool) {
	if !strings.HasPrefix(s, "*") || hasWildcard(s[1:]) {
		return "", false
	}
	return s[1:], true
}
