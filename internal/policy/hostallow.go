package policy

import (
	"errors"
	"fmt"
	"strings"
)

// Effective policy.host_allow (admin-managed patterns, API 0.8.0).
//
// The list the CA decides on is the UNION of the static patterns of the CA
// config (source "config": read-only, a floor the admin API cannot remove)
// and the patterns administrators added through the admin API (source
// "admin", stored in the registry). The caller reads the admin patterns on
// every request and passes the union to DecideHostIn / CheckServerHostnameIn;
// nothing is cached in Config, so adding or removing a pattern takes effect
// on the next request of every CA replica. An empty union switches the
// registry path off (fail closed), as before.

// MaxHostAllowPatternLen bounds one pattern (the length of a DNS name).
const MaxHostAllowPatternLen = 253

// hostGlobChars are the glob metacharacters of label-wise patterns.
const hostGlobChars = `*?[]\`

// hasGlob reports whether p contains a glob metacharacter.
func hasGlob(p string) bool { return strings.ContainsAny(p, hostGlobChars) }

// NormalizeHostAllowPattern turns an administrator's input into the canonical
// stored form, or explains (in Vietnamese) why it is refused. Same rules as
// the config file (validateHostAllowPattern: exact DNS name / IP literal, or a
// glob with at least two literal labels), after lowercasing, trimming spaces
// and a trailing dot. Globs are limited to lowercase DNS characters, '*'
// and '?' (no character classes or escapes: security review M1), so a stored
// pattern can never hold anything but plain label-wise DNS globs.
func NormalizeHostAllowPattern(raw string) (string, error) {
	p := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	if p == "" {
		return "", errors.New("mẫu host_allow không được rỗng")
	}
	if len(p) > MaxHostAllowPatternLen {
		return "", fmt.Errorf("mẫu host_allow quá dài: tối đa %d ký tự", MaxHostAllowPatternLen)
	}
	if !hasGlob(p) {
		n, err := NormalizeHostname(p)
		if err != nil {
			return "", errors.New("mẫu host_allow không phải tên DNS/IP hợp lệ (chữ thường, số, '-', '.'; không khoảng trắng)")
		}
		p = n // IP literals in canonical form
	} else {
		for _, r := range p {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || strings.ContainsRune("-.*?", r)) {
				return "", fmt.Errorf("mẫu host_allow chứa ký tự không hợp lệ %q: chỉ dùng chữ thường, số, '-', '.' và ký tự glob '*', '?'", r)
			}
		}
	}
	if err := validateHostAllowPattern(p); err != nil {
		return "", fmt.Errorf("mẫu host_allow %q: %w", p, err)
	}
	return p, nil
}

// HostAllowPatternWarning is non-empty for a permitted but broad pattern: a
// glob with fewer than three literal labels (e.g. "*.evg.internal"). Globs
// with fewer than two literal labels are refused outright.
func HostAllowPatternWarning(p string) string {
	if hasGlob(p) && literalLabels(p) < 3 {
		return "khá rộng — node của mọi server có hostname trong vùng này đều xin được host certificate (mỗi node chỉ cho đúng hostname của server mình); admin đặt hostname server là tác nhân được tin. Nên thu hẹp, ví dụ *.prod.evg.internal"
	}
	return ""
}

// EffectiveHostAllow is the union of the static patterns (kept first, in
// config order) and the admin patterns, without duplicates (compared
// case-insensitively, as matchHost does). Never nil.
func EffectiveHostAllow(static, admin []string) []string {
	out := make([]string, 0, len(static)+len(admin))
	seen := make(map[string]bool, len(static)+len(admin))
	for _, list := range [][]string{static, admin} {
		for _, p := range list {
			k := strings.ToLower(p)
			if p == "" || seen[k] {
				continue
			}
			seen[k] = true
			out = append(out, p)
		}
	}
	return out
}

// HostAllowKey is the comparison key of a pattern (lowercase), for matching
// an admin pattern against the static ones.
func HostAllowKey(p string) string { return strings.ToLower(p) }

// HostMatchesNormalized reports whether the already normalised hostname n
// (NormalizeHostname) matches pattern, exactly as DecideHostIn does.
func HostMatchesNormalized(n, pattern string) bool { return matchHost(n, []string{pattern}) }

// MatchHostAllow reports whether hostname (normalised here; invalid names
// never match) matches one of patterns, exactly as DecideHostIn does.
func MatchHostAllow(hostname string, patterns []string) bool {
	n, err := NormalizeHostname(hostname)
	if err != nil {
		return false
	}
	return matchHost(n, patterns)
}
