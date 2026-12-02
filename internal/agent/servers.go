package agent

import (
	"errors"
	"fmt"
	"math"
	"net"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// MatchTier says how a query matched server names.
type MatchTier int

const (
	MatchNone MatchTier = iota
	MatchExact
	MatchPrefix
	MatchContains
)

// MatchServers resolves a user-typed name. It returns the matches of the best
// tier that has any: exact name, then name prefix, then substring of name,
// hostname or address (case-insensitive). More than one result means "ambiguous": the
// caller lists them and asks.
func MatchServers(servers []api.MyServer, q string) (MatchTier, []api.MyServer) {
	q = strings.ToLower(strings.TrimSpace(q))
	if q == "" {
		return MatchNone, nil
	}
	var exact, prefix, contains []api.MyServer
	for _, s := range servers {
		n, h, a := strings.ToLower(s.Name), strings.ToLower(s.Hostname), strings.ToLower(s.Address)
		switch {
		case n == q:
			exact = append(exact, s)
		case strings.HasPrefix(n, q):
			prefix = append(prefix, s)
		case strings.Contains(n, q) || strings.Contains(h, q) || strings.Contains(a, q):
			contains = append(contains, s)
		}
	}
	switch {
	case len(exact) > 0:
		return MatchExact, exact
	case len(prefix) > 0:
		return MatchPrefix, prefix
	case len(contains) > 0:
		return MatchContains, contains
	}
	return MatchNone, nil
}

// FilterServers is the looser filter of the list view and the picker: every
// whitespace-separated word must appear in name, hostname, address, description,
// env or an account name (case-insensitive). An empty query keeps everything.
func FilterServers(servers []api.MyServer, q string) []api.MyServer {
	words := strings.Fields(strings.ToLower(q))
	if len(words) == 0 {
		return servers
	}
	var out []api.MyServer
	for _, s := range servers {
		hay := strings.ToLower(s.Name + "\n" + s.Hostname + "\n" + s.Address + "\n" + s.Description + "\n" + s.Env)
		for _, a := range s.Accounts {
			hay += "\n" + strings.ToLower(a.Account)
		}
		ok := true
		for _, w := range words {
			if !strings.Contains(hay, w) {
				ok = false
				break
			}
		}
		if ok {
			out = append(out, s)
		}
	}
	return out
}

// Target is a parsed `[account@]server` or `server[:account]` argument.
type Target struct {
	Account string // may be empty
	Server  string // as typed (may be a partial name)
}

// ParseTarget accepts `server`, `account@server` and `server:account`. Neither
// part may contain '@' or ':' (see api.ServerNameRe / api.AccountRe), so the
// forms are unambiguous; anything else is an error.
func ParseTarget(s string) (Target, error) {
	if s == "" {
		return Target{}, errors.New(i18n.T("server.missing_name"))
	}
	at, colon := strings.Count(s, "@"), strings.Count(s, api.PrincipalSeparator)
	switch {
	case at > 1 || colon > 1 || (at == 1 && colon == 1):
		return Target{}, errors.New(fmt.Sprintf(i18n.T("server.invalid_target"), Clean(s)))
	case at == 1:
		a, srv, _ := strings.Cut(s, "@")
		if a == "" || srv == "" {
			return Target{}, errors.New(fmt.Sprintf(i18n.T("server.invalid_account_target"), Clean(s)))
		}
		return Target{Account: a, Server: srv}, nil
	case colon == 1:
		srv, a, _ := strings.Cut(s, api.PrincipalSeparator)
		if a == "" || srv == "" {
			return Target{}, errors.New(fmt.Sprintf(i18n.T("server.invalid_server_target"), Clean(s)))
		}
		return Target{Account: a, Server: srv}, nil
	}
	return Target{Server: s}, nil
}

// ErrNeedAccountChoice means several accounts are usable and none was named.
var ErrNeedAccountChoice = errors.New("server có nhiều account, cần chọn một")

// UsableAccounts drops accounts whose grant has already expired (the cache may
// be a few minutes old) and returns the rest sorted by name.
func UsableAccounts(s api.MyServer, now time.Time) []api.MyAccount {
	var out []api.MyAccount
	for _, a := range s.Accounts {
		if a.ExpiresAt != nil && !a.ExpiresAt.After(now) {
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account < out[j].Account })
	return out
}

// PickAccount chooses the login account: the requested one if given (error
// when the user has no such grant), the only one when there is a single
// account, otherwise ErrNeedAccountChoice.
func PickAccount(s api.MyServer, want string, now time.Time) (api.MyAccount, error) {
	acc := UsableAccounts(s, now)
	if len(acc) == 0 {
		return api.MyAccount{}, errors.New(fmt.Sprintf(i18n.T("server.no_grant"), Clean(s.Name)))
	}
	if want != "" {
		for _, a := range acc {
			if a.Account == want {
				return a, nil
			}
		}
		names := make([]string, len(acc))
		for i, a := range acc {
			names[i] = a.Account
		}
		return api.MyAccount{}, fmt.Errorf("bạn không có quyền dùng account %q trên %s (có: %s)", Clean(want), Clean(s.Name), Clean(strings.Join(names, ", ")))
	}
	if len(acc) == 1 {
		return acc[0], nil
	}
	return api.MyAccount{}, ErrNeedAccountChoice
}

// NeedsMFA is true when any usable account of s requires step-up MFA.
func NeedsMFA(s api.MyServer, now time.Time) bool {
	for _, a := range UsableAccounts(s, now) {
		if a.Sensitive {
			return true
		}
	}
	return false
}

// EarliestExpiry returns the soonest grant expiry across usable accounts.
func EarliestExpiry(s api.MyServer, now time.Time) *time.Time {
	var min *time.Time
	for _, a := range UsableAccounts(s, now) {
		if a.ExpiresAt != nil && (min == nil || a.ExpiresAt.Before(*min)) {
			t := *a.ExpiresAt
			min = &t
		}
	}
	return min
}

// ---- untrusted text ----

// Clean makes CA-supplied text safe to print on a terminal: control
// characters (including ESC, which starts terminal escape sequences) become
// spaces, so a malicious description cannot rewrite the screen. Format
// characters (Unicode category Cf: bidi overrides and isolates, zero-width and
// invisible marks) become spaces too, so text cannot be reordered or hidden
// (R5-03). Letters, combining marks and emoji are kept, Vietnamese included.
func Clean(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == ' ' || r == ' ' {
			return ' '
		}
		return r
	}, s)
}

// CleanLines is Clean for a text with line breaks (an error message): every line
// is cleaned and the line breaks are kept, so the layout of the message stays.
func CleanLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = Clean(l)
	}
	return strings.Join(lines, "\n")
}

var hostnameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)

// SafeHostname reports whether hostname can be handed to ssh / written to
// ssh_config without risk: no leading '-' (option injection), no whitespace,
// quotes or other characters that ssh_config would interpret.
func SafeHostname(h string) bool { return hostnameRe.MatchString(h) }

var addressNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$`)

// SafeAddress reports whether a server address (the CA's optional connect
// address, see api.MyServer) can be handed to ssh and written to ssh_config.
// It is an IP literal or a DNS name: no port (a "host:22" is refused), no
// leading '-', no whitespace or quotes. "" is not an address (connect to the
// hostname) and is not accepted here; callers check for it first.
func SafeAddress(a string) bool {
	if ip := net.ParseIP(a); ip != nil {
		return true
	}
	return addressNameRe.MatchString(a)
}

// ConnectHost is the name ssh connects to: the CA's address when it gave one,
// otherwise the hostname. The hostname stays the identity: host certificates,
// known_hosts and host_pattern are checked against it (see SSHArgs).
func ConnectHost(s api.MyServer) string {
	if s.Address != "" {
		return s.Address
	}
	return s.Hostname
}

// Endpoint describes where a connection goes, for people: "host:port", or
// "address:port, host hostname" when the CA gave an address. The result is
// cleaned for display.
func Endpoint(s api.MyServer) string {
	if s.Address == "" {
		return Clean(fmt.Sprintf("%s:%d", s.Hostname, s.Port))
	}
	return Clean(fmt.Sprintf("%s:%d, host %s", s.Address, s.Port, s.Hostname))
}

// ValidServer checks every field the CA gave us before it reaches a command
// line or an ssh_config file. The CA is trusted for *what* we may access, not
// for the bytes of what we execute.
func ValidServer(s api.MyServer) error {
	switch {
	case !api.ServerNameRe.MatchString(s.Name):
		return errors.New(fmt.Sprintf(i18n.T("server.invalid_name"), Clean(s.Name)))
	case !SafeHostname(s.Hostname):
		return errors.New(fmt.Sprintf(i18n.T("server.invalid_hostname"), Clean(s.Name), Clean(s.Hostname)))
	case s.Address != "" && !SafeAddress(s.Address):
		return errors.New(fmt.Sprintf(i18n.T("server.invalid_address"), Clean(s.Name), Clean(s.Address)))
	case s.Port < 1 || s.Port > 65535:
		return errors.New(fmt.Sprintf(i18n.T("server.invalid_port"), Clean(s.Name), s.Port))
	}
	for _, a := range s.Accounts {
		if !api.AccountRe.MatchString(a.Account) {
			return errors.New(fmt.Sprintf(i18n.T("server.invalid_account"), Clean(s.Name), Clean(a.Account)))
		}
	}
	return nil
}

// EnvTag renders the environment as a label; prod is bold red when color is on.
func EnvTag(env string, color bool) string {
	e := strings.ToUpper(Clean(env))
	if e == "" {
		e = "?"
	}
	tag := "[" + e + "]"
	if !color {
		return tag
	}
	switch env {
	case api.EnvProd:
		return "\x1b[1;97;41m" + tag + "\x1b[0m"
	case api.EnvStaging:
		return "\x1b[33m" + tag + "\x1b[0m"
	}
	return "\x1b[32m" + tag + "\x1b[0m"
}

// HumanDuration formats d for people: "5 phút", "7 giờ 12 phút", "3 ngày".
func HumanDuration(d time.Duration) string {
	if d <= 0 {
		return i18n.T("duration.expired")
	}
	switch {
	case d < time.Minute:
		return i18n.T("duration.less_minute")
	case d < time.Hour:
		return i18n.T("duration.minutes", int(d.Minutes()))
	case d < 48*time.Hour:
		h, m := int(d.Hours()), int(d.Minutes())%60
		if m == 0 {
			return fmt.Sprintf("%d giờ", h)
		}
		return fmt.Sprintf("%d giờ %d phút", h, m)
	}
	return fmt.Sprintf("%d ngày", int(d.Hours()/24))
}

// ParseSpan parses a duration such as "90m", "8h", "7d" or "2w" (Go's
// time.ParseDuration plus d and w suffixes). Zero and negative values are
// errors.
func ParseSpan(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, errors.New(i18n.T("duration.empty"))
	}
	mult := time.Duration(0)
	switch s[len(s)-1] {
	case 'd':
		mult = 24 * time.Hour
	case 'w':
		mult = 7 * 24 * time.Hour
	}
	var d time.Duration
	if mult != 0 {
		n, err := strconv.ParseFloat(s[:len(s)-1], 64)
		if err != nil || math.IsNaN(n) || math.IsInf(n, 0) || n > 1e6 {
			return 0, fmt.Errorf("thời lượng %q không hợp lệ (ví dụ: 90m, 8h, 7d)", s)
		}
		d = time.Duration(n * float64(mult))
	} else {
		var err error
		d, err = time.ParseDuration(s)
		if err != nil {
			return 0, fmt.Errorf("thời lượng %q không hợp lệ (ví dụ: 90m, 8h, 7d)", s)
		}
	}
	if d <= 0 {
		return 0, fmt.Errorf("thời lượng %q phải lớn hơn 0", s)
	}
	return d, nil
}
