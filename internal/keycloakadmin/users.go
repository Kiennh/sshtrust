package keycloakadmin

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// User directory: read-only lookups with the admin's token; Keycloak requires
// realm-management/view-users (or query-users + view-users) on the admin.

const (
	// MaxSearchLen bounds the search string sent to Keycloak (bytes).
	MaxSearchLen = 64
	// MaxSearchResults bounds the limit of SearchUsers.
	MaxSearchResults = 100
	// lookupMax bounds the exact username lookup. Keycloak versions without
	// exact=true fall back to a substring match; the exact user is filtered
	// below, so a generous page keeps it in the result.
	lookupMax = 100
	// maxUsernameLen / maxFieldLen bound what is kept from each user.
	maxUsernameLen = 255
	maxFieldLen    = 256
	// serviceAccountPrefix: Keycloak names the user of a client's service
	// account "service-account-<clientId>". Such users can never act as
	// humans on the CA (s.human), so the directory never offers them.
	serviceAccountPrefix = "service-account-"
)

// SearchForbiddenChars may not appear in a search string: Keycloak search
// operators ('*' wildcard, '"' exact match) and SQL LIKE metacharacters
// ('%', '_', '\') that some Keycloak versions pass through unescaped, which
// would turn a short q into a match-everything query (L-1).
const SearchForbiddenChars = "*\"%_\\"

// ErrInvalidSearch: the search string is empty, too long, not UTF-8,
// contains control or format characters (Unicode Cc/Cf: zero-width, bidi
// overrides), or one of SearchForbiddenChars.
var ErrInvalidSearch = errors.New("keycloak users: chuỗi tìm kiếm không hợp lệ")

// User is the subset of a Keycloak user the CA exposes. Username is the
// Keycloak username (lowercase, equal to preferred_username in tokens).
type User struct {
	Username    string
	DisplayName string // "first last", trimmed; may be empty
	Email       string
	Enabled     bool
}

// userRep is the part of a Keycloak (brief) UserRepresentation we read.
type userRep struct {
	Username  string `json:"username"`
	FirstName string `json:"firstName"`
	LastName  string `json:"lastName"`
	Email     string `json:"email"`
	Enabled   bool   `json:"enabled"`
}

// ValidSearch reports whether q may be sent to SearchUsers.
func ValidSearch(q string) bool {
	if q == "" || len(q) > MaxSearchLen || !utf8.ValidString(q) || strings.ContainsAny(q, SearchForbiddenChars) {
		return false
	}
	for _, r := range q {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// SearchUsers returns at most limit users whose username, first/last name or
// email starts with q (Keycloak prefix search), in Keycloak's order.
// Users without a username and service-account users are dropped.
func (c *Client) SearchUsers(ctx context.Context, q string, limit int) ([]User, error) {
	if !ValidSearch(q) {
		return nil, ErrInvalidSearch
	}
	if limit < 1 || limit > MaxSearchResults {
		return nil, fmt.Errorf("keycloak users: limit phải trong khoảng 1..%d", MaxSearchResults)
	}
	v := url.Values{"search": {q}, "first": {"0"}, "max": {strconv.Itoa(limit)}, "briefRepresentation": {"true"}}
	reps, err := c.listUsers(ctx, v, "tìm người dùng")
	if err != nil {
		return nil, err
	}
	out := make([]User, 0, min(len(reps), limit))
	for _, r := range reps {
		if len(out) == limit {
			break
		}
		if u, ok := toUser(r); ok {
			out = append(out, u)
		}
	}
	return out, nil
}

// LookupUser returns the user whose username is exactly username. found is
// false when no such user exists (service-account users count as absent).
// Keycloak stores usernames in lowercase; the comparison is exact, so a
// username with uppercase letters is never found.
func (c *Client) LookupUser(ctx context.Context, username string) (u User, found bool, err error) {
	if username == "" || len(username) > maxUsernameLen || !utf8.ValidString(username) {
		return User{}, false, errors.New("keycloak users: username không hợp lệ")
	}
	v := url.Values{"username": {username}, "exact": {"true"}, "first": {"0"},
		"max": {strconv.Itoa(lookupMax)}, "briefRepresentation": {"true"}}
	reps, err := c.listUsers(ctx, v, "tra cứu người dùng")
	if err != nil {
		return User{}, false, err
	}
	for _, r := range reps {
		if r.Username != username {
			continue
		}
		if u, ok := toUser(r); ok {
			return u, true, nil
		}
	}
	return User{}, false, nil
}

// listUsers calls GET /users with query v. Errors carry the HTTP status at
// most, never the body; 401/403 wrap ErrUnauthorized/ErrForbidden.
func (c *Client) listUsers(ctx context.Context, v url.Values, what string) ([]userRep, error) {
	status, _, body, err := c.adminDo(ctx, http.MethodGet, "/users?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, fmt.Errorf("keycloak users: %s trả về HTTP %d", what, status)
	}
	var reps []userRep
	if err := json.Unmarshal(body, &reps); err != nil {
		return nil, errors.New("keycloak users: danh sách người dùng không hợp lệ")
	}
	return reps, nil
}

func toUser(r userRep) (User, bool) {
	if r.Username == "" || len(r.Username) > maxUsernameLen || !utf8.ValidString(r.Username) ||
		strings.HasPrefix(r.Username, serviceAccountPrefix) {
		return User{}, false
	}
	return User{
		Username:    r.Username,
		DisplayName: clean(strings.TrimSpace(clean(r.FirstName) + " " + clean(r.LastName))),
		Email:       clean(r.Email),
		Enabled:     r.Enabled,
	}, true
}

// clean drops control characters and invalid UTF-8 and bounds the length,
// so directory data is safe to show and to log.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if len(s) > maxFieldLen {
		s = strings.ToValidUTF8(s[:maxFieldLen], "")
	}
	return strings.TrimSpace(s)
}
