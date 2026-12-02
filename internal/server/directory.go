package server

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
)

// UserDirectory is satisfied by *keycloakadmin.Client (keycloak.admin_api).
// Calls act with the admin token carried by ctx (set by s.admin): Keycloak
// checks the admin's own realm-management/view-users.
type UserDirectory interface {
	// SearchUsers returns at most limit users matching q (prefix search on
	// username, first/last name, email).
	SearchUsers(ctx context.Context, q string, limit int) ([]keycloakadmin.User, error)
	// LookupUser finds the user whose username is exactly username.
	LookupUser(ctx context.Context, username string) (u keycloakadmin.User, found bool, err error)
}

// directoryTimeout bounds one directory call of an admin request; the admin
// portal calls search while the admin types.
const directoryTimeout = 10 * time.Second

const directoryOffMsg = "CA chưa bật thư mục người dùng (keycloak.admin_api)"

// adminDirectoryUsers is GET /v1/admin/directory/users?q=&limit=: enabled
// Keycloak users matching q, sorted by username, for the grant form.
//
// Anti-enumeration: q needs DirectoryMinQueryLen characters, no Keycloak
// wildcard/exact operators or LIKE metacharacters, at most DirectoryMaxLimit results, and each
// admin (Keycloak sub) is limited to Limits.DirectorySearchPerMinute calls.
func (s *Server) adminDirectoryUsers(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store") // personal data
	if s.Directory == nil {
		writeErrCode(w, http.StatusConflict, api.ErrCodeKeycloakAdminAPIDisabled, directoryOffMsg)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < api.DirectoryMinQueryLen || len(q) > api.DirectoryMaxQueryLen || !keycloakadmin.ValidSearch(q) {
		writeErr(w, http.StatusBadRequest, "q phải dài "+strconv.Itoa(api.DirectoryMinQueryLen)+".."+
			strconv.Itoa(api.DirectoryMaxQueryLen)+" byte, không chứa ký tự điều khiển/định dạng ẩn (zero-width, bidi) và các ký tự "+keycloakadmin.SearchForbiddenChars)
		return
	}
	limit := api.DirectoryDefaultLimit
	if v := r.URL.Query().Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > api.DirectoryMaxLimit {
			writeErr(w, http.StatusBadRequest, "limit phải trong khoảng 1.."+strconv.Itoa(api.DirectoryMaxLimit))
			return
		}
		limit = n
	}
	id, _ := authn.FromContext(r.Context())
	if s.rateLimited(w, s.lim.directory, "directory.users", id.Subject) {
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimeout)
	defer cancel()
	// Ask for a little more than limit: disabled users and usernames a grant
	// cannot use are dropped below.
	users, err := s.Directory.SearchUsers(ctx, q, min(2*limit, keycloakadmin.MaxSearchResults))
	if err != nil {
		s.Log.Warn("keycloak directory: search failed", "err", err)
		if s.writeKeycloakAuthErr(w, err, roleViewUsers, "") {
			return
		}
		writeErrCode(w, http.StatusBadGateway, api.ErrCodeKeycloakUnavailable, "không tra cứu được người dùng trên Keycloak (xem log CA)")
		return
	}
	out := make([]api.DirectoryUser, 0, limit)
	for _, u := range users {
		if !u.Enabled || !usernameRe.MatchString(u.Username) {
			continue
		}
		out = append(out, api.DirectoryUser{Username: u.Username, DisplayName: u.DisplayName, Email: u.Email})
	}
	slices.SortFunc(out, func(a, b api.DirectoryUser) int { return strings.Compare(a.Username, b.Username) })
	out = slices.CompactFunc(out, func(a, b api.DirectoryUser) bool { return a.Username == b.Username })
	if len(out) > limit {
		out = out[:limit]
	}
	writeJSON(w, http.StatusOK, out)
}

// checkGrantUser verifies, when the directory is on, that username exists
// and is enabled in Keycloak. Fail-closed: if Keycloak cannot answer, the
// grant is refused (502). It writes the error response and returns false
// when the grant must not be created.
func (s *Server) checkGrantUser(w http.ResponseWriter, r *http.Request, username string) bool {
	if s.Directory == nil {
		return true // feature off: regex check only (validateGrantRequest)
	}
	ctx, cancel := context.WithTimeout(r.Context(), directoryTimeout)
	defer cancel()
	u, found, err := s.Directory.LookupUser(ctx, username)
	switch {
	case err != nil:
		s.Log.Error("keycloak directory: user lookup failed; grant refused", "subject", username, "err", err)
		if s.writeKeycloakAuthErr(w, err, roleViewUsers, "; grant chưa được tạo") {
			return false
		}
		writeErrCode(w, http.StatusBadGateway, api.ErrCodeKeycloakUnavailable, "không kiểm tra được người dùng trên Keycloak (xem log CA); grant chưa được tạo")
		return false
	case !found:
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeKeycloakUserNotFound, "người dùng "+username+" không có trên Keycloak; chỉ cấp quyền cho người dùng có thật (chọn từ thư mục người dùng)",
			map[string]string{"username": username})
		return false
	case !u.Enabled:
		writeErrParams(w, http.StatusBadRequest, api.ErrCodeKeycloakUserDisabled, "người dùng "+username+" đang bị vô hiệu hóa trên Keycloak; không cấp quyền cho tài khoản bị khóa",
			map[string]string{"username": username})
		return false
	}
	return true
}
