package server

import (
	"errors"
	"net/http"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
)

// realm-management roles the admin's account needs for keycloak.admin_api.
const (
	realmManagementClient = "realm-management"
	roleManageClients     = "manage-clients"
	roleViewUsers         = "view-users"
)

// keycloakAuthResponse maps an error of Keycloak refusing the admin's own
// token to a response: 403 keycloak_forbidden when the admin lacks role, 502
// when Keycloak did not accept the token (401: never forwarded as 401, which
// the portal would read as "CA token invalid"). Neither the token nor the
// Keycloak response ever appears. ok is false for any other error. params is
// {role} for keycloak_forbidden.
func keycloakAuthResponse(err error, role string) (code int, errCode, msg string, params map[string]string, ok bool) {
	switch {
	case errors.Is(err, keycloakadmin.ErrForbidden):
		return http.StatusForbidden, api.ErrCodeKeycloakForbidden,
			"Keycloak từ chối thao tác: tài khoản admin của bạn thiếu role realm-management/" + role +
				" trên Keycloak (cần manage-clients để tạo/xóa/xoay client node, view-users để tra cứu người dùng); " +
				"nhờ quản trị Keycloak cấp role cho nhóm admin rồi đăng nhập lại", map[string]string{"role": role}, true
	case errors.Is(err, keycloakadmin.ErrUnauthorized):
		return http.StatusBadGateway, api.ErrCodeKeycloakTokenRejected,
			"Keycloak không chấp nhận token đăng nhập của bạn (phiên có thể đã bị đăng xuất/thu hồi, hoặc client admin portal chưa được phép gọi Keycloak Admin API); hãy đăng nhập lại", nil, true
	case errors.Is(err, keycloakadmin.ErrNoToken):
		return http.StatusInternalServerError, "", "internal error", nil, true
	}
	return 0, "", "", nil, false
}

// writeKeycloakAuthErr writes keycloakAuthResponse (msg + suffix) and returns
// true, or returns false without writing for other errors.
func (s *Server) writeKeycloakAuthErr(w http.ResponseWriter, err error, role, suffix string) bool {
	code, errCode, msg, params, ok := keycloakAuthResponse(err, role)
	if !ok {
		return false
	}
	if errors.Is(err, keycloakadmin.ErrNoToken) {
		s.Log.Error("keycloak admin call without the admin token", "err", err)
		suffix = ""
	}
	writeErrParams(w, code, errCode, msg+suffix, params)
	return true
}
