package server

import (
	"net/http"
	"strconv"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
)

// Dangerous admin operations need a recent login (and, when
// keycloak.admin_elevated_client is set, a token of the elevated client).
//
// An admin access token can be refreshed for as long as the Keycloak SSO
// session lives (hours), so a stolen token or an unattended browser would
// otherwise be enough to mint node credentials or grant SSH access. The
// operations below therefore require the admin's last active authentication
// (OIDC auth_time, unchanged by token refresh) to be at most
// Server.AdminReauthMaxAge old and, when Server.AdminElevatedClient is set,
// the token to be issued to that client (azp): only its short-lived tokens,
// obtained through a fresh login, carry realm-management/manage-clients;
// the regular portal token (view-users only) serves everything else. The
// check runs BEFORE any database write or Keycloak call of the operation.
//
// THE LIST (keep this table, the AdminReauthOps doc and the routes/handlers
// in sync; TestReauthRequiredForEveryDangerousOp covers every entry):
//
//	opProvisionNodeClient  POST   /v1/admin/servers                  when provision_node_client=true  (adminCreateServer)
//	opChangeNodeClient     PUT    /v1/admin/servers/{id}             when node_client changes          (adminUpdateServer)
//	opDeleteServer         DELETE /v1/admin/servers/{id}             always                            (route, s.fresh)
//	opCreateInstallSession POST   /v1/admin/servers/{id}/install-sessions  always                      (route, s.fresh)
//	opCreateGrant          POST   /v1/admin/grants                   always                            (route, s.fresh)
//	opRotateNodeClientSecret POST /v1/admin/servers/{id}/node-client/rotate-secret  always             (route, s.fresh)
//	opApproveDevice        POST   /v1/admin/devices/{id}/approve     always                            (route, s.fresh)
//	opChangeServerEnv      PUT    /v1/admin/servers/{id}             when env changes                  (adminUpdateServer)
//	opAttestDevice         POST   /v1/admin/devices/{id}/attest      always                            (route, s.fresh)
//	opDeleteDevice         DELETE /v1/admin/devices/{id}             always                            (route, s.fresh)
//	opAttachNodeClient     POST   /v1/admin/servers                  when node_client is set without provisioning
//	                                                                 and policy.host_allow is on       (adminCreateServer)
//	opChangeServerHostname PUT    /v1/admin/servers/{id}             when hostname changes, the server has a
//	                                                                 node_client and policy.host_allow is on (adminUpdateServer)
//	opAddHostAllow         POST   /v1/admin/host-allow               always                            (route, s.fresh)
//	opRemoveHostAllow      DELETE /v1/admin/host-allow               always                            (route, s.fresh)
//	opAddServerGroupMembers POST  /v1/admin/server-groups/{id}/members  always                         (route, s.fresh)
//	opAddServerTags        PUT    /v1/admin/servers/{id}/tags        when a tag is added               (adminSetServerTags)
//	opAddServerAccounts    PUT    /v1/admin/servers/{id}             when an account is added          (adminUpdateServer)
//	opCreateWorkload       POST   /v1/admin/workloads                always                            (route, s.fresh)
//	opUpdateWorkloadBinding PUT   /v1/admin/workloads/{id}           when issuer, subject or pinned claims change (adminUpdateWorkload)
//	opResumeWorkload       POST   /v1/admin/workloads/{id}/resume    always                            (route, s.fresh)
//	opDeleteWorkload       DELETE /v1/admin/workloads/{id}           always                            (route, s.fresh)
//	opCreateWorkloadAccess POST   /v1/admin/workloads/{id}/access    always                            (route, s.fresh)
//	opApproveWorkloadAccess POST  /v1/admin/workloads/{id}/access/{aid}/approve  always                (route, s.fresh)
//	opCreateExecProfileVersion POST /v1/admin/exec-profiles/{name}/versions  always                    (route, s.fresh)
//
// "policy.host_allow is on" means the EFFECTIVE list (config ∪ admin
// patterns, hostallow.go) is non-empty. opAttachNodeClient and
// opChangeServerHostname exist because, with host_allow, a server's
// node_client may obtain host certificates for the server's hostname
// (policy.DecideHostIn): binding a client to a hostname decides who can
// impersonate that host. Adding a host_allow pattern widens the hostnames
// nodes may be certified for; removing one stops new certificates for
// servers that match no other pattern: both are dangerous.
// DELETE server is on the list on purpose (it can cut every user off a
// server and deletes its node client): a stale session must not be enough.
// The certificate revocation it performs never depends on Keycloak
// permissions, though (removeNodeClient is best-effort). DELETE device is on
// it too: besides revoking, it destroys the device record and retires its
// key for good (devicedelete.go); plain revocation (POST
// /v1/devices/{id}/revoke) stays available without a re-login.
//
// Adding servers to a server group, or tags to a server, gives the server
// every grant of that group/tag (possibly to every user): it is granting,
// hence on the list. So is adding a login account to a server: group, tag
// and everyone grants may already name that account. Removing members/tags, deleting or renaming a group,
// and creating one (a new group has no grants) are not.
//
// Workload access (docs/vi/dev/plans/agent-clients.md): everything that gives
// a workload something (register it, add or approve an entry, bring it back
// from suspension, change what identity it is, define what command it may run)
// is on the list, and approving is the one that matters most: it is the human
// decision, so a stale session or an unattended browser must not be enough.
// Suspend, revoke certs, reject, revoke an entry and reads only take access
// away or change nothing: never slowed down.
//
// Everything else (reads, user directory search, device revoke, user
// revoke, withdrawing an admin attestation (DELETE .../attest), grant
// delete, server create without provisioning (and, while policy.host_allow
// is on, without node_client), server update keeping node_client and env
// (and hostname, for a server with a node under host_allow)) does not need a
// recent login: revocations
// must never be slowed down, and reads change nothing.
type reauthOp string

const (
	opProvisionNodeClient    reauthOp = "server.create.provision_node_client"
	opChangeNodeClient       reauthOp = "server.update.node_client"
	opDeleteServer           reauthOp = "server.delete"
	opCreateInstallSession   reauthOp = "install_session.create"
	opCreateGrant            reauthOp = "grant.create"
	opRotateNodeClientSecret reauthOp = "node_client.rotate_secret"
	opApproveDevice          reauthOp = "device.approve"
	opChangeServerEnv        reauthOp = "server.update.env"
	opAttestDevice           reauthOp = "device.attest"
	opDeleteDevice           reauthOp = "device.delete"
	opAttachNodeClient       reauthOp = "server.create.node_client"
	opChangeServerHostname   reauthOp = "server.update.hostname"
	opAddHostAllow           reauthOp = "host_allow.add"
	opRemoveHostAllow        reauthOp = "host_allow.remove"
	opAddServerGroupMembers  reauthOp = "server_group.add_members"
	opAddServerTags          reauthOp = "server.tags.add"
	opAddServerAccounts      reauthOp = "server.update.accounts_add"

	opCreateWorkload           reauthOp = "workload.create"
	opUpdateWorkloadBinding    reauthOp = "workload.update.binding"
	opResumeWorkload           reauthOp = "workload.resume"
	opDeleteWorkload           reauthOp = "workload.delete"
	opCreateWorkloadAccess     reauthOp = "workload.access.create"
	opApproveWorkloadAccess    reauthOp = "workload.access.approve"
	opCreateExecProfileVersion reauthOp = "exec_profile.create_version"
)

// AdminReauthOps lists every operation that requires a recent login, for
// tests and documentation.
var AdminReauthOps = []reauthOp{
	opProvisionNodeClient, opChangeNodeClient, opDeleteServer, opCreateInstallSession, opCreateGrant,
	opRotateNodeClientSecret, opApproveDevice, opChangeServerEnv, opAttestDevice, opDeleteDevice,
	opAttachNodeClient, opChangeServerHostname, opAddHostAllow, opRemoveHostAllow,
	opAddServerGroupMembers, opAddServerTags, opAddServerAccounts,
	opCreateWorkload, opUpdateWorkloadBinding, opResumeWorkload, opDeleteWorkload,
	opCreateWorkloadAccess, opApproveWorkloadAccess, opCreateExecProfileVersion,
}

const (
	// defaultAdminReauthMaxAge applies when Server.AdminReauthMaxAge is 0
	// (config.DefaultAdminReauthMaxAge).
	defaultAdminReauthMaxAge = 5 * time.Minute
	// authTimeSkew tolerates an auth_time slightly in the future (clock
	// skew between Keycloak and the CA); beyond it the claim is invalid.
	authTimeSkew = 30 * time.Second
)

func (s *Server) reauthMaxAge() time.Duration {
	if s.AdminReauthMaxAge > 0 {
		return s.AdminReauthMaxAge
	}
	return defaultAdminReauthMaxAge
}

// fresh wraps a handler whose operation always requires a recent login.
func (s *Server) fresh(op reauthOp, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !s.requireRecentLogin(w, r, op) {
			return
		}
		next(w, r)
	}
}

// requireRecentLogin checks the auth_time of the request's identity for op.
// It writes the error response and returns false when the operation must
// not proceed:
//
//   - no auth_time claim: 403 auth_time_missing (re-login cannot help:
//     Keycloak configuration is wrong, so do not send the admin in a loop);
//   - auth_time older than the max age, or in the future beyond
//     authTimeSkew: 401 reauth_required with WWW-Authenticate
//     insufficient_user_authentication and max_age (RFC 9470).
func (s *Server) requireRecentLogin(w http.ResponseWriter, r *http.Request, op reauthOp) bool {
	id, ok := authn.FromContext(r.Context())
	if !ok || id == nil {
		writeErrCode(w, http.StatusUnauthorized, api.ErrCodeTokenMissing, "thiếu bearer token")
		return false
	}
	maxAge := s.reauthMaxAge()
	secs := int(maxAge / time.Second)
	// Elevated client first: a token of the wrong client needs a new login
	// with the elevated client whatever its auth_time.
	if s.AdminElevatedClient != "" && id.AuthorizedParty != s.AdminElevatedClient {
		s.Log.Info("dangerous admin operation needs an elevated token", "op", op, "admin", id.PreferredUsername, "azp", id.AuthorizedParty)
		s.reauthChallenge(w, secs, true, "thao tác này cần quyền nâng cao: hãy đăng nhập lại để lấy quyền quản trị nâng cao (token thường của admin portal không dùng được) rồi thử lại (chưa có gì bị thay đổi)")
		return false
	}
	if id.AuthTime <= 0 {
		s.Log.Warn("admin token without auth_time; dangerous operation refused", "op", op, "admin", id.PreferredUsername)
		writeJSON(w, http.StatusForbidden, api.ErrorResponse{Code: api.ErrCodeAuthTimeMissing,
			Error: "token của admin không có claim auth_time nên CA không xác định được lần đăng nhập gần nhất; " +
				"cấu hình Keycloak đưa auth_time vào access token của client admin portal (client scope \"basic\" hoặc mapper \"User Session Note\" auth_time) rồi đăng nhập lại"})
		return false
	}
	// Whole seconds, like the claim (no Duration arithmetic: a huge claim
	// must not overflow into the accepted range). An auth_time exactly
	// maxAge old passes.
	ageSec := s.Now().Unix() - id.AuthTime
	maxSec, skewSec := int64(maxAge/time.Second), int64(authTimeSkew/time.Second)
	if ageSec <= maxSec && ageSec >= -skewSec {
		return true
	}
	reason := "login too old"
	if ageSec < -skewSec {
		reason = "auth_time in the future"
	}
	s.Log.Info("dangerous admin operation needs a recent login", "op", op, "admin", id.PreferredUsername,
		"reason", reason, "age_seconds", ageSec, "max_age_seconds", secs)
	s.reauthChallenge(w, secs, s.AdminElevatedClient != "", "thao tác này cần đăng nhập lại: lần đăng nhập gần nhất của bạn đã quá "+humanDuration(maxAge)+
		"; hãy đăng nhập lại rồi thử lại (chưa có gì bị thay đổi)")
	return false
}

// reauthChallenge writes 401 reauth_required with the RFC 9470 challenge.
// elevated tells the portal to log in with the elevated admin client.
func (s *Server) reauthChallenge(w http.ResponseWriter, secs int, elevated bool, msg string) {
	w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", `+
		`error_description="A more recent authentication is required", max_age="`+strconv.Itoa(secs)+`"`)
	writeJSON(w, http.StatusUnauthorized, api.ErrorResponse{Code: api.ErrCodeReauthRequired, MaxAgeSeconds: secs,
		Elevated: elevated, Error: msg})
}

// humanDuration renders whole minutes as "N phút", otherwise seconds.
func humanDuration(d time.Duration) string {
	if d%time.Minute == 0 {
		return strconv.Itoa(int(d/time.Minute)) + " phút"
	}
	return strconv.Itoa(int(d/time.Second)) + " giây"
}
