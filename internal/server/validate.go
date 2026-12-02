package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

var (
	idRe         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	nodeClientRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
	// Keycloak lowercases usernames; e-mail style usernames are common.
	usernameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,127}$`)
	// Group grant subject = Keycloak group name directly under
	// policy.group_prefix.
	groupRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
)

const (
	maxAdminBody = 64 << 10
	// maxGrantLifetime bounds expires_at to catch typos (e.g. year 20266).
	maxGrantLifetime = 10 * 366 * 24 * time.Hour
)

// errBadInput carries a Vietnamese message for a 400 response, and
// optionally the stable code and params clients translate (empty code: the
// generic bad_request).
type errBadInput struct {
	msg    string
	code   string
	params map[string]string
}

func (e errBadInput) Error() string { return e.msg }

func bad(format string, a ...any) error { return errBadInput{msg: fmt.Sprintf(format, a...)} }

// badCode is bad with a specific code and params (nil for none).
func badCode(code string, params map[string]string, format string, a ...any) error {
	return errBadInput{msg: fmt.Sprintf(format, a...), code: code, params: params}
}

// decodeStrict reads one JSON object with a size limit and no unknown fields.
func decodeStrict(w http.ResponseWriter, r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxAdminBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return bad("nội dung yêu cầu quá lớn (tối đa %d byte)", maxAdminBody)
		}
		return bad("JSON không hợp lệ: %s", err.Error())
	}
	if dec.Decode(&struct{}{}) != io.EOF {
		return bad("JSON không hợp lệ: thừa dữ liệu sau đối tượng")
	}
	return nil
}

func validText(s string, max int) bool {
	if len(s) > max || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) && r != '\n' && r != '\t' {
			return false
		}
	}
	return true
}

// serverFromRequest validates an admin server body and returns the
// normalised server (ID and timestamps not set).
func serverFromRequest(req *api.ServerRequest) (*registry.Server, error) {
	if !api.ServerNameRe.MatchString(req.Name) {
		return nil, bad("name không hợp lệ: cần khớp %s", api.ServerNameRe)
	}
	host, err := policy.NormalizeHostname(req.Hostname)
	if err != nil {
		return nil, bad("hostname không hợp lệ: cần là tên DNS hoặc địa chỉ IP")
	}
	address, err := normalizeAddress(req.Address)
	if err != nil {
		return nil, err
	}
	port := req.Port
	if port == 0 {
		port = api.DefaultSSHPort
	}
	if port < 1 || port > 65535 {
		return nil, bad("port phải trong khoảng 1..65535")
	}
	switch req.Env {
	case api.EnvDev, api.EnvStaging, api.EnvProd:
	default:
		return nil, bad("env phải là dev | staging | prod")
	}
	if !validText(req.Description, api.MaxDescriptionLen) {
		return nil, bad("description tối đa %d byte, không chứa ký tự điều khiển", api.MaxDescriptionLen)
	}
	if len(req.Accounts) > api.MaxAccountsPerServer {
		return nil, badCode(api.ErrCodeTooManyAccounts, map[string]string{"max": strconv.Itoa(api.MaxAccountsPerServer)},
			"tối đa %d account mỗi server", api.MaxAccountsPerServer)
	}
	accounts := make([]string, 0, len(req.Accounts))
	for _, a := range req.Accounts {
		if !api.AccountRe.MatchString(a) {
			return nil, bad("account %q không hợp lệ: cần khớp %s", a, api.AccountRe)
		}
		if slices.Contains(accounts, a) {
			return nil, bad("account %q bị lặp", a)
		}
		accounts = append(accounts, a)
	}
	slices.Sort(accounts)
	if req.NodeClient != "" && !nodeClientRe.MatchString(req.NodeClient) {
		return nil, bad("node_client không hợp lệ: cần khớp %s", nodeClientRe)
	}
	return &registry.Server{
		Name: req.Name, Hostname: host, Address: address, Port: port, Env: registry.Env(req.Env),
		Description: req.Description, Accounts: accounts, NodeClient: req.NodeClient,
	}, nil
}

// validateGrantRequest checks everything that does not need the store. It
// normalises the subject of an everyone grant to "everyone".
func validateGrantRequest(req *api.GrantRequest, now time.Time) error {
	switch req.TargetType {
	case "", api.TargetServer:
		if !idRe.MatchString(req.ServerID) {
			return bad("server_id không hợp lệ")
		}
		if req.ServerGroupID != "" || req.Tag != "" {
			return bad("target_type=server chỉ nhận server_id (không kèm server_group_id hay tag)")
		}
	case api.TargetServerGroup:
		if !idRe.MatchString(req.ServerGroupID) {
			return bad("server_group_id không hợp lệ")
		}
		if req.ServerID != "" || req.Tag != "" {
			return bad("target_type=server_group chỉ nhận server_group_id (không kèm server_id hay tag)")
		}
	case api.TargetTag:
		if !api.TagRe.MatchString(req.Tag) {
			return bad("tag không hợp lệ: cần khớp %s", api.TagRe)
		}
		if req.ServerID != "" || req.ServerGroupID != "" {
			return bad("target_type=tag chỉ nhận tag (không kèm server_id hay server_group_id)")
		}
	default:
		return bad("target_type phải là server | server_group | tag")
	}
	if !api.AccountRe.MatchString(req.Account) {
		return bad("account không hợp lệ: cần khớp %s", api.AccountRe)
	}
	switch req.SubjectType {
	case api.SubjectUser:
		if !usernameRe.MatchString(req.Subject) {
			return bad("subject (username) không hợp lệ: cần khớp %s", usernameRe)
		}
	case api.SubjectGroup:
		if !groupRe.MatchString(req.Subject) {
			return bad("subject (group) không hợp lệ: chỉ ghi tên nhóm ngay dưới group_prefix, cần khớp %s", groupRe)
		}
	case api.SubjectRole:
		if !registry.ValidRoleName(req.Subject) {
			return bad("subject (role) không hợp lệ: ghi tên realm role Keycloak (không có tiền tố, không dấu ':' hay '/'), cần khớp %s", registry.RoleNamePattern)
		}
		if registry.ReservedRole(req.Subject) {
			return bad("subject (role) %q không được cấp quyền: Keycloak gán role này cho mọi người dùng (offline_access, uma_authorization, default-roles-*), cấp cho nó tương đương cấp cho cả realm", req.Subject)
		}
	case api.SubjectDevice:
		if !idRe.MatchString(req.Subject) {
			return bad("subject (ID thiết bị) không hợp lệ: cần đúng 32 ký tự hex thường")
		}
	case api.SubjectEveryone:
		if req.Subject != "" && req.Subject != api.SubjectEveryone {
			return bad("subject_type=everyone: bỏ trống subject (hoặc ghi \"everyone\")")
		}
		req.Subject = api.SubjectEveryone
		// Prod servers and policy.sensitive patterns need the server (checked
		// by the handler); root is refused for every target.
		if req.Account == policy.RootAccount {
			return badCode(api.ErrCodeEveryoneSensitive, map[string]string{"account": policy.RootAccount},
				"không cấp quyền account root cho mọi người dùng (everyone): principal root luôn nhạy cảm")
		}
	default:
		return bad("subject_type phải là user | group | role | device | everyone")
	}
	if req.ExpiresAt != nil {
		if !req.ExpiresAt.After(now) {
			return bad("expires_at phải ở tương lai")
		}
		if req.ExpiresAt.Sub(now) > maxGrantLifetime {
			return bad("expires_at quá xa (tối đa 10 năm)")
		}
	}
	if !validText(req.Reason, api.MaxReasonLen) {
		return bad("reason tối đa %d byte, không chứa ký tự điều khiển", api.MaxReasonLen)
	}
	return nil
}

// Bounds on SignRequest.principals, checked before anything else.
const (
	maxRequestedPrincipals = 32
	maxPrincipalLen        = 128
)

func validateRequestedPrincipals(ps []string) error {
	if len(ps) > maxRequestedPrincipals {
		return badCode(api.ErrCodeTooManyPrincipals, map[string]string{"max": strconv.Itoa(maxRequestedPrincipals)},
			"tối đa %d principals mỗi yêu cầu", maxRequestedPrincipals)
	}
	for _, p := range ps {
		if p == "" || len(p) > maxPrincipalLen || !validText(p, maxPrincipalLen) || strings.ContainsAny(p, " \t\n,") {
			return badCode(api.ErrCodePrincipalInvalid, map[string]string{"max_len": strconv.Itoa(maxPrincipalLen)},
				"principal không hợp lệ (1..%d byte, không khoảng trắng, không dấu phẩy)", maxPrincipalLen)
		}
	}
	return nil
}

func validDeviceStatus(s string) bool {
	switch registry.DeviceStatus(s) {
	case registry.StatusPending, registry.StatusActive, registry.StatusRevoked:
		return true
	}
	return false
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), sub)
}

// normalizeAddress validates the optional connect address of a server: "" or
// an IP / DNS name (no port, no brackets, no wildcard), lower-cased. The
// strict shape (labels of [a-z0-9-], none starting with '-') also keeps it
// safe to hand to ssh as a destination: no whitespace, control characters,
// ',' or leading '-' (option injection) can pass.
func normalizeAddress(raw string) (string, error) {
	if raw == "" {
		return "", nil
	}
	a, err := policy.NormalizeHostname(raw)
	if err != nil || strings.HasPrefix(a, "-") {
		return "", bad("address không hợp lệ: cần là địa chỉ IP hoặc tên DNS, không kèm port")
	}
	return a, nil
}
