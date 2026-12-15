package server

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"strconv"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// NodeClientManager is satisfied by *keycloakadmin.Client. Every method
// acts with the admin token carried by ctx (keycloakadmin.WithToken, set by
// s.admin from the request); s.auth/s.admin guarantee it is the token of
// the admin making the request.
type NodeClientManager interface {
	// CreateNodeClient returns the new client's secret, or
	// keycloakadmin.ErrClientExists without touching an existing client.
	CreateNodeClient(ctx context.Context, clientID, serverID string) (string, error)
	// DeleteNodeClient deletes the client only if it is marked as created
	// for serverID.
	DeleteNodeClient(ctx context.Context, clientID, serverID string) (keycloakadmin.DeleteOutcome, error)
	// ServiceAccountSubject returns the sub of the service-account user of
	// the client, only if it is marked as created for serverID; otherwise
	// keycloakadmin.ErrNotManaged.
	ServiceAccountSubject(ctx context.Context, clientID, serverID string) (string, error)
	// IsManagedNodeClient reports whether the client exists and is marked as
	// created for serverID (RotateNodeClientSecret would act on it).
	IsManagedNodeClient(ctx context.Context, clientID, serverID string) (bool, error)
	// ReadNodeClientSecret returns the client's current secret (read only),
	// only if the client is marked as created for serverID; otherwise
	// keycloakadmin.ErrNotManaged.
	ReadNodeClientSecret(ctx context.Context, clientID, serverID string) (string, error)
	// RotateNodeClientSecret regenerates the client's secret and returns it,
	// only if the client is marked as created for serverID; otherwise
	// keycloakadmin.ErrNotManaged and nothing changes.
	RotateNodeClientSecret(ctx context.Context, clientID, serverID string) (string, error)
	// PurgeRotatedSecret deletes the previous secret Keycloak may keep valid
	// after a rotation (client policy secret-rotation, R3-03); ErrNotManaged
	// for a client not created for serverID. skippedStatus is 404/405 when
	// Keycloak has no such endpoint or secret (not an error, but audited,
	// R4-01), else 0. Called after a successful RotateNodeClientSecret; its
	// failure never loses the new secret.
	PurgeRotatedSecret(ctx context.Context, clientID, serverID string) (skippedStatus int, err error)
}

// keycloakOpTimeout bounds the Keycloak calls of one admin request.
const keycloakOpTimeout = 30 * time.Second

func (s *Server) adminFeatures(w http.ResponseWriter, r *http.Request) {
	allow, _, err := s.effectiveHostAllow(r.Context())
	if err != nil {
		s.internal(w, err)
		return
	}
	feat := api.FeaturesResponse{
		NodeClientProvisioning: s.NodeClients != nil,
		PublicURL:              s.NodeInstall.PublicURL,
		InstallSessions:        s.installSessionsEnabled(),
		UserDirectory:          s.Directory != nil,
		ReauthMaxAgeSeconds:    int(s.reauthMaxAge() / time.Second),
		AdminAttestation:       s.Policy != nil && s.Policy.AdminAttestation,
		HostAllow:              allow, // effective (config ∪ admin), never nil
		WorkloadAccess:         s.workloadOn(),
	}
	if s.workloadOn() {
		feat.WorkloadSensitiveApprovals = s.Workload.SensitiveApprovals
	}
	writeJSON(w, http.StatusOK, feat)
}

// checkProvisionRequest validates provision_node_client on create.
func (s *Server) checkProvisionRequest(req *api.ServerRequest) error {
	if !req.ProvisionNodeClient {
		return nil
	}
	if s.NodeClients == nil {
		return badCode(api.ErrCodeKeycloakAdminAPIDisabled, nil, "CA chưa bật tính năng tự tạo Keycloak client cho node (keycloak.admin_api); bỏ provision_node_client và tạo client thủ công")
	}
	if req.NodeClient == "" {
		return badCode(api.ErrCodeNodeClientRequired, nil, "provision_node_client cần node_client: client ID sẽ được tạo trên Keycloak")
	}
	if err := s.Policy.CheckProvisionableNodeClient(req.NodeClient); err != nil {
		code, _ := policy.ErrorCode(err)
		return badCode(code, map[string]string{"node_client": req.NodeClient}, "không tự tạo được client %s: policy.hosts tin client này để cấp host certificate mà không ghim subject; chọn tên khác, hoặc tạo client thủ công rồi ghim subject trong policy.hosts", req.NodeClient)
	}
	return nil
}

// errServerChanged: the server row was deleted or its node_client changed
// while its Keycloak client was being created.
var errServerChanged = errors.New("server bị xóa hoặc đổi node_client trong lúc tạo Keycloak client")

// errNoServiceAccount wraps a failure to read the new client's
// service-account sub (needed to pin the node's identity).
var errNoServiceAccount = errors.New("không đọc được service account của Keycloak client vừa tạo")

// provisionNodeClient creates the Keycloak client of a just-inserted server
// and pins its service-account sub on the server row (sv.NodeClientSub). On
// failure the client is removed, the server row is rolled back and an error
// response written; the returned secret is then "" and ok false. The secret
// is never logged.
//
// Pinning is not optional: a provisioned client without a pinned sub would
// silently weaken the node's identity check, so failing to read the sub
// fails the whole creation.
func (s *Server) provisionNodeClient(w http.ResponseWriter, r *http.Request, sv *registry.Server) (secret string, ok bool) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), keycloakOpTimeout)
	defer cancel()
	secret, err := s.NodeClients.CreateNodeClient(ctx, sv.NodeClient, sv.ID)
	if err == nil {
		var sub string
		if sub, err = s.NodeClients.ServiceAccountSubject(ctx, sv.NodeClient, sv.ID); err != nil {
			err = fmt.Errorf("%w: %w", errNoServiceAccount, err)
		} else {
			// A concurrent DELETE/PUT may have run between our insert and
			// the client's creation and found no client to remove. The pin
			// is conditional on the row still owning the client; otherwise
			// undo the client.
			perr := s.Store.PinNodeClientSub(ctx, sv.ID, sv.NodeClient, sub)
			if perr == nil {
				sv.NodeClientSub = sub
				return secret, true
			}
			err = errServerChanged
			if !errors.Is(perr, registry.ErrNotFound) {
				err = perr
			}
		}
		secret = ""
		cctx, ccancel := context.WithTimeout(context.WithoutCancel(r.Context()), keycloakOpTimeout)
		defer ccancel()
		if _, derr := s.NodeClients.DeleteNodeClient(cctx, sv.NodeClient, sv.ID); derr != nil {
			err = fmt.Errorf("%w; %w (%v)", err, keycloakadmin.ErrOrphanedClient, derr)
		}
	}
	exists := errors.Is(err, keycloakadmin.ErrClientExists)
	orphaned := errors.Is(err, keycloakadmin.ErrOrphanedClient)
	authErr := keycloakadmin.IsAuthError(err) && !orphaned
	if !exists && !authErr {
		s.Log.Error("keycloak: create node client failed", "node_client", sv.NodeClient, "server", sv.Name,
			"orphaned_client", orphaned, "err", err)
	}
	ev := registry.AuditEvent{Action: api.ActionServerCreate, TargetType: "server", TargetID: sv.ID, Server: sv.Name,
		Detail: map[string]any{"hostname": sv.Hostname, "node_client": sv.NodeClient, "provision_node_client": true}}
	if orphaned {
		ev.Detail["orphaned_client"] = true
	}
	_, _, rbErr := s.Store.DeleteServer(context.WithoutCancel(r.Context()), sv.ID, s.Now())
	if errors.Is(rbErr, registry.ErrNotFound) {
		rbErr = nil // already gone (concurrent delete)
	}
	if rbErr != nil {
		s.Log.Error("rollback of server after keycloak failure failed", "server", sv.Name, "id", sv.ID, "err", rbErr)
		ev.Detail["rollback_failed"] = true
	}
	s.auditMutationError(r, ev, err)
	var msg string
	code, errCode := http.StatusBadGateway, api.ErrCodeNodeClientCreateFailed
	params := map[string]string{}
	if c, ec, m, p, ok := keycloakAuthResponse(err, roleManageClients); ok && !orphaned {
		s.Log.Warn("keycloak: create node client refused for this admin", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		code, errCode, msg = c, ec, m
		maps.Copy(params, p)
	}
	switch {
	case msg != "":
	case exists:
		code, errCode = http.StatusConflict, api.ErrCodeKeycloakClientExists
		msg = "Keycloak đã có client " + sv.NodeClient + "; SSHTrust không dùng lại client có sẵn — chọn node_client khác, hoặc bỏ provision_node_client để gắn client đã có"
	case errors.Is(err, errServerChanged):
		code, errCode = http.StatusConflict, api.ErrCodeServerChanged
		msg = "server vừa bị xóa hoặc sửa node_client trong lúc tạo Keycloak client; hãy thử lại"
	case errors.Is(err, errNoServiceAccount):
		msg = "đã tạo Keycloak client nhưng không đọc được service account của nó để ghim danh tính node (xem log CA)"
	default:
		msg = "không tạo được Keycloak client cho node (xem log CA)"
	}
	if orphaned {
		msg += "; client " + sv.NodeClient + " có thể còn sót lại trên Keycloak — hãy kiểm tra và xóa thủ công"
	}
	if rbErr != nil {
		msg += "; không hoàn tác được server " + sv.Name + " vừa tạo — hãy xóa server này rồi thử lại"
	} else {
		msg += "; server chưa được tạo"
	}
	// Names only: never the secret, the Keycloak response or the cause.
	params["node_client"], params["server"] = sv.NodeClient, sv.Name
	params["orphaned"], params["rollback_failed"] = strconv.FormatBool(orphaned), strconv.FormatBool(rbErr != nil)
	writeErrParams(w, code, errCode, msg, params)
	return "", false
}

// removeNodeClient deletes the Keycloak client provisioned for a deleted
// server, best-effort: the server deletion (and certificate revocation)
// stands whatever happens here, including Keycloak refusing the admin's
// token (403/401): revocation must never depend on Keycloak permissions.
// The note then tells the admin to remove the client by hand.
func (s *Server) removeNodeClient(r *http.Request, sv *registry.Server) (removed bool, note string) {
	if sv.NodeClient == "" || s.NodeClients == nil {
		return false, ""
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), keycloakOpTimeout)
	defer cancel()
	out, err := s.NodeClients.DeleteNodeClient(ctx, sv.NodeClient, sv.ID)
	switch {
	case errors.Is(err, keycloakadmin.ErrForbidden):
		s.Log.Warn("keycloak: delete node client refused for this admin", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		return false, "Keycloak từ chối xóa client: tài khoản admin thiếu role realm-management/" + roleManageClients + "; client vẫn còn, hãy xóa thủ công trên Keycloak"
	case errors.Is(err, keycloakadmin.ErrUnauthorized):
		s.Log.Warn("keycloak: delete node client: admin token not accepted", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		return false, "Keycloak không chấp nhận token đăng nhập của bạn nên client chưa bị xóa; hãy xóa thủ công trên Keycloak"
	case err != nil:
		s.Log.Warn("keycloak: delete node client failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		return false, "không xóa được Keycloak client (lỗi Keycloak); hãy xóa thủ công nếu không còn dùng"
	case out == keycloakadmin.Removed:
		return true, "đã xóa Keycloak client do SSHTrust tạo cho server này"
	case out == keycloakadmin.NotManaged:
		return false, "Keycloak client không do SSHTrust tạo cho server này; giữ nguyên"
	default:
		return false, "Keycloak không có client này"
	}
}
