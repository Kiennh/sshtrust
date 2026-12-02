package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// adminRotateNodeClientSecret is
// POST /v1/admin/servers/{id}/node-client/rotate-secret: regenerate the
// secret of the server's Keycloak node client, only if SSHTrust created it
// for this server (ManagedAttribute), with the admin's own token. A
// dangerous operation (reauth.go). The new secret is returned once
// (Cache-Control: no-store), never stored, logged or audited. The old secret
// stops working at once (the node must be reconfigured), and unused install
// sessions of the server are cancelled: they hold the old secret.
func (s *Server) adminRotateNodeClientSecret(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, ok := pathID(w, r, "server")
	if !ok {
		return
	}
	if s.NodeClients == nil {
		writeErrCode(w, http.StatusConflict, api.ErrCodeKeycloakAdminAPIDisabled, "CA chưa bật keycloak.admin_api nên không xoay được client secret của node; hãy làm trên Keycloak")
		return
	}
	sv, err := s.Store.GetServer(r.Context(), id)
	if errors.Is(err, registry.ErrNotFound) {
		writeErrCode(w, http.StatusNotFound, api.ErrCodeServerNotFound, "không tìm thấy server")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	if sv.NodeClient == "" {
		writeErrParams(w, http.StatusConflict, api.ErrCodeNodeClientMissing, "server "+sv.Name+" chưa có node_client", map[string]string{"server": sv.Name})
		return
	}
	// Same rule as provisioning: never hand out a secret of a client an
	// unpinned policy.hosts rule trusts.
	if err := s.Policy.CheckProvisionableNodeClient(sv.NodeClient); err != nil {
		code, _ := policy.ErrorCode(err)
		writeErrParams(w, http.StatusConflict, code, "không xoay secret của client "+sv.NodeClient+": policy.hosts tin client này để cấp host certificate mà không ghim subject; ghim subject trong policy.hosts trước",
			map[string]string{"node_client": sv.NodeClient})
		return
	}
	ev := registry.AuditEvent{Action: api.ActionNodeClientRotateSecret, TargetType: "server", TargetID: sv.ID,
		Server: sv.Name, Detail: map[string]any{"node_client": sv.NodeClient}}
	// Detached (same admin token): once Keycloak rotated, finish the
	// bookkeeping even if the admin goes away.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), keycloakOpTimeout)
	defer cancel()
	secret, err := s.NodeClients.RotateNodeClientSecret(ctx, sv.NodeClient, sv.ID)
	if err != nil {
		s.Log.Warn("keycloak: rotate node client secret failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		if errors.Is(err, keycloakadmin.ErrNotManaged) {
			writeErrParams(w, http.StatusConflict, api.ErrCodeNodeClientNotManaged, "Keycloak client "+sv.NodeClient+" không tồn tại hoặc không do SSHTrust tạo cho server này; CA chỉ xoay secret của client do CA tạo — hãy làm trên Keycloak",
				map[string]string{"node_client": sv.NodeClient})
			return
		}
		s.auditMutationError(r, ev, err) // keycloakadmin errors never carry secrets or tokens
		if s.writeKeycloakAuthErr(w, err, roleManageClients, "; secret chưa bị đổi") {
			return
		}
		writeErrParams(w, http.StatusBadGateway, api.ErrCodeNodeClientRotateFailed, "không xoay được client secret trên Keycloak (xem log CA); secret có thể đã bị đổi hoặc chưa — hãy thử lại",
			map[string]string{"node_client": sv.NodeClient})
		return
	}
	// A realm with the secret-rotation client policy keeps the old secret
	// valid for a grace period (R3-03): delete it BEFORE the mark below is
	// taken, so any token made with it has iat <= mark. A failure is reported
	// (log, audit, and rotated_secret_purge_failed in the response, R4-01)
	// and never loses the new secret: the rotated secret has to be removed by
	// hand (docs/vi/dev/keys.md section 9). A 404/405 (no endpoint, or a proxy
	// blocking the path) is not a failure but is audited as
	// rotated_secret_purge_skipped, so operations can see it.
	purgeFailed := false
	if skipped, err := s.NodeClients.PurgeRotatedSecret(ctx, sv.NodeClient, sv.ID); err != nil {
		s.Log.Error("keycloak: purge rotated secret failed; the old secret may still work until Keycloak drops it",
			"node_client", sv.NodeClient, "server", sv.Name, "err", err)
		purgeFailed = true
		ev.Detail["rotated_secret_purge_failed"] = true
		ev.Detail["rotated_secret_purge_error"] = err.Error() // keycloakadmin errors carry no secrets
	} else if skipped != 0 {
		s.Log.Warn("keycloak: rotated secret endpoint answered 404/405; if the realm has the secret-rotation client policy the old secret may still work (check a proxy blocking the path)",
			"node_client", sv.NodeClient, "server", sv.Name, "status", skipped)
		ev.Detail["rotated_secret_purge_skipped"] = true
		ev.Detail["rotated_secret_purge_status"] = skipped
	}
	// The old secret may have leaked: whoever held it could have obtained a
	// host certificate for a key of their own, and its access tokens stay
	// valid offline until exp. In ONE transaction: record the rotation mark
	// (tokens of the client with iat <= mark are refused by the node
	// endpoints, R2-01) and revoke the certs this client requested (they go on
	// the Host CA's KRL). The mark is taken after Keycloak rotated, so any
	// token made with the old secret predates it. The node asks for a new cert
	// at its next renewal. The secret is already rotated, so a failure here is
	// reported (log, audit; rotate again), never turned into a lost new secret.
	revokedHost, err := s.Store.RotateNodeClient(ctx, sv.ID, sv.NodeClient, s.Now())
	if errors.Is(err, registry.ErrNotFound) {
		// The server or its node_client changed meanwhile: no row to mark
		// (no server serves this client's tokens any more), but the certs
		// requested by the client are revoked all the same.
		revokedHost, err = s.Store.RevokeHostCerts(ctx, nil, sv.NodeClient, s.Now())
	}
	if err != nil {
		s.Log.Error("record rotation and revoke host certs after rotation failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
		ev.Detail["revoke_host_certs_failed"] = true
	}
	ev.Detail["revoked_host_certs"] = revokedHost
	n, err := s.Store.CancelInstallSessions(ctx, sv.ID)
	if err != nil {
		// The sessions would install a dead secret: the node fails to
		// authenticate, nothing worse. Report it.
		s.Log.Error("cancel install sessions after rotation failed", "server", sv.Name, "err", err)
		ev.Detail["cancel_install_sessions_failed"] = true
	}
	ev.Detail["cancelled_install_sessions"] = n
	// The client is managed for this server (the rotation succeeded): pin
	// its service-account sub if the row has none (server created before
	// migration 0012, or node_client changed away and back). Best effort:
	// a failure never undoes the rotation, it is audited.
	if sv.NodeClientSub == "" {
		if err := s.pinNodeClient(ctx, sv); err != nil {
			s.Log.Warn("pin node client sub after rotation failed", "node_client", sv.NodeClient, "server", sv.Name, "err", err)
			ev.Detail["pin_error"] = err.Error() // keycloakadmin/registry errors carry no secrets
		} else {
			ev.Detail["pinned"] = true
		}
	}
	_ = s.audit(r, ev)
	writeJSON(w, http.StatusOK, api.NodeClientSecretResponse{NodeClient: sv.NodeClient, NodeClientSecret: secret,
		CancelledInstallSessions: n, RevokedHostCerts: revokedHost, RotatedSecretPurgeFailed: purgeFailed})
}

// pinNodeClient records the sub of sv's managed node client on the row,
// only while the row still has that node_client.
func (s *Server) pinNodeClient(ctx context.Context, sv *registry.Server) error {
	sub, err := s.NodeClients.ServiceAccountSubject(ctx, sv.NodeClient, sv.ID)
	if err != nil {
		return err
	}
	return s.Store.PinNodeClientSub(ctx, sv.ID, sv.NodeClient, sub)
}
