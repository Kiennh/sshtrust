package server

import (
	"context"
	"errors"
	"net/http"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// Hard delete of a device by an administrator (docs/vi/dev/keys.md 3.2):
//
//	DELETE /v1/admin/devices/{id}   s.admin + s.fresh(opDeleteDevice)
//
// One store transaction (registry.DeviceStore.DeleteDevice) revokes every live
// cert of the device (they stay on the KRL until they expire: issued_certs
// rows are kept), deletes its device grants and the device row, and leaves a
// tombstone that retires the device key: enrolling it again answers 409
// device_deleted, the owner enrolls a new key. Certs of the device count as
// revoked through the tombstone even if their flag is not set. Audit events
// are kept and a device.delete event is added in the same transaction (a
// failed audit write rolls the delete back: 500, nothing changed). An
// administrator cannot delete their own device (403 self_delete), like
// attest. Refusals by the admin chain are audited too (auditedAdmin).

func (s *Server) adminDeleteDevice(w http.ResponseWriter, r *http.Request) {
	id, _ := authn.FromContext(r.Context())
	devID := r.PathValue("id")
	deny := func(d *registry.Device, code int, errCode, msg, reason string) {
		e := deviceDeleteEvent(devID, d, map[string]any{"reason": reason})
		e.Result = registry.ResultDenied
		s.auditDenial(r, id.Subject, e)
		if errCode != "" {
			writeErrCode(w, code, errCode, msg)
		} else {
			writeErr(w, code, msg)
		}
	}
	d, err := s.getDeviceForAdmin(r, devID)
	if errors.Is(err, registry.ErrNotFound) {
		deny(nil, http.StatusNotFound, "", "device not found", "device not found")
		return
	} else if err != nil {
		s.internal(w, err)
		return
	}
	// The device.delete event is stored in the delete's own transaction
	// (fail-closed: no event, no delete).
	var ev *registry.AuditEvent
	_, err = s.Store.DeleteDevice(r.Context(), d.ID, id.Subject, s.Now(),
		func(res *registry.DeviceDeletion) (*registry.AuditEvent, error) {
			prev := res.Device
			detail := map[string]any{
				"name": prev.Name, "platform": prev.Platform, "previous_status": prev.Status,
				"previously_revoked": prev.Status == registry.StatusRevoked, "revoked_certs": res.RevokedCerts,
			}
			addCascade(detail, res.DeletedGrants)
			e := deviceDeleteEvent(prev.ID, prev, detail)
			s.auditFill(r, &e)
			ev = &e
			return &e, nil
		})
	switch {
	case errors.Is(err, registry.ErrSelfDelete):
		deny(d, http.StatusForbidden, api.ErrCodeSelfDelete,
			"quản trị viên không được xoá thiết bị của chính mình (tách nhiệm vụ); tự thu hồi bằng sshtrust unenroll "+
				"hoặc nhờ một quản trị viên khác xoá", "own device")
		return
	case errors.Is(err, registry.ErrNotFound):
		// Deleted concurrently by another administrator.
		deny(nil, http.StatusNotFound, "", "device not found", "device not found")
		return
	case err != nil:
		// Rolled back (audit write included): nothing changed.
		s.auditMutationError(r, deviceDeleteEvent(devID, d, map[string]any{}), err)
		s.internal(w, err)
		return
	}
	s.Log.Info("audit", auditAttrs(ev)...)
	// A /v1/ssh/sign racing with the delete may have recorded a cert after
	// the transaction's revocation and seen the device in its re-check
	// (registry.DeviceStore.DeleteDevice). That cert already counts as
	// revoked (the tombstone, device_delete.go); this sweep also sets its
	// flag. Detached from the request: the delete already happened.
	if err := s.Store.RevokeCertsForDevice(context.WithoutCancel(r.Context()), d.ID); err != nil {
		s.Log.Error("device delete: post-commit certificate sweep failed; certificates of the device "+
			"still count as revoked through its tombstone", "device_id", d.ID, "err", err)
	}
	w.WriteHeader(http.StatusNoContent)
}

// deviceDeleteEvent builds a device.delete event about devID (d may be nil
// when unknown): owner as the affected user, actor = the administrator.
func deviceDeleteEvent(devID string, d *registry.Device, detail map[string]any) registry.AuditEvent {
	e := attestEvent(api.ActionDeviceDelete, devID, d, detail)
	if d != nil {
		detail["owner_username"], detail["owner_sub"] = d.OwnerUsername, d.OwnerSub
	}
	return e
}
