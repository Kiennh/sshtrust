package registry

import (
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
)

// Hard delete of a device by an administrator (docs/vi/dev/keys.md 3.2):
// DeviceStore.DeleteDevice.
//
// In one transaction (one critical section for MemoryStore) it revokes every
// live cert of the device, deletes the grants given to the device
// (subject_type device), deletes the device row and records a tombstone
// (DeletedDevice). Issued certs are never deleted: they are the KRL input
// (RevokedSerials), so a revoked serial stays on the KRL until it expires
// whether or not its device still exists (migration 0011 drops the foreign
// key issued_certs.device_id -> devices). The audit trail is never touched.
//
// The tombstone retires the device ID, i.e. the device key (the ID is derived
// from it): CreateDevice / CreateDeviceLimited refuse it with
// ErrDeviceDeleted, so a deleted key never comes back as a new device and
// nothing keyed on the ID (grants created concurrently with the delete, old
// revoked certs) can ever apply to a device again.
//
// Effective revocation (security review L1): a cert issued to a device that
// has a tombstone counts as revoked wherever the store reports revocation
// (RevokedSerials, i.e. the KRL; IssuedCert.Revoked from GetCert, ListCerts
// and LiveCertsForOwner; the ActiveAt filter; "newly revoked" counts), even
// when its revoked flag is false. A cert that /v1/ssh/sign records for the
// device while the delete commits is therefore on the KRL as soon as the
// delete commits, whether or not the post-commit sweep (RevokeCertsForDevice)
// runs; the sweep stays as a second layer that also sets the flag.
//
// Audit (security review L2): the device.delete event is written in the same
// transaction (DeviceDeleteAudit), so a failed audit write rolls the delete
// back, and a committed delete always has its event.

var (
	// ErrSelfDelete: an administrator tried to delete their own device
	// (separation of duties, like ErrSelfAttest).
	ErrSelfDelete = errors.New("registry: administrators cannot delete their own devices")
	// ErrDeviceDeleted: the device key belongs to a device an administrator
	// deleted; it cannot be enrolled again.
	ErrDeviceDeleted = errors.New("registry: device key belongs to a deleted device")
)

// DeletedDevice is the tombstone of a deleted device.
type DeletedDevice struct {
	ID                string
	OwnerSub          string
	OwnerUsername     string
	Name              string
	DeviceFingerprint string // SHA256:... of the device key, "" if unparsable
	DeletedBy         string // Keycloak sub of the administrator
	DeletedAt         time.Time
}

// DeviceDeletion is the result of DeleteDevice.
type DeviceDeletion struct {
	// Device as it was just before the delete (its Status says whether it
	// had been revoked before).
	Device *Device
	// RevokedCerts: certs of the device still valid at now that the delete
	// newly revoked (0 if the device had been revoked already).
	RevokedCerts int64
	// DeletedGrants: IDs of the device grants deleted with it, sorted.
	DeletedGrants []string
}

// DeviceDeleteAudit builds the audit event DeleteDevice stores in its own
// transaction, from the result about to be committed. An error, or a failure
// to store the event, aborts the delete (nothing changes).
type DeviceDeleteAudit func(res *DeviceDeletion) (*AuditEvent, error)

// deviceKeyFingerprint is the SHA-256 fingerprint of an authorized_keys
// line, "" if it does not parse.
func deviceKeyFingerprint(authorizedKey string) string {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(authorizedKey))
	if err != nil {
		return ""
	}
	return ssh.FingerprintSHA256(pub)
}

// validDeleteArgs: an empty adminSub would bypass the self-delete rule (and
// the CHECK on deleted_devices.deleted_by).
// A nil audit builder would delete without an audit trail.
func validDeleteArgs(id, adminSub string, audit DeviceDeleteAudit) bool {
	return id != "" && adminSub != "" && audit != nil
}
