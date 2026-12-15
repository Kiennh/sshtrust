// Package registry stores enrolled devices and issued certificates.
package registry

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
)

type DeviceStatus string

const (
	StatusPending DeviceStatus = "pending" // waiting for admin approval (no MDM yet)
	StatusActive  DeviceStatus = "active"
	StatusRevoked DeviceStatus = "revoked"
)

type Platform string

const (
	Windows Platform = "windows"
	MacOS   Platform = "macos"
	Linux   Platform = "linux"
	Android Platform = "android"
	IOS     Platform = "ios"
)

// KeyProtection records where the device key lives.
type KeyProtection string

const (
	KeySoftware      KeyProtection = "software"       // MVP / Termius-compat mode
	KeyTPM           KeyProtection = "tpm"            // Windows, Linux
	KeySecureEnclave KeyProtection = "secure_enclave" // macOS, iOS
	KeyAndroidKS     KeyProtection = "android_keystore"
	KeyFIDO2         KeyProtection = "fido2"
)

// ValidKeyProtection reports whether k is one of the known values (matches
// the CHECK constraint on devices.key_protection).
func ValidKeyProtection(k KeyProtection) bool {
	switch k {
	case KeySoftware, KeyTPM, KeySecureEnclave, KeyAndroidKS, KeyFIDO2:
		return true
	}
	return false
}

// ValidPlatform reports whether p is one of the known platforms.
func ValidPlatform(p Platform) bool {
	switch p {
	case Windows, MacOS, Linux, Android, IOS:
		return true
	}
	return false
}

// ErrInvalidDevice is returned by stores for devices with out-of-range fields.
var ErrInvalidDevice = errors.New("registry: invalid device")

type Device struct {
	ID            string // hex(SHA-256(device public key wire format))
	OwnerSub      string // Keycloak subject
	OwnerUsername string
	Name          string
	Platform      Platform
	OSVersion     string
	Serial        string
	PublicKey     string // authorized_keys format
	KeyProtection KeyProtection
	// Attested: platform attestation only (the CA's verifier accepted
	// evidence at enrollment); always equal to AttestationMethod ==
	// AttestPlatform. An admin attestation never sets it, so a CA build that
	// knows nothing of admin attestation never treats one as hardware; the
	// policy derives the effective state (policy.Config.EffectiveAttested).
	Attested bool
	// AttestationMethod: AttestPlatform (verifier at enrollment), AttestAdmin
	// (manual attestation by an administrator, see AdminAttestDevice) or
	// AttestNone. CreateDevice derives it from Attested when empty.
	AttestationMethod AttestationMethod
	// Admin attestation only (empty/zero otherwise): sub of the attesting
	// administrator, when, and the administrator's note.
	AttestedBy      string
	AttestedAt      time.Time
	AttestationNote string
	Status          DeviceStatus
	CreatedAt       time.Time
	LastSeenAt      time.Time
}

// IssuedCert is the audit record of every certificate the CA signed.
type IssuedCert struct {
	Serial     uint64
	KeyID      string
	OwnerSub   string
	DeviceID   string
	Principals []string
	ValidAfter time.Time
	ValidUntil time.Time
	RemoteAddr string
	Revoked    bool
	CreatedAt  time.Time
}

// HostCert is the audit record of every host certificate the CA signed.
type HostCert struct {
	Serial     uint64
	KeyID      string
	Hostnames  []string
	HostKeyFP  string // SHA256 fingerprint of the certified host key
	NodeClient string // Keycloak client ID (azp) of the requesting sshtrust-node
	NodeSub    string // Keycloak subject of that client's service account
	ValidAfter time.Time
	ValidUntil time.Time
	RemoteAddr string
	// Revoked: put on the Host CA's KRL (GET /v1/krl/host) until it expires.
	Revoked   bool
	CreatedAt time.Time
}

var (
	ErrNotFound = errors.New("registry: not found")
	ErrExists   = errors.New("registry: already exists")
	// ErrInvalidSerial: a certificate with serial 0 was offered to
	// RecordCert/RecordHostCert. `ssh-keygen -k` rejects `serial: 0`, so one
	// such serial on a KRL would break the whole list (R2-04).
	ErrInvalidSerial = errors.New("registry: certificate serial must not be 0")
	// ErrWrongStatus: TransitionDeviceStatus found the device in another
	// status than expected; nothing changed.
	ErrWrongStatus = errors.New("registry: device not in the expected status")
	// ErrTooManyPending: CreateDeviceLimited refused a pending device because
	// its owner already has the maximum number of pending devices.
	ErrTooManyPending = errors.New("registry: too many pending devices for this owner")
)

// DeviceFilter selects devices for ListDevicesFiltered. Zero fields match
// everything.
type DeviceFilter struct {
	Status DeviceStatus
	// Owner matches owner_username or owner_sub exactly.
	Owner string
	// Limit caps the number of devices returned (<= 0: no cap).
	Limit int
}

// DeviceOwner summarises the devices of one owner_sub.
type DeviceOwner struct {
	Sub           string
	Username      string // owner_username of the owner's newest device
	Devices       int
	ActiveDevices int
	LastSeenAt    time.Time // newest last_seen_at (created_at if never seen)
}

// Store is the persistence interface of the CA. Implementations must be safe
// for concurrent use; the CA itself keeps no state between requests.
type Store interface {
	DeviceStore
	AccessStore
	AuditStore
	InstallSessionStore
	HostAllowStore
	ServerGroupStore
	WorkloadStore
}

// DeviceStore holds devices and the audit trail of issued certificates.
type DeviceStore interface {
	// CreateDevice stores a new device: ErrExists if the ID is taken,
	// ErrDeviceDeleted if it belongs to a deleted device (tombstone).
	CreateDevice(ctx context.Context, d *Device) error
	// CreateDeviceLimited is CreateDevice that, when d is pending, refuses it
	// with ErrTooManyPending if d.OwnerSub already has maxPending (> 0)
	// pending devices. Count and insert are atomic per owner, also across CA
	// replicas sharing the database. ErrExists / ErrDeviceDeleted as
	// CreateDevice.
	CreateDeviceLimited(ctx context.Context, d *Device, maxPending int) error
	// ListDevicesFiltered returns devices matching f, newest first (created_at
	// DESC, then id), at most f.Limit.
	ListDevicesFiltered(ctx context.Context, f DeviceFilter) ([]*Device, error)
	// ListDeviceOwners summarises devices per owner_sub, ordered by username
	// then sub, at most limit (<= 0: no cap).
	ListDeviceOwners(ctx context.Context, limit int) ([]DeviceOwner, error)
	GetDevice(ctx context.Context, id string) (*Device, error)
	// GetDeviceForRecheck is GetDevice for the post-issuance re-check of
	// /v1/ssh/sign. On PostgreSQL it reads the row with SELECT ... FOR SHARE:
	// a plain read under READ COMMITTED would still see the old row while a
	// concurrent AdminUnattestDevice (or any device change) holds its
	// uncommitted UPDATE, and the cert recorded just before would escape the
	// unattest's revocation. FOR SHARE waits for that transaction and then
	// sees its result (R2-02).
	GetDeviceForRecheck(ctx context.Context, id string) (*Device, error)
	ListDevices(ctx context.Context, ownerSub string) ([]*Device, error) // ownerSub "" = all
	SetDeviceStatus(ctx context.Context, id string, s DeviceStatus) error
	// TransitionDeviceStatus atomically sets the status of device id to to
	// only if it is currently from: ErrNotFound if there is no such device,
	// ErrWrongStatus (nothing changed) if its status is not from. A
	// concurrent revocation can therefore never be undone by an approval.
	TransitionDeviceStatus(ctx context.Context, id string, from, to DeviceStatus) error
	TouchDevice(ctx context.Context, id string, at time.Time) error

	// AdminAttestDevice atomically marks device id as attested by
	// administrator adminSub (AttestAdmin, docs/vi/dev/keys.md 3.1; Attested stays
	// false), in one
	// conditional write: the device must be active, declare a valid
	// hardware key protection (not software), not be AttestPlatform, and not
	// be owned by adminSub. An existing admin attestation is replaced.
	// Refusals: ErrNotFound, ErrSelfAttest, ErrWrongStatus, ErrSoftwareKey,
	// ErrPlatformAttested (checked in that order; the check that decides is
	// the atomic write, the error only explains it). note must already be
	// trimmed and pass ValidAttestationNote.
	AdminAttestDevice(ctx context.Context, id, adminSub, note string, at time.Time) (*Device, error)
	// AdminUnattestDevice atomically withdraws an admin attestation (only
	// when AttestationMethod is AttestAdmin, else ErrNotAdminAttested;
	// ErrNotFound) and, in the same transaction, revokes every live cert of
	// the device (they may carry principals granted only to hardware keys).
	// Returns the updated device and the number of certs newly revoked.
	AdminUnattestDevice(ctx context.Context, id string, now time.Time) (*Device, int64, error)
	// RevokeCertsOfAdminAttested revokes, in one idempotent write, every cert
	// still valid at now issued to a device whose AttestationMethod is
	// AttestAdmin (run at startup when policy.admin_attestation is off).
	// Returns the number of distinct devices concerned and of certs newly
	// revoked (0, 0 when nothing was live).
	RevokeCertsOfAdminAttested(ctx context.Context, now time.Time) (devices, certs int64, err error)

	// DeleteDevice hard-deletes device id for administrator adminSub
	// (device_delete.go, docs/vi/dev/keys.md 3.2), atomically: revokes every cert
	// of the device still valid at now, deletes its device grants and the
	// device row, and records a tombstone that makes CreateDevice refuse the
	// same ID (ErrDeviceDeleted). Issued certs and audit events are kept.
	// The device.delete event built by audit is stored in the same
	// transaction: if audit returns an error or the event cannot be stored,
	// nothing changes and that error is returned.
	// Refusals (nothing changed): ErrNotFound, ErrSelfDelete (the device is
	// owned by adminSub), ErrInvalidDevice (empty id or adminSub, nil audit).
	//
	// A /v1/ssh/sign racing with the delete may record a cert after the
	// revocation statement and still see the device in its re-check. Such a
	// cert counts as revoked anyway (its device has a tombstone, see
	// device_delete.go); callers should still call RevokeCertsForDevice
	// after it returns to set its revoked flag (second layer).
	DeleteDevice(ctx context.Context, id, adminSub string, now time.Time, audit DeviceDeleteAudit) (*DeviceDeletion, error)

	RecordCert(ctx context.Context, c *IssuedCert) error
	// RevokedSerials returns serials of revoked certs that have not yet expired (KRL input).
	RevokedSerials(ctx context.Context, now time.Time) ([]uint64, error)
	// RevokeCertsForDevice / RevokeCertsForOwner mark live certs revoked.
	RevokeCertsForDevice(ctx context.Context, deviceID string) error
	RevokeCertsForOwner(ctx context.Context, ownerSub string) error

	RecordHostCert(ctx context.Context, c *HostCert) error
	// RevokedHostSerials returns serials of revoked host certs that have not
	// yet expired (input of the Host CA's KRL).
	RevokedHostSerials(ctx context.Context, now time.Time) ([]uint64, error)
	// RevokeHostCerts marks revoked every host cert still valid at now that
	// lists one of hostnames (case-insensitive) or was requested by
	// nodeClient (non-empty). Returns the number newly revoked. UpdateServer
	// and DeleteServer do this inside their own transaction; this is for the
	// other callers (node client secret rotation).
	RevokeHostCerts(ctx context.Context, hostnames []string, nodeClient string, now time.Time) (int64, error)
	// RevokeHostSerial marks one host cert revoked (no-op if unknown): the
	// post-issuance re-check of /v1/hosts/sign undoes a cert recorded just
	// before a server change (R3-02).
	RevokeHostSerial(ctx context.Context, serial uint64) error

	// RevokeCertsWithPrincipal marks revoked every cert still valid at now
	// whose principals contain principal. username != "" restricts it to
	// certs whose KeyID is exactly "<username>@<device-id>". Returns the
	// number of certs newly revoked.
	RevokeCertsWithPrincipal(ctx context.Context, principal, username string, now time.Time) (int64, error)
	// RevokeSerial marks one issued user cert revoked (no-op if unknown).
	RevokeSerial(ctx context.Context, serial uint64) error
	// LiveCertsForOwner lists certs of ownerSub still valid at now (revoked included).
	LiveCertsForOwner(ctx context.Context, ownerSub string, now time.Time) ([]*IssuedCert, error)
}

// DeviceID derives the stable device identifier from its public key.
func DeviceID(pk ssh.PublicKey) string {
	h := sha256.Sum256(pk.Marshal())
	return hex.EncodeToString(h[:16])
}
