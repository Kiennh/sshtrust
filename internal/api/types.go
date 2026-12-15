// Package api holds the wire types shared by the CA server and clients,
// plus the proof-of-possession helpers. Spec: api/openapi.yaml.
package api

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

type EnrollRequest struct {
	Name            string `json:"name"`
	Platform        string `json:"platform"`
	OSVersion       string `json:"os_version"`
	Serial          string `json:"serial,omitempty"`
	DevicePublicKey string `json:"device_public_key"` // authorized_keys format
	KeyProtection   string `json:"key_protection"`
	Attestation     string `json:"attestation,omitempty"` // base64, platform specific
	Timestamp       int64  `json:"timestamp"`
	Proof           string `json:"proof"` // base64(ssh wire Signature) by device key
}

type DeviceResponse struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Platform      string    `json:"platform"`
	KeyProtection string    `json:"key_protection"`
	Attested      bool      `json:"attested"`
	Status        string    `json:"status"`
	CreatedAt     time.Time `json:"created_at"`
	LastSeenAt    time.Time `json:"last_seen_at"`
	// Owner fields are only filled by GET /v1/admin/devices.
	OwnerUsername string `json:"owner_username,omitempty"`
	OwnerSub      string `json:"owner_sub,omitempty"`
	// AttestationMethod (0.5.0): AttestationPlatform (verified platform
	// evidence), AttestationAdmin (an administrator vouched for it,
	// docs/vi/dev/keys.md 3.1) or AttestationNone. Absent from CAs older than 0.5.0:
	// clients then read Attested alone. Attested is the effective value at
	// response time: true for platform, and for admin only while
	// policy.admin_attestation is on.
	AttestationMethod string `json:"attestation_method,omitempty"`
	// AttestedBy / AttestedAt: admin attestation only (Keycloak sub of the
	// administrator, and when).
	AttestedBy string     `json:"attested_by,omitempty"`
	AttestedAt *time.Time `json:"attested_at,omitempty"`
	// AttestationNote: the administrator's note; admin endpoints only
	// (GET /v1/admin/devices and the attest/unattest responses).
	AttestationNote string `json:"attestation_note,omitempty"`
	// DeviceFingerprint ("SHA256:..." of the device public key, as in the
	// device.attest audit) and Serial (as declared at enrollment): admin
	// endpoints only, so the administrator can compare before attesting.
	DeviceFingerprint string `json:"device_fingerprint,omitempty"`
	Serial            string `json:"serial,omitempty"`
}

// DeviceResponse.AttestationMethod values.
const (
	AttestationNone     = "none"
	AttestationPlatform = "platform"
	AttestationAdmin    = "admin"
)

// AttestRequest is the body of POST /v1/admin/devices/{id}/attest. Note is
// required: how the administrator checked that the key is hardware-backed;
// after trimming spaces AttestationNoteMin..AttestationNoteMax characters
// (Unicode code points), no control or invisible format characters.
type AttestRequest struct {
	Note string `json:"note"`
}

// Limits of AttestRequest.Note (characters, after trimming spaces).
const (
	AttestationNoteMin = 10
	AttestationNoteMax = 500
)

type SignRequest struct {
	DeviceID     string   `json:"device_id"`
	SSHPublicKey string   `json:"ssh_public_key"` // key to certify, authorized_keys format
	Principals   []string `json:"principals,omitempty"`
	Timestamp    int64    `json:"timestamp"`
	Proof        string   `json:"proof"` // device key signature over SignMessage
}

type SignResponse struct {
	Certificate string    `json:"certificate"` // authorized_keys format (…-cert-v01@openssh.com)
	Serial      uint64    `json:"serial,string"`
	Principals  []string  `json:"principals"`
	ValidUntil  time.Time `json:"valid_until"`
	UserCA      string    `json:"user_ca"`
	HostCA      string    `json:"host_ca,omitempty"` // for @cert-authority in known_hosts
}

// HostSignRequest is sent by sshtrust-node to POST /v1/hosts/sign. The bearer
// token must come from the node's Keycloak service account (client
// credentials); Proof is a signature by the host private key over
// HostSignMessage, proving the node holds the key being certified.
type HostSignRequest struct {
	HostPublicKey string   `json:"host_public_key"` // authorized_keys format, ecdsa-sha2-nistp256
	Hostnames     []string `json:"hostnames"`       // certificate principals, must be allowed by policy.hosts
	Timestamp     int64    `json:"timestamp"`
	Proof         string   `json:"proof"` // base64(ssh wire Signature) by host key over HostSignMessage
}

type HostSignResponse struct {
	Certificate string    `json:"certificate"` // authorized_keys format (ecdsa-sha2-nistp256-cert-v01@openssh.com)
	Serial      uint64    `json:"serial,string"`
	Hostnames   []string  `json:"hostnames"` // normalized principals actually signed
	ValidUntil  time.Time `json:"valid_until"`
}

// ======== Servers, accounts and grants (see api/openapi.yaml) ========
// Server / account naming. A principal "<server>:<account>" is unambiguous
// because neither part may contain ':'.
var (
	ServerNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	AccountRe    = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
)

// PrincipalSeparator separates server name and account in a server principal.
// Legacy principals (from Keycloak groups) never contain it.
const PrincipalSeparator = ":"

// ServerPrincipal is the certificate principal granting login as account on
// server: "<server>:<account>". sshtrust-node lists it in the
// AuthorizedPrincipalsFile of account.
func ServerPrincipal(server, account string) string {
	return server + PrincipalSeparator + account
}

// Limits enforced by the CA (also documented in api/openapi.yaml).
const (
	MaxAccountsPerServer = 64
	MaxDescriptionLen    = 1000 // bytes
	MaxReasonLen         = 500  // bytes
	MaxQueryLen          = 100  // GET /v1/servers?q=
	DefaultSSHPort       = 22
)

// Server environments.
const (
	EnvDev     = "dev"
	EnvStaging = "staging"
	EnvProd    = "prod"
)

// Grant subject types.
const (
	SubjectUser  = "user"
	SubjectGroup = "group"
	// SubjectRole: Subject = Keycloak realm role name (access token claim
	// realm_access.roles), no ':' (reserved for "<client>:<role>"). Same
	// rules as group grants; roles Keycloak gives every user
	// (offline_access, uma_authorization, default-roles-*) are refused.
	SubjectRole = "role"
	// SubjectDevice: Subject = device ID (DeviceResponse.ID). The principal
	// goes only into certificates signed for that very device (proof of
	// possession of its key) while it is active and owned by the caller;
	// never to the owner's other devices.
	SubjectDevice = "device"
	// SubjectEveryone (0.10.0): every authenticated user; Subject must be
	// empty or "everyone" (stored and returned as "everyone"). Never applies
	// to sensitive principals: prod servers, the root account, and
	// policy.sensitive patterns are refused (400) at creation and ignored
	// when certificates are issued.
	SubjectEveryone = "everyone"
)

// Grant target types (0.10.0). A grant targets one server (default), every
// member of a server group, or every server carrying a tag; group and tag
// grants are evaluated when a certificate is requested.
const (
	TargetServer      = "server"
	TargetServerGroup = "server_group"
	TargetTag         = "tag"
)

// Server groups and tags (0.10.0).
var (
	ServerGroupNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	TagRe             = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

const (
	MaxTagsPerServer = 16
	// MaxServerIDsPerRequest caps server_ids of server group requests.
	MaxServerIDsPerRequest = 500
)

// ---- user: GET /v1/servers ----

// MyServer is a server the caller may log into, with only the accounts the
// caller is currently granted.
type MyServer struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Hostname    string `json:"hostname"`
	Address     string `json:"address"` // connect here (IP or DNS name); "" = connect to hostname. Never a principal
	Port        int    `json:"port"`
	Env         string `json:"env"`
	Description string `json:"description"`
	// Tags are the server's sorted tags. Older CAs may omit this field.
	Tags     []string    `json:"tags"`
	Accounts []MyAccount `json:"accounts"`
}

type MyAccount struct {
	Account   string `json:"account"`
	Principal string `json:"principal"` // "<server>:<account>"
	// Via is the grant source: its subject — "user" (granted to the caller
	// by username), "device" (granted to the device given as ?device_id=),
	// "group:<group>", "role:<realm role>" or (0.10.0) "everyone" — then,
	// for a grant targeting a server group or tag instead of this server,
	// "@server-group:<name>" or "@tag:<tag>" (e.g. "group:dev@tag:web").
	// With several grants: subject order "user", "device", "group:…",
	// "role:…", "everyone"; then the server itself before server groups
	// before tags; then lexical order.
	Via string `json:"via"`
	// ExpiresAt is the latest expiry over all matching grants; absent = no expiry.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Sensitive: the principal needs step-up MFA (acr) and gets a short TTL.
	Sensitive bool `json:"sensitive"`
	// HardwareKeyRequired: never issued to software-key devices.
	HardwareKeyRequired bool `json:"hardware_key_required"`
}

// ---- admin: servers ----

// ServerRequest is the body of POST /v1/admin/servers and
// PUT /v1/admin/servers/{id}. PUT replaces every field; Name cannot change.
type ServerRequest struct {
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Address     string   `json:"address,omitempty"` // optional connect address (IP or DNS name, no port); "" = use hostname
	Port        int      `json:"port,omitempty"`    // 0 = 22
	Env         string   `json:"env"`
	Description string   `json:"description,omitempty"`
	Accounts    []string `json:"accounts"`
	NodeClient  string   `json:"node_client,omitempty"`
	// ProvisionNodeClient (POST only): the CA creates Keycloak client
	// NodeClient for the node and returns its secret once in
	// ServerCreateResponse.NodeClientSecret. Requires the feature to be
	// enabled (FeaturesResponse.NodeClientProvisioning), NodeClient set and
	// not trusted by an unpinned policy.hosts rule. PUT rejects true: PUT
	// never creates a client (it may delete the old managed one, see
	// ServerUpdateResponse).
	ProvisionNodeClient bool `json:"provision_node_client,omitempty"`
}

type ServerResponse struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Hostname    string   `json:"hostname"`
	Address     string   `json:"address"` // "" = connect to hostname
	Port        int      `json:"port"`
	Env         string   `json:"env"`
	Description string   `json:"description"`
	Accounts    []string `json:"accounts"`
	NodeClient  string   `json:"node_client"`
	// NodeClientPinned: the CA recorded the sub of node_client's service
	// account (it created the client itself), so node endpoints accept only
	// tokens with that sub. false for clients attached by hand.
	NodeClientPinned bool `json:"node_client_pinned"`
	// Tags (0.10.0): the server's tags, sorted (set with
	// PUT /v1/admin/servers/{id}/tags). ServerGroupIDs: IDs of the server
	// groups it belongs to, sorted.
	Tags           []string  `json:"tags"`
	ServerGroupIDs []string  `json:"server_group_ids"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// ServerCreateResponse is the body of POST /v1/admin/servers (201): the
// server plus, only when provision_node_client was true, the secret of the
// Keycloak client just created. The CA never stores, logs or returns the
// secret again; the response carries Cache-Control: no-store.
type ServerCreateResponse struct {
	ServerResponse
	NodeClientSecret string `json:"node_client_secret,omitempty"`
}

// ServerDeleteResponse is the body of DELETE /v1/admin/servers/{id}.
// NodeClientRemoved reports whether the CA deleted the Keycloak client it had
// provisioned for this server (only clients marked with this server's ID are
// ever deleted; failures do not undo the server deletion); NodeClientNote
// explains the outcome when the server had a node_client.
type ServerDeleteResponse struct {
	RevokedCerts int64 `json:"revoked_certs"`
	// RevokedHostCerts (0.13.0): live host certificates put on the Host CA's
	// KRL (GET /v1/krl/host) because they name the server's hostname or came
	// from its node client.
	RevokedHostCerts  int64  `json:"revoked_host_certs"`
	NodeClientRemoved bool   `json:"node_client_removed"`
	NodeClientNote    string `json:"node_client_note,omitempty"`
}

// FeaturesResponse is GET /v1/admin/features: optional CA features enabled
// by configuration, so the admin portal can show or hide their controls.
type FeaturesResponse struct {
	// NodeClientProvisioning: keycloak.admin_api is on, so
	// POST /v1/admin/servers accepts provision_node_client=true (the CA
	// creates the client with the admin's own token: the admin needs
	// realm-management/manage-clients in Keycloak).
	NodeClientProvisioning bool `json:"node_client_provisioning"`
	// PublicURL: the configured public_url of the CA, i.e. the origin that
	// serves /install.sh (no trailing '/'). Empty when node install is
	// disabled. The portal builds the node install command from it rather
	// than from its own browser-facing CA URL.
	PublicURL string `json:"public_url,omitempty"`
	// InstallSessions: POST /v1/admin/servers/{id}/install-sessions is
	// usable (keycloak.admin_api on and public_url configured).
	InstallSessions bool `json:"install_sessions"`
	// UserDirectory: keycloak.admin_api is on (same flag as
	// NodeClientProvisioning), so GET /v1/admin/directory/users works and
	// POST /v1/admin/grants refuses user grants to usernames that do not
	// exist or are disabled in Keycloak (admin needs realm-management/
	// view-users).
	UserDirectory bool `json:"user_directory"`
	// ReauthMaxAgeSeconds: admin_reauth_max_age. Dangerous admin operations
	// (see ErrCodeReauthRequired) need a login (auth_time) at most this old;
	// the portal asks Keycloak for a fresh login (max_age / prompt=login)
	// before them.
	ReauthMaxAgeSeconds int `json:"reauth_max_age_seconds"`
	// AdminAttestation: policy.admin_attestation is on, so
	// POST /v1/admin/devices/{id}/attest works (and existing admin
	// attestations count). false: POST answers 403 and admin attestations
	// are ignored by policy; DELETE still works.
	AdminAttestation bool `json:"admin_attestation"`
	// HostAllow: the EFFECTIVE policy.host_allow (0.8.0: the CA config's
	// patterns, then those added through /v1/admin/host-allow), the hostname
	// patterns within which the node of a server (node_client) may obtain a
	// host certificate for that server's hostname (POST /v1/hosts/sign).
	// Empty = that path is off. While non-empty, POST/PUT /v1/admin/servers
	// refuse (400) a server with a node_client whose hostname is outside it.
	HostAllow []string `json:"host_allow"`
	// WorkloadAccess (0.18.0; CA older than 0.18.0 does not send it => false):
	// workload.enabled. false: /v1/workload/* and /v1/admin/workloads* answer
	// 404 workload_disabled and the portal hides the Workloads pages.
	WorkloadAccess bool `json:"workload_access"`
	// WorkloadSensitiveApprovals: workload.sensitive_approvals (>= 1), the
	// approvals a sensitive access entry needs; 0 when WorkloadAccess is false.
	WorkloadSensitiveApprovals int `json:"workload_sensitive_approvals"`
}

// ---- admin: host_allow (0.8.0) ----

// HostAllowMaxAdminPatterns caps the patterns administrators may add through
// POST /v1/admin/host-allow (the CA config's patterns do not count).
const HostAllowMaxAdminPatterns = 200

// Sources of a host_allow pattern (HostAllowEntry.Source).
const (
	HostAllowSourceConfig = "config" // policy.host_allow of the CA config: read-only here
	HostAllowSourceAdmin  = "admin"  // added through POST /v1/admin/host-allow
)

// HostAllowRequest is the body of POST /v1/admin/host-allow. The CA
// lowercases the pattern and strips spaces and a trailing dot.
type HostAllowRequest struct {
	Pattern string `json:"pattern"`
}

// HostAllowServer is a server with a node_client, as listed by the
// host_allow endpoints.
type HostAllowServer struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Hostname string `json:"hostname"`
}

// HostAllowEntry is one pattern of the effective host_allow list.
type HostAllowEntry struct {
	Pattern string `json:"pattern"`
	Source  string `json:"source"` // HostAllowSource*
	// CreatedBy / CreatedByUsername / CreatedAt: source admin only (Keycloak
	// sub and preferred_username of the administrator who added it).
	CreatedBy         string     `json:"created_by,omitempty"`
	CreatedByUsername string     `json:"created_by_username,omitempty"`
	CreatedAt         *time.Time `json:"created_at,omitempty"`
	// Warning: permitted but broad pattern (a glob with fewer than three
	// literal labels); Vietnamese, for display.
	Warning string `json:"warning,omitempty"`
	// Servers: number of servers with a node_client whose hostname matches
	// this pattern.
	Servers int `json:"servers"`
	// AffectedIfRemoved: those servers that match no other pattern of the
	// effective list, i.e. whose node could no longer obtain NEW host
	// certificates if this pattern were removed (always empty for source
	// config, which cannot be removed here).
	AffectedIfRemoved []HostAllowServer `json:"affected_if_removed"`
}

// Values of the platform query parameter of GET /v1/client-config (API 0.12.0).
// Absent = PlatformDesktop. Any other value is a 400.
const (
	// PlatformDesktop: the sshtrust CLI and the macOS app (loopback redirect).
	PlatformDesktop = "desktop"
	// PlatformIOS: the iOS app (redirect sshtrust://callback, its own
	// Keycloak client unless keycloak.ios_client_id is empty).
	PlatformIOS = "ios"
)

// ClientConfigResponse is GET /v1/client-config (API 0.11.0): public,
// unauthenticated, no secrets. It lets a client configured with only the CA
// URL find the OIDC login parameters and the known_hosts pattern.
type ClientConfigResponse struct {
	// Issuer: keycloak.issuer of the CA (OIDC discovery base for login).
	Issuer string `json:"issuer"`
	// ClientID: the public PKCE client of the asking platform:
	// keycloak.client_id for ?platform=desktop (default), keycloak.ios_client_id
	// for ?platform=ios (falls back to keycloak.client_id when unset).
	ClientID string `json:"client_id"`
	// HostPattern: the effective policy.host_allow patterns (config, then
	// admin, see HostAllowResponse) joined with ",", for the
	// `@cert-authority <pattern>` line of known_hosts. Omitted when the
	// effective list is empty (never "*"), or expose_host_pattern is false:
	// the CLI then uses "*"; the iOS app refuses "*" and cannot verify host
	// keys by host certificate. Not platform dependent.
	HostPattern string `json:"host_pattern,omitempty"`
	// RequiredACR (API 0.15.0): the acr value the CA demands in the token for
	// sensitive principals (policy.required_acr). A client sends it as
	// acr_values on login so Keycloak steps up MFA. Omitted when
	// policy.required_acr is policy.ACRNone ("none") or empty. Not platform
	// dependent.
	RequiredACR string `json:"required_acr,omitempty"`
}

// HostAllowResponse is GET /v1/admin/host-allow: config patterns first (in
// config order), then admin patterns sorted by pattern.
type HostAllowResponse struct {
	Patterns []HostAllowEntry `json:"patterns"`
	// AdminPatterns / MaxAdminPatterns: admin patterns stored and the cap
	// (HostAllowMaxAdminPatterns).
	AdminPatterns    int `json:"admin_patterns"`
	MaxAdminPatterns int `json:"max_admin_patterns"`
}

// HostAllowDeleteResponse is the 200 body of DELETE /v1/admin/host-allow.
// AffectedServers: servers with a node_client whose hostname no longer
// matches the effective list: their nodes cannot obtain NEW host
// certificates; certificates already issued stay valid until they expire.
type HostAllowDeleteResponse struct {
	Pattern         string            `json:"pattern"`
	AffectedServers []HostAllowServer `json:"affected_servers"`
}

// NodeClientSecretResponse is the 200 body of
// POST /v1/admin/servers/{id}/node-client/rotate-secret
// (Cache-Control: no-store): the NEW secret of the server's node client,
// returned this once only (never stored, logged or audited). The old secret
// stopped working; unused install sessions of the server were cancelled
// (CancelledInstallSessions) since they carried the old secret.
type NodeClientSecretResponse struct {
	NodeClient               string `json:"node_client"`
	NodeClientSecret         string `json:"node_client_secret"`
	CancelledInstallSessions int64  `json:"cancelled_install_sessions"`
	// RevokedHostCerts (0.13.0): live host certificates requested by this
	// node client, put on the Host CA's KRL (the old secret may have leaked).
	RevokedHostCerts int64 `json:"revoked_host_certs"`
	// RotatedSecretPurgeFailed (0.13.3): true when deleting the "rotated
	// secret" (realm client policy secret-rotation) failed with an error other
	// than 404/405: the old secret may stay valid in Keycloak for its grace
	// period, so the admin must remove it by hand (Keycloak: client >
	// Credentials) or rotate again. Omitted when the purge succeeded or
	// Keycloak answered 404/405 (audited as rotated_secret_purge_skipped).
	RotatedSecretPurgeFailed bool `json:"rotated_secret_purge_failed,omitempty"`
}

// Install session limits (POST /v1/admin/servers/{id}/install-sessions).
const (
	InstallSessionDefaultTTL = 900  // seconds
	InstallSessionMinTTL     = 60   // seconds
	InstallSessionMaxTTL     = 3600 // seconds
)

// InstallSessionRequest is the optional body of
// POST /v1/admin/servers/{id}/install-sessions. TTLSeconds 0 (or no body) =
// InstallSessionDefaultTTL; otherwise it must be within
// [InstallSessionMinTTL, InstallSessionMaxTTL].
type InstallSessionRequest struct {
	TTLSeconds int `json:"ttl_seconds,omitempty"`
}

// InstallSessionResponse is the 201 body of
// POST /v1/admin/servers/{id}/install-sessions (Cache-Control: no-store).
// InstallURL = <public_url>/i/<token>; Command = curl -fsSL <InstallURL> |
// sudo bash. The token is in no other response, log or audit record. The URL
// works once, until ExpiresAt. The node client's CURRENT secret is read
// (not rotated) when the session is created and kept in the session row
// encrypted with a key derived from the token only; the running node is not
// affected.
type InstallSessionResponse struct {
	Command    string    `json:"command"`
	InstallURL string    `json:"install_url"`
	ExpiresAt  time.Time `json:"expires_at"`
	TTLSeconds int       `json:"ttl_seconds"`
}

// RevocationResponse is returned by mutations that may revoke certificates
// (DELETE grant, DELETE server group member).
type RevocationResponse struct {
	RevokedCerts int64 `json:"revoked_certs"`
}

// ---- admin: server groups and tags (0.10.0) ----

// ServerRef identifies a server in group and tag listings.
type ServerRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Env  string `json:"env"`
}

// ServerGroupRequest is the body of POST /v1/admin/server-groups and
// PUT /v1/admin/server-groups/{id}. ServerIDs: POST only (initial members;
// PUT rejects it — use the members endpoints).
type ServerGroupRequest struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	ServerIDs   []string `json:"server_ids,omitempty"`
}

type ServerGroupResponse struct {
	ID          string      `json:"id"`
	Name        string      `json:"name"`
	Description string      `json:"description"`
	Servers     []ServerRef `json:"servers"` // members, sorted by name
	Grants      int64       `json:"grants"`  // grants targeting the group
	CreatedBy   string      `json:"created_by"`
	CreatedAt   time.Time   `json:"created_at"`
	UpdatedAt   time.Time   `json:"updated_at"`
}

// ServerGroupMembersRequest is the body of
// POST /v1/admin/server-groups/{id}/members.
type ServerGroupMembersRequest struct {
	ServerIDs []string `json:"server_ids"`
}

// ServerGroupMembersResponse is the 200 body of
// POST /v1/admin/server-groups/{id}/members: the group after the change and
// the server IDs actually added (already-members are skipped).
type ServerGroupMembersResponse struct {
	Group ServerGroupResponse `json:"group"`
	Added []string            `json:"added"`
}

// ServerGroupDeleteResponse is the 200 body of
// DELETE /v1/admin/server-groups/{id}.
type ServerGroupDeleteResponse struct {
	DeletedGrants int   `json:"deleted_grants"`
	RevokedCerts  int64 `json:"revoked_certs"`
}

// ServerTagsRequest is the body of PUT /v1/admin/servers/{id}/tags: the
// complete new tag set (each TagRe, at most MaxTagsPerServer, duplicates
// ignored; [] removes every tag).
type ServerTagsRequest struct {
	Tags []string `json:"tags"`
}

type ServerTagsResponse struct {
	Server       ServerResponse `json:"server"`
	Added        []string       `json:"added"`
	Removed      []string       `json:"removed"`
	RevokedCerts int64          `json:"revoked_certs"`
}

// TagSummary is one tag in use, as listed by GET /v1/admin/tags.
type TagSummary struct {
	Tag     string      `json:"tag"`
	Servers []ServerRef `json:"servers"` // sorted by name
	Grants  int64       `json:"grants"`  // grants targeting the tag
}

// ServerUpdateResponse is the body of PUT /v1/admin/servers/{id}. When the
// update changes or clears node_client and node client provisioning is on,
// the CA deletes the old Keycloak client if (and only if) SSHTrust created it
// for this server; OldNodeClientRemoved/OldNodeClientNote report the outcome
// (note absent when nothing was attempted).
type ServerUpdateResponse struct {
	Server          ServerResponse `json:"server"`
	RemovedAccounts []string       `json:"removed_accounts"`
	RevokedCerts    int64          `json:"revoked_certs"`
	// RevokedHostCerts (0.13.0): live host certificates put on the Host CA's
	// KRL because the hostname or node_client changed (see ServerDeleteResponse).
	RevokedHostCerts     int64  `json:"revoked_host_certs"`
	OldNodeClientRemoved bool   `json:"old_node_client_removed"`
	OldNodeClientNote    string `json:"old_node_client_note,omitempty"`
}

// ---- admin: grants ----

type GrantRequest struct {
	// TargetType (0.10.0): "server" (default when empty) | "server_group" |
	// "tag". Exactly the matching field below is set: ServerID,
	// ServerGroupID or Tag.
	TargetType    string     `json:"target_type,omitempty"`
	ServerID      string     `json:"server_id,omitempty"`
	ServerGroupID string     `json:"server_group_id,omitempty"`
	Tag           string     `json:"tag,omitempty"`
	Account       string     `json:"account"`
	SubjectType   string     `json:"subject_type"` // "user" | "group" | "role" | "device" | "everyone"
	Subject       string     `json:"subject"`      // preferred_username, group name (under policy.group_prefix), realm role, device ID, or ""/"everyone"
	ExpiresAt     *time.Time `json:"expires_at,omitempty"`
	Reason        string     `json:"reason,omitempty"`
}

type GrantResponse struct {
	ID string `json:"id"`
	// TargetType (0.10.0): "server" | "server_group" | "tag". ServerID,
	// Server and Principal are empty for group/tag grants (the principal is
	// "<server>:<account>" of each covered server that has the account).
	TargetType string `json:"target_type"`
	ServerID   string `json:"server_id"`
	Server     string `json:"server"` // server name
	// ServerGroupID / ServerGroup (name): target_type server_group only.
	ServerGroupID string `json:"server_group_id,omitempty"`
	ServerGroup   string `json:"server_group,omitempty"`
	// Tag: target_type tag only.
	Tag         string     `json:"tag,omitempty"`
	Account     string     `json:"account"`
	Principal   string     `json:"principal"`
	SubjectType string     `json:"subject_type"`
	Subject     string     `json:"subject"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	Expired     bool       `json:"expired"`
	Reason      string     `json:"reason"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	// Display fields of device grants (absent for user/group grants, and
	// when the device record is missing): the device's owner
	// (preferred_username at enrollment), name and current status.
	DeviceOwner  string `json:"device_owner,omitempty"`
	DeviceName   string `json:"device_name,omitempty"`
	DeviceStatus string `json:"device_status,omitempty"`
}

// Pagination of GET /v1/admin/grants (?limit=&cursor=). Without limit the
// whole list is returned (as before pagination existed).
const (
	GrantsMaxLimit = 500
	// HeaderNextCursor: opaque cursor of the next page; absent on the last
	// page and when limit is absent.
	HeaderNextCursor = "X-Next-Cursor"
	// HeaderTotalCount: number of grants matching the filters (all pages).
	HeaderTotalCount = "X-Total-Count"
)

// ---- admin: users ----

// Limits of GET /v1/admin/directory/users.
const (
	DirectoryMinQueryLen  = 2  // bytes, after trimming spaces
	DirectoryMaxQueryLen  = 64 // bytes
	DirectoryDefaultLimit = 10
	DirectoryMaxLimit     = 20
)

// DirectoryUser is an enabled Keycloak user returned by
// GET /v1/admin/directory/users. Username is the Keycloak username, equal to
// preferred_username in tokens and to GrantRequest.Subject of a user grant.
type DirectoryUser struct {
	Username    string `json:"username"`
	DisplayName string `json:"display_name,omitempty"` // "first last"
	Email       string `json:"email,omitempty"`
}

// UserSummary is a "known" user: someone who enrolled at least one device.
type UserSummary struct {
	Username      string    `json:"username"`
	Sub           string    `json:"sub"`
	Devices       int       `json:"devices"`
	ActiveDevices int       `json:"active_devices"`
	LastSeenAt    time.Time `json:"last_seen_at"`
}

// UserAccessResponse is GET /v1/admin/users/{username}/access. Grants lists
// grants to the username itself and grants to devices enrolled under that
// username (via "device"): group and realm role membership lives in
// Keycloak and is unknown to the CA until the user presents a token.
// LiveCerts shows what the user can actually use right now (including
// group- and role-derived principals).
type UserAccessResponse struct {
	Username  string       `json:"username"`
	Subs      []string     `json:"subs"`
	Grants    []UserGrant  `json:"grants"`
	LiveCerts []CertRecord `json:"live_certs"`
}

type UserGrant struct {
	GrantID             string     `json:"grant_id"`
	ServerID            string     `json:"server_id"`
	Server              string     `json:"server"`
	Hostname            string     `json:"hostname"`
	Port                int        `json:"port"`
	Env                 string     `json:"env"`
	Account             string     `json:"account"`
	Principal           string     `json:"principal"`
	Via                 string     `json:"via"`                 // "user" or "device" (grant to DeviceID), plus "@server-group:<name>" / "@tag:<tag>" for group/tag grants
	DeviceID            string     `json:"device_id,omitempty"` // device grants only
	ExpiresAt           *time.Time `json:"expires_at,omitempty"`
	Expired             bool       `json:"expired"`
	Sensitive           bool       `json:"sensitive"`
	HardwareKeyRequired bool       `json:"hardware_key_required"`
}

type CertRecord struct {
	Serial     uint64    `json:"serial,string"`
	KeyID      string    `json:"key_id"`
	DeviceID   string    `json:"device_id"`
	Principals []string  `json:"principals"`
	ValidAfter time.Time `json:"valid_after"`
	ValidUntil time.Time `json:"valid_until"`
	Revoked    bool      `json:"revoked"` // on the KRL
	// Filled by GET /v1/admin/certs only.
	User       string     `json:"user,omitempty"` // username part of KeyID
	OwnerSub   string     `json:"owner_sub,omitempty"`
	RemoteAddr string     `json:"remote_addr,omitempty"`
	CreatedAt  *time.Time `json:"created_at,omitempty"`
}

// ---- node: GET /v1/node/principals ----

type NodePrincipalsResponse struct {
	Servers []NodeServer `json:"servers"`
}

// NodeServer: Accounts maps each login account to the principals sshd must
// accept for it (AuthorizedPrincipalsFile content, one per line).
type NodeServer struct {
	Name string `json:"name"`
	// Hostname: the server's hostname in the registry (normalised). With
	// policy.host_allow it is exactly the name the node may request in
	// POST /v1/hosts/sign, so the node can default to it.
	Hostname string              `json:"hostname"`
	Accounts map[string][]string `json:"accounts"`
}

// ======== Audit (see api/openapi.yaml) ========

// Audit actions. Node-reported events use ActionSSHLogin/ActionSSHLoginFailed.
const (
	ActionDeviceEnroll  = "device.enroll"
	ActionDeviceApprove = "device.approve"
	ActionDeviceRevoke  = "device.revoke"
	// ActionDeviceAttest / ActionDeviceUnattest: an administrator marked a
	// device as hardware-backed (docs/vi/dev/keys.md 3.1) or withdrew it. Denials
	// are recorded too (result denied, detail.reason).
	ActionDeviceAttest   = "device.attest"
	ActionDeviceUnattest = "device.unattest"
	// ActionDeviceAttestRevokedPolicy: at startup with
	// policy.admin_attestation off, the CA revoked every live cert of
	// admin-attested devices (one summary event, source "ca", no actor;
	// detail devices, revoked_certs). Not written when nothing was live.
	ActionDeviceAttestRevokedPolicy = "device.attest_revoked_policy"
	ActionCertIssue                 = "cert.issue"
	ActionCertDeny                  = "cert.deny"
	ActionHostCertIssue             = "host_cert.issue"
	ActionHostCertDeny              = "host_cert.deny"
	ActionServerCreate              = "server.create"
	ActionServerUpdate              = "server.update"
	ActionServerDelete              = "server.delete"
	ActionGrantCreate               = "grant.create"
	ActionGrantDelete               = "grant.delete"
	ActionUserRevoke                = "user.revoke"
	ActionSSHLogin                  = "ssh.login"
	ActionSSHLoginFailed            = "ssh.login_failed"

	// ActionDeviceDelete: an administrator hard-deleted a device
	// (DELETE /v1/admin/devices/{id}, docs/vi/dev/keys.md 3.2) after revoking its
	// live certs. Denials are recorded too (result denied, detail.reason).
	ActionDeviceDelete = "device.delete"

	// Install sessions: create (admin) and consume (GET /i/{token}, public).
	ActionInstallSessionCreate  = "install_session.create"
	ActionInstallSessionConsume = "install_session.consume"
	// ActionNodeClientRotateSecret: admin regenerated the secret of a node
	// client created by SSHTrust
	// (POST /v1/admin/servers/{id}/node-client/rotate-secret). Never carries
	// the secret.
	ActionNodeClientRotateSecret = "node_client.rotate_secret"
	// ActionHostAllowAdd / ActionHostAllowRemove: an administrator added or
	// removed a host_allow pattern (/v1/admin/host-allow, 0.8.0; target_type
	// host_allow, target_id = pattern). Successful events are stored in the
	// change's own transaction; denials are recorded too (result denied,
	// detail.reason).
	ActionHostAllowAdd    = "host_allow.add"
	ActionHostAllowRemove = "host_allow.remove"
	// Server groups and tags (0.10.0): target_type "server_group" (target_id
	// = group ID) or "server" (ActionServerTags, target_id = server ID).
	ActionServerGroupCreate       = "server_group.create"
	ActionServerGroupUpdate       = "server_group.update"
	ActionServerGroupDelete       = "server_group.delete"
	ActionServerGroupAddMembers   = "server_group.add_members"
	ActionServerGroupRemoveMember = "server_group.remove_member"
	ActionServerTags              = "server.tags"
)

// Workload audit actions (0.18.0). target_type "workload" (target_id =
// workload ID), "workload_access" (target_id = entry ID) or "exec_profile"
// (target_id = "<name>@<version>"). cert.issue / cert.deny of a workload carry
// detail.via = "workload".
const (
	ActionWorkloadEnroll        = "workload.enroll"
	ActionWorkloadCreate        = "workload.create"
	ActionWorkloadUpdate        = "workload.update"
	ActionWorkloadSuspend       = "workload.suspend"
	ActionWorkloadResume        = "workload.resume"
	ActionWorkloadDelete        = "workload.delete"
	ActionWorkloadRevokeCerts   = "workload.revoke_certs"
	ActionWorkloadAccessCreate  = "workload.access.create"
	ActionWorkloadAccessApprove = "workload.access.approve"
	ActionWorkloadAccessReject  = "workload.access.reject"
	ActionWorkloadAccessRevoke  = "workload.access.revoke"
	ActionWorkloadAccessExpire  = "workload.access.expire"
	ActionExecProfileCreate     = "exec_profile.create"
)

// Audit limits.
const (
	AuditDefaultLimit  = 50
	AuditMaxLimit      = 500
	AuditCSVMaxRows    = 10000
	NodeEventsMaxBatch = 200
	// NodeEventMaxFuture: node events dated further in the future are rejected.
	NodeEventMaxFuture = 5 * time.Minute
)

// AuditEvent is one audit record. Source "ca" = generated by the CA;
// "node:<client-id>" = reported by that sshtrust-node (a claim, never used
// for authorization; see Verified).
type AuditEvent struct {
	ID            int64          `json:"id"`
	At            time.Time      `json:"at"`
	Source        string         `json:"source"`
	Action        string         `json:"action"`
	Result        string         `json:"result"` // ok | denied | error
	ActorSub      string         `json:"actor_sub"`
	ActorUsername string         `json:"actor_username"`
	TargetType    string         `json:"target_type"` // device | cert | host_cert | server | grant | user | login
	TargetID      string         `json:"target_id"`
	User          string         `json:"user"`     // affected user (preferred_username)
	UserSub       string         `json:"user_sub"` // affected user's sub when known for sure
	Server        string         `json:"server"`
	Account       string         `json:"account"`
	DeviceID      string         `json:"device_id"`
	Serial        *uint64        `json:"serial,string,omitempty"`
	RemoteAddr    string         `json:"remote_addr"`
	Verified      *bool          `json:"verified,omitempty"` // node events only
	Detail        map[string]any `json:"detail"`
}

// AuditPage is GET /v1/admin/audit and GET /v1/audit/me. NextCursor is
// absent on the last page; pass it back as ?cursor= for the next page.
type AuditPage struct {
	Events     []AuditEvent `json:"events"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// NodeEventsRequest is POST /v1/node/events.
type NodeEventsRequest struct {
	Events []NodeEvent `json:"events"`
}

// NodeEvent is an sshd login observed by sshtrust-node.
type NodeEvent struct {
	At   time.Time `json:"at"`
	Kind string    `json:"kind"` // "login" | "login_failed"
	// Server: name of the server; required only when the node serves
	// several servers, and must be one of them.
	Server        string `json:"server,omitempty"`
	Account       string `json:"account"`          // login account attempted
	RemoteAddr    string `json:"remote_addr"`      // client IP
	KeyID         string `json:"key_id,omitempty"` // cert KeyID "<username>@<device-id>"
	Serial        string `json:"serial,omitempty"` // cert serial, decimal uint64
	CAFingerprint string `json:"ca_fingerprint,omitempty"`
}

type NodeEventsResponse struct {
	Accepted   int                 `json:"accepted"`
	Duplicates int                 `json:"duplicates"` // already recorded (idempotent resend)
	Dropped    int                 `json:"dropped"`    // older than audit retention
	Rejected   []NodeEventRejected `json:"rejected"`
}

type NodeEventRejected struct {
	Index int    `json:"index"`
	Error string `json:"error"`
}

// CertPage is GET /v1/admin/certs.
type CertPage struct {
	Certs      []CertRecord `json:"certs"`
	NextCursor string       `json:"next_cursor,omitempty"`
}

// ErrorResponse is the body of every JSON error. Code is a stable
// machine-readable reason (ErrCode*); Error is the Vietnamese diagnostic
// message retained for compatibility with older clients. Params contains
// untrusted values for a client-side translation selected by Code.
type ErrorResponse struct {
	Error  string            `json:"error"`
	Code   string            `json:"code,omitempty"`
	Params map[string]string `json:"params,omitempty"`
	// MaxAgeSeconds: with Code = ErrCodeReauthRequired, the maximum age of
	// the admin's login (admin_reauth_max_age) the operation accepts.
	MaxAgeSeconds int `json:"max_age_seconds,omitempty"`
	// Elevated: with Code = ErrCodeReauthRequired, the operation needs a
	// token of the elevated admin client (keycloak.admin_elevated_client),
	// obtained through a fresh login; the regular portal token never works.
	Elevated bool `json:"elevated,omitempty"`
}

// Error codes (ErrorResponse.Code).
const (
	// ErrCodeReauthRequired (HTTP 401, header WWW-Authenticate: Bearer
	// error="insufficient_user_authentication", max_age="<s>"): a dangerous
	// admin operation needs a login at most MaxAgeSeconds old (auth_time).
	// The portal re-authenticates the admin (OIDC max_age / prompt=login)
	// and retries. Dangerous operations: POST /v1/admin/servers with
	// provision_node_client=true; PUT /v1/admin/servers/{id} changing
	// node_client; DELETE /v1/admin/servers/{id};
	// POST /v1/admin/servers/{id}/install-sessions; POST /v1/admin/grants;
	// POST /v1/admin/servers/{id}/node-client/rotate-secret;
	// POST /v1/admin/devices/{id}/approve; PUT /v1/admin/servers/{id}
	// changing env; POST /v1/admin/devices/{id}/attest;
	// DELETE /v1/admin/devices/{id}; POST and DELETE /v1/admin/host-allow;
	// and, while the effective host_allow is non-empty, POST
	// /v1/admin/servers attaching an existing node_client and PUT
	// /v1/admin/servers/{id} moving the hostname of a server with a node.
	// With keycloak.admin_elevated_client set they also need
	// a token of that client (Elevated = true when that is what is missing).
	ErrCodeReauthRequired = "reauth_required"
	// ErrCodeAuthTimeMissing (HTTP 403): the admin's token has no auth_time
	// claim, so no login can satisfy ErrCodeReauthRequired; Keycloak must be
	// configured to put auth_time in access tokens (client scope "basic").
	ErrCodeAuthTimeMissing = "auth_time_missing"
	// ErrCodeKeycloakForbidden (HTTP 403): Keycloak refused the Admin API
	// call made with the admin's token: the admin's account lacks
	// realm-management/manage-clients (node clients) or view-users (user
	// directory).
	ErrCodeKeycloakForbidden = "keycloak_forbidden"
	// ErrCodePortalTokenOverprivileged (HTTP 403): the regular admin portal
	// token (azp = keycloak.admin_portal_client) carries
	// realm-management/manage-clients. Keycloak is misconfigured: that role
	// must only be in tokens of keycloak.admin_elevated_client. Every admin
	// request with such a token is refused until Keycloak is fixed.
	ErrCodePortalTokenOverprivileged = "portal_token_overprivileged"
	// ErrCodeDeviceNotFound: no such device. HTTP 400 on POST
	// /v1/admin/grants with subject_type=device; HTTP 404 on the device
	// endpoints (revoke, approve, attest, delete). Params (grants):
	// device_id.
	ErrCodeDeviceNotFound = "device_not_found"
	// ErrCodeDeviceRevoked (HTTP 409): POST /v1/admin/grants with
	// subject_type=device names a revoked device.
	ErrCodeDeviceRevoked = "device_revoked"
	// Refusals of POST/DELETE /v1/admin/devices/{id}/attest (docs/vi/dev/keys.md
	// 3.1); nothing changed.
	// ErrCodeAdminAttestationDisabled (HTTP 403): policy.admin_attestation
	// is off (POST only).
	ErrCodeAdminAttestationDisabled = "admin_attestation_disabled"
	// ErrCodeSelfAttest (HTTP 403): the device belongs to the calling
	// administrator (separation of duties).
	ErrCodeSelfAttest = "self_attest"
	// ErrCodeDeviceNotActive: the device is pending or revoked. HTTP 409 on
	// the attest endpoints; HTTP 403 on POST /v1/ssh/sign, where Params has
	// status (pending | revoked).
	ErrCodeDeviceNotActive = "device_not_active"
	// ErrCodeSoftwareKey (HTTP 409): the device declares key_protection
	// software.
	ErrCodeSoftwareKey = "software_key"
	// ErrCodePlatformAttested (HTTP 409): the device already has platform
	// attestation, which an admin attestation never overrides.
	ErrCodePlatformAttested = "platform_attested"
	// ErrCodeNotAdminAttested (HTTP 409): DELETE on a device without an
	// admin attestation.
	ErrCodeNotAdminAttested = "not_admin_attested"
	// ErrCodeSelfDelete (HTTP 403): DELETE /v1/admin/devices/{id} on a
	// device of the calling administrator (separation of duties); nothing
	// changed.
	ErrCodeSelfDelete = "self_delete"
	// ErrCodeDeviceDeleted (HTTP 409): POST /v1/devices with the key of a
	// device an administrator deleted; the key is retired for good and the
	// owner must enroll with a new key.
	ErrCodeDeviceDeleted = "device_deleted"
	// Refusals of /v1/admin/host-allow (0.8.0); nothing changed.
	// ErrCodeHostAllowExists (HTTP 409): POST of a pattern already in the
	// effective list (added by an administrator, or in the CA config).
	ErrCodeHostAllowExists = "host_allow_exists"
	// ErrCodeHostAllowLimit (HTTP 409): POST while HostAllowMaxAdminPatterns
	// admin patterns exist.
	ErrCodeHostAllowLimit = "host_allow_limit"
	// ErrCodeConfigManaged (HTTP 409): DELETE of a pattern of the CA config
	// (policy.host_allow in YAML); only the config file can remove it.
	ErrCodeConfigManaged = "config_managed"

	// Codes added in API 0.17.0. Each names one reason a client can
	// translate; Params (when listed) are stable keys with untrusted string
	// values. Clients must keep falling back to ErrorResponse.Error (and to
	// the generic status codes) for codes they do not know.
	//
	// Authentication and admin access.

	// ErrCodeTokenMissing (HTTP 401): no bearer token in the request.
	ErrCodeTokenMissing = "token_missing"
	// ErrCodeTokenInvalid (HTTP 401): the token was rejected (expired, wrong
	// audience, bad signature...). The reason is only logged by the CA.
	ErrCodeTokenInvalid = "token_invalid"
	// ErrCodeAuthRateLimited (HTTP 429): too many failed authentications
	// from this address. Params: retry_after_seconds.
	ErrCodeAuthRateLimited = "auth_rate_limited"
	// ErrCodeOriginNotAllowed (HTTP 403): CORS preflight from an origin not
	// in the CA's cors_origins.
	ErrCodeOriginNotAllowed = "origin_not_allowed"
	// ErrCodeAdminOnly (HTTP 403): the caller is not in the admin group.
	ErrCodeAdminOnly = "admin_only"
	// ErrCodeAdminPortalNotConfigured (HTTP 403): the CA has no
	// keycloak.admin_portal_client, so every admin function is refused.
	ErrCodeAdminPortalNotConfigured = "admin_portal_not_configured"
	// ErrCodeAdminPortalOnly (HTTP 403): the token was issued to another
	// client than the admin portal's. Params: client.
	ErrCodeAdminPortalOnly = "admin_portal_only"
	// ErrCodeServiceAccountToken (HTTP 403): a service-account (node) token
	// used on a user or admin endpoint.
	ErrCodeServiceAccountToken = "service_account_token"

	// Refusals of POST /v1/ssh/sign (HTTP 403), mapped from internal/policy.

	// ErrCodeNoPrincipals: no principal can go into the certificate (the
	// user has none, none requested is allowed, or a software key was asked
	// for a hardware-only principal). Params: hardware_backed ("true" |
	// "false": whether the CA treats the key as hardware-backed).
	ErrCodeNoPrincipals = "no_principals"
	// ErrCodeDeviceNotOwned: the device belongs to another user (also HTTP
	// 403 on DELETE/revoke of a device that is not the caller's).
	ErrCodeDeviceNotOwned = "device_not_owned"
	// ErrCodeAttestationRequired: policy.require_attestation=enforce and the
	// device has no platform attestation.
	ErrCodeAttestationRequired = "attestation_required"
	// ErrCodeStepUpRequired: a requested principal is sensitive and the
	// token has no step-up MFA (acr).
	ErrCodeStepUpRequired = "step_up_required"
	// ErrCodeKeyTypeNotAllowed: the key is not a plain
	// ecdsa-sha2-nistp256 public key. Params (host certificates): field.
	ErrCodeKeyTypeNotAllowed = "key_type_not_allowed"
	// ErrCodeUnknownDevice (HTTP 403): the device_id of /v1/ssh/sign is not
	// enrolled.
	ErrCodeUnknownDevice = "unknown_device"
	// ErrCodeProofInvalid: the proof-of-possession is malformed or its
	// signature does not verify (HTTP 400 on enroll, 403 on sign and
	// hosts/sign).
	ErrCodeProofInvalid = "proof_invalid"
	// ErrCodeProofClockSkew: the proof timestamp is outside MaxClockSkew of
	// the CA's clock. Params: max_skew_seconds.
	ErrCodeProofClockSkew = "proof_clock_skew"
	// ErrCodeAccessChanged (HTTP 409): access changed while the certificate
	// was being issued; nothing was returned, ask again.
	ErrCodeAccessChanged = "access_changed"
	// ErrCodeTooManyPrincipals (HTTP 400): more requested principals than
	// allowed per request. Params: max.
	ErrCodeTooManyPrincipals = "too_many_principals"
	// ErrCodePrincipalInvalid (HTTP 400): a requested principal is empty,
	// too long or has forbidden characters. Params: max_len.
	ErrCodePrincipalInvalid = "principal_invalid"

	// Enrollment (POST /v1/devices) and devices.

	// ErrCodeInvalidPublicKey (HTTP 400): the public key is not exactly one
	// ecdsa-sha2-nistp256 key in authorized_keys format. Params: field
	// (device_public_key | ssh_public_key | host_public_key).
	ErrCodeInvalidPublicKey = "invalid_public_key"
	// ErrCodeUnknownPlatform (HTTP 400): platform is not a known value.
	ErrCodeUnknownPlatform = "unknown_platform"
	// ErrCodeInvalidKeyProtection (HTTP 400): key_protection is not a known
	// value.
	ErrCodeInvalidKeyProtection = "invalid_key_protection"
	// ErrCodeAttestationFailed (HTTP 403): the attestation did not verify
	// and policy.require_attestation=enforce.
	ErrCodeAttestationFailed = "attestation_failed"
	// ErrCodeDeviceExists (HTTP 409): this key is already enrolled.
	ErrCodeDeviceExists = "device_exists"
	// ErrCodeTooManyPendingDevices (HTTP 409): the owner already has the
	// maximum of pending devices. Params: max.
	ErrCodeTooManyPendingDevices = "too_many_pending_devices"
	// ErrCodeDeviceNotPending (HTTP 409): approve of a device that is not
	// pending. Params: status (pending | active | revoked).
	ErrCodeDeviceNotPending = "device_not_pending"

	// Host certificates (POST /v1/hosts/sign, node endpoints), mapped from
	// internal/policy; HTTP 403 unless noted.

	ErrCodeNotNodeIdentity = "not_node_identity"
	// ErrCodeNodeSubjectMismatch: the token's sub is not the node's pinned
	// service account.
	ErrCodeNodeSubjectMismatch = "node_subject_mismatch"
	// ErrCodeNodeUnknown: the token's client is in neither policy.hosts nor
	// a server's node_client.
	ErrCodeNodeUnknown = "node_unknown"
	ErrCodeNoHostnames = "no_hostnames"
	// ErrCodeTooManyHostnames: params max.
	ErrCodeTooManyHostnames = "too_many_hostnames"
	ErrCodeHostnameInvalid  = "hostname_invalid"
	// ErrCodeHostnameNotAllowed: a requested hostname is outside what the
	// node may certify.
	ErrCodeHostnameNotAllowed = "hostname_not_allowed"
	// ErrCodeNodeTokenRotated: the node token predates the last secret
	// rotation of its client.
	ErrCodeNodeTokenRotated = "node_token_rotated"
	// ErrCodeHostAllowOff: policy.host_allow is empty, so servers' nodes
	// cannot obtain host certificates.
	ErrCodeHostAllowOff = "host_allow_off"
	// ErrCodeServerHostnameInvalid, ErrCodeServerHostnameNotAllowed,
	// ErrCodeServerHostnameShared: the hostname of the node's registry
	// server is invalid, outside host_allow, or shared with another node.
	ErrCodeServerHostnameInvalid    = "server_hostname_invalid"
	ErrCodeServerHostnameNotAllowed = "server_hostname_not_allowed"
	ErrCodeServerHostnameShared     = "server_hostname_shared"
	// ErrCodeNodeClientHostRule: node_client equals the client of a
	// policy.hosts rule that does not pin a subject (HTTP 400/409 on
	// provisioning, rotation and install sessions).
	ErrCodeNodeClientHostRule = "node_client_host_rule"
	// ErrCodeServerChanged (HTTP 409): the server changed (deleted, hostname
	// or node_client edited) during the operation; retry.
	ErrCodeServerChanged = "server_changed"
	// ErrCodeNodeNotAssigned: the node's client is not the node_client of
	// any server (POST /v1/node/events).
	ErrCodeNodeNotAssigned = "node_not_assigned"
	// ErrCodeTooManyEvents (HTTP 400): batch too large. Params: max.
	ErrCodeTooManyEvents = "too_many_events"
	// ErrCodeHostCAMissing (HTTP 404): the CA has no Host CA (GET
	// /v1/krl/host).
	ErrCodeHostCAMissing = "host_ca_missing"

	// Servers, accounts, groups and grants (admin).

	ErrCodeServerNotFound = "server_not_found"
	// ErrCodeServerExists (HTTP 409): params name.
	ErrCodeServerExists = "server_exists"
	// ErrCodeNodeClientInUse (HTTP 409): another server already uses this
	// node_client. Params: node_client.
	ErrCodeNodeClientInUse = "node_client_in_use"
	// ErrCodeServerRenameForbidden (HTTP 400): name cannot change.
	ErrCodeServerRenameForbidden = "server_rename_forbidden"
	// ErrCodeProvisionOnCreateOnly (HTTP 400): provision_node_client on PUT.
	ErrCodeProvisionOnCreateOnly = "provision_on_create_only"
	// ErrCodeNodeClientRequired (HTTP 400): provision_node_client without
	// node_client.
	ErrCodeNodeClientRequired = "node_client_required"
	// ErrCodeHostnameInUse (HTTP 409): another server has this hostname and
	// one of them has a node_client. Params: hostname, server.
	ErrCodeHostnameInUse = "hostname_in_use"
	// ErrCodeTooManyAccounts (HTTP 400): params max.
	ErrCodeTooManyAccounts = "too_many_accounts"
	// ErrCodeAccountNotOnServer (HTTP 400): grant for an account the server
	// does not list. Params: server, account.
	ErrCodeAccountNotOnServer = "account_not_on_server"
	// ErrCodeEveryoneSensitive (HTTP 400): an "everyone" grant on a
	// sensitive principal (prod, root, policy.sensitive). Params: account,
	// server (when known).
	ErrCodeEveryoneSensitive = "everyone_sensitive"
	ErrCodeGrantExists       = "grant_exists"
	ErrCodeGrantNotFound     = "grant_not_found"
	// ErrCodeGrantTargetGone (HTTP 404): the server, account or server group
	// was deleted while the grant was created.
	ErrCodeGrantTargetGone     = "grant_target_gone"
	ErrCodeServerGroupNotFound = "server_group_not_found"
	// ErrCodeServerGroupExists (HTTP 409): params name.
	ErrCodeServerGroupExists = "server_group_exists"
	// ErrCodeServerGroupMemberNotFound (HTTP 404): the server is not in the
	// group (or the group does not exist).
	ErrCodeServerGroupMemberNotFound = "server_group_member_not_found"
	// ErrCodeHostAllowNotFound (HTTP 404): DELETE of a pattern that is in
	// neither the admin list nor the CA config. Params: pattern.
	ErrCodeHostAllowNotFound = "host_allow_not_found"

	// Audit and queries.

	// ErrCodeAuditActionNotAllowed (HTTP 400): action not available in the
	// personal audit. Params: action.
	ErrCodeAuditActionNotAllowed = "audit_action_not_allowed"
	// ErrCodeUnsupportedParameter (HTTP 400): unknown query parameter.
	// Params: parameter.
	ErrCodeUnsupportedParameter = "unsupported_parameter"

	// Keycloak admin API, node clients and install sessions (admin).

	// ErrCodeKeycloakAdminAPIDisabled: keycloak.admin_api is off (HTTP 409;
	// HTTP 400 when provision_node_client was requested).
	ErrCodeKeycloakAdminAPIDisabled = "keycloak_admin_api_disabled"
	// ErrCodeKeycloakUserNotFound, ErrCodeKeycloakUserDisabled (HTTP 400):
	// params username.
	ErrCodeKeycloakUserNotFound = "keycloak_user_not_found"
	ErrCodeKeycloakUserDisabled = "keycloak_user_disabled"
	// ErrCodeKeycloakUnavailable (HTTP 502): a Keycloak lookup failed; the
	// operation did not happen.
	ErrCodeKeycloakUnavailable = "keycloak_unavailable"
	// ErrCodeKeycloakTokenRejected (HTTP 502): Keycloak did not accept the
	// admin's token.
	ErrCodeKeycloakTokenRejected = "keycloak_token_rejected"
	// ErrCodeKeycloakClientExists (HTTP 409): provisioning found a client
	// with that ID. Params: node_client, server, orphaned, rollback_failed.
	ErrCodeKeycloakClientExists = "keycloak_client_exists"
	// ErrCodeNodeClientCreateFailed (HTTP 502): provisioning failed. Params:
	// node_client, server, orphaned ("true" when a client may be left on
	// Keycloak), rollback_failed ("true" when the server row could not be
	// removed).
	ErrCodeNodeClientCreateFailed = "node_client_create_failed"
	// ErrCodeNodeClientRotateFailed (HTTP 502): rotating the secret failed;
	// it may or may not have changed. Params: node_client.
	ErrCodeNodeClientRotateFailed = "node_client_rotate_failed"
	// ErrCodeNodeClientNotManaged (HTTP 409): the Keycloak client does not
	// exist or was not created by SSHTrust for this server. Params:
	// node_client.
	ErrCodeNodeClientNotManaged = "node_client_not_managed"
	// ErrCodeNodeClientMissing (HTTP 409): the server has no node_client.
	// Params: server.
	ErrCodeNodeClientMissing = "node_client_missing"
	// ErrCodePublicURLMissing (HTTP 409): the CA has no public_url.
	ErrCodePublicURLMissing = "public_url_missing"
	// ErrCodeInstallNotScriptSafe (HTTP 409): the server name or node_client
	// cannot be embedded safely in the install script.
	ErrCodeInstallNotScriptSafe = "install_not_script_safe"
	// ErrCodeInstallSecretUnsafe (HTTP 409): the Keycloak client secret
	// cannot be embedded safely in the install script.
	ErrCodeInstallSecretUnsafe = "install_secret_unsafe"
	// ErrCodeInstallTemplateInvalid (HTTP 500): CA misconfiguration, the
	// install script template has no place for the node data.
	ErrCodeInstallTemplateInvalid = "install_template_invalid"

	// Workload access (API 0.18.0, docs/vi/dev/plans/agent-clients.md). Messages
	// shown to people are Vietnamese; clients translate by code. None of these
	// is ever sent by a human endpoint.
	// ErrCodeWorkloadDisabled (HTTP 404): workload.enabled is false.
	ErrCodeWorkloadDisabled = "workload_disabled"
	// ErrCodeWorkloadNotFound (HTTP 404): no such workload.
	ErrCodeWorkloadNotFound = "workload_not_found"
	// ErrCodeWorkloadExists (HTTP 409): the workload name is taken.
	ErrCodeWorkloadExists = "workload_exists"
	// ErrCodeWorkloadNotActive (HTTP 403): the workload is pending, suspended
	// or rejected, or its review is overdue (review_due). Params: status.
	ErrCodeWorkloadNotActive = "workload_not_active"
	// ErrCodeWorkloadIdentityMismatch (HTTP 403): the token's issuer, sub or a
	// pinned claim differs from the workload's registered identity.
	ErrCodeWorkloadIdentityMismatch = "workload_identity_mismatch"
	// ErrCodeWorkloadTokenTooOld (HTTP 401): the token's iat is older than
	// workload.max_token_age (or missing / in the future).
	ErrCodeWorkloadTokenTooOld = "workload_token_too_old"
	// ErrCodeWorkloadIssuerUnavailable (HTTP 503): the token issuer could not
	// be reached for discovery; retry later.
	ErrCodeWorkloadIssuerUnavailable = "workload_issuer_unavailable"
	// ErrCodeWorkloadClaimRequired (HTTP 403): a claim the issuer requires
	// (require_claims) is missing or different, e.g. a repository of another
	// organisation. Params: claim.
	ErrCodeWorkloadClaimRequired = "workload_claim_required"
	// ErrCodeWorkloadSubjectForbidden (HTTP 403): the sub is not allowed for
	// the issuer kind (GitHub pull_request subjects).
	ErrCodeWorkloadSubjectForbidden = "workload_subject_forbidden"
	// ErrCodeWorkloadClientReserved (HTTP 403): a keycloak-issuer workload
	// points at a Keycloak client that is a node, host, admin or user client.
	ErrCodeWorkloadClientReserved = "workload_client_reserved"
	// ErrCodeWorkloadTooManyPending (HTTP 429): workload.max_pending reached.
	ErrCodeWorkloadTooManyPending = "workload_too_many_pending"
	// ErrCodeAccessRequestInvalid (HTTP 400): an access request of a workload
	// (enroll) was refused for a reason that depends on the server inventory
	// (unknown server, group or profile, account missing, entry too weak for
	// what it covers). The reason is deliberately NOT given to the workload
	// (it would let a pending workload probe the inventory); the audit log
	// has it.
	ErrCodeAccessRequestInvalid = "access_request_invalid"
	// ErrCodeWorkloadAccessNotFound (HTTP 404): no such access entry (of that
	// workload).
	ErrCodeWorkloadAccessNotFound = "workload_access_not_found"
	// ErrCodeWorkloadAccessNotApproved (HTTP 403): the entry is not approved,
	// has expired, was changed after approval (approved_digest) or its
	// profile is gone. Params: status.
	ErrCodeWorkloadAccessNotApproved = "workload_access_not_approved"
	// ErrCodeWorkloadAccessTooWeak (HTTP 403): a sensitive entry lacks what
	// the policy demands (explicit server, fixed profile without a terminal
	// (pty), pinned workflow, short TTL).
	ErrCodeWorkloadAccessTooWeak = "workload_access_too_weak"
	// ErrCodeWorkloadServerNotCovered (HTTP 403): a requested server is not in
	// the entry's target, lacks the account, or is sensitive for a
	// non-sensitive entry (that principal is dropped; none remained). Params:
	// server.
	ErrCodeWorkloadServerNotCovered = "workload_server_not_covered"
	// ErrCodeWorkloadStatusConflict (HTTP 409): the workload or entry is not
	// in a status the operation applies to (already decided, rejected...).
	// Params: status.
	ErrCodeWorkloadStatusConflict = "workload_status_conflict"
	// ErrCodeExecProfileNotFound (HTTP 400 when referenced by a request, 404
	// on the profile endpoints).
	ErrCodeExecProfileNotFound = "exec_profile_not_found"
	// ErrCodeExecProfileInUse (HTTP 409): an access entry references the
	// profile version.
	ErrCodeExecProfileInUse = "exec_profile_in_use"
	// ErrCodeApprovalDigestMismatch (HTTP 409): the digest in an approval is
	// not that of the current content; reload and review it again.
	ErrCodeApprovalDigestMismatch = "approval_digest_mismatch"
	// ErrCodeApprovalAlreadyVoted (HTTP 409): this administrator already
	// approved this exact content.
	ErrCodeApprovalAlreadyVoted = "approval_already_voted"
	// ErrCodeApprovalNoteRequired (HTTP 400): a sensitive entry needs a note of
	// at least WorkloadApprovalNoteMin characters. Params: min.
	ErrCodeApprovalNoteRequired = "approval_note_required"
	// ErrCodeApprovalNarrowingRefused (HTTP 400): the requested narrowing
	// widens the entry (only narrowing is allowed at approval).
	ErrCodeApprovalNarrowingRefused = "approval_narrowing_refused"

	// Generic status codes cover legacy writeErr call sites while clients
	// migrate to more specific codes. They are deliberately stable and
	// map one-to-one to the HTTP status used by the response.
	ErrCodeBadRequest   = "bad_request"
	ErrCodeUnauthorized = "unauthorized"
	ErrCodeForbidden    = "forbidden"
	ErrCodeNotFound     = "not_found"
	ErrCodeConflict     = "conflict"
	// ErrCodeTooManyRequests (HTTP 429): per-endpoint rate limit. Params:
	// retry_after_seconds (also in the Retry-After header).
	ErrCodeTooManyRequests  = "too_many_requests"
	ErrCodeBadGateway       = "bad_gateway"
	ErrCodeInternal         = "internal"
	ErrCodeMethodNotAllowed = "method_not_allowed"
	// ErrCodePolicyDenied is deprecated: CA 0.16.0 sent it for every
	// "policy:" refusal; since 0.17.0 each refusal has its own code. Kept in
	// the enum so clients of 0.16.0 keep validating.
	ErrCodePolicyDenied = "policy_denied"
)

// ErrorCodes is the complete set of values accepted in ErrorResponse.Code.
// Keep this list in sync with api/openapi.yaml; clients use it to validate
// catalogs and translations.
var ErrorCodes = []string{
	ErrCodeReauthRequired, ErrCodeAuthTimeMissing, ErrCodeKeycloakForbidden,
	ErrCodePortalTokenOverprivileged, ErrCodeDeviceNotFound, ErrCodeDeviceRevoked,
	ErrCodeAdminAttestationDisabled, ErrCodeSelfAttest, ErrCodeDeviceNotActive,
	ErrCodeSoftwareKey, ErrCodePlatformAttested, ErrCodeNotAdminAttested,
	ErrCodeSelfDelete, ErrCodeDeviceDeleted, ErrCodeHostAllowExists,
	ErrCodeHostAllowLimit, ErrCodeConfigManaged, ErrCodeBadRequest,
	ErrCodeUnauthorized, ErrCodeForbidden, ErrCodeNotFound, ErrCodeConflict,
	ErrCodeTooManyRequests, ErrCodeBadGateway, ErrCodeInternal,
	ErrCodeMethodNotAllowed, ErrCodePolicyDenied,
	// 0.17.0
	ErrCodeTokenMissing, ErrCodeTokenInvalid, ErrCodeAuthRateLimited, ErrCodeOriginNotAllowed,
	ErrCodeAdminOnly, ErrCodeAdminPortalNotConfigured, ErrCodeAdminPortalOnly,
	ErrCodeServiceAccountToken, ErrCodeNoPrincipals, ErrCodeDeviceNotOwned,
	ErrCodeAttestationRequired, ErrCodeStepUpRequired, ErrCodeKeyTypeNotAllowed, ErrCodeUnknownDevice,
	ErrCodeProofInvalid, ErrCodeProofClockSkew, ErrCodeAccessChanged, ErrCodeTooManyPrincipals,
	ErrCodePrincipalInvalid, ErrCodeInvalidPublicKey, ErrCodeUnknownPlatform,
	ErrCodeInvalidKeyProtection, ErrCodeAttestationFailed, ErrCodeDeviceExists,
	ErrCodeTooManyPendingDevices, ErrCodeDeviceNotPending, ErrCodeNotNodeIdentity,
	ErrCodeNodeSubjectMismatch, ErrCodeNodeUnknown, ErrCodeNoHostnames, ErrCodeTooManyHostnames,
	ErrCodeHostnameInvalid, ErrCodeHostnameNotAllowed, ErrCodeNodeTokenRotated, ErrCodeHostAllowOff,
	ErrCodeServerHostnameInvalid, ErrCodeServerHostnameNotAllowed, ErrCodeServerHostnameShared,
	ErrCodeNodeClientHostRule, ErrCodeServerChanged, ErrCodeNodeNotAssigned, ErrCodeTooManyEvents,
	ErrCodeHostCAMissing, ErrCodeServerNotFound, ErrCodeServerExists, ErrCodeNodeClientInUse,
	ErrCodeServerRenameForbidden, ErrCodeProvisionOnCreateOnly, ErrCodeNodeClientRequired,
	ErrCodeHostnameInUse, ErrCodeTooManyAccounts, ErrCodeAccountNotOnServer, ErrCodeEveryoneSensitive,
	ErrCodeGrantExists, ErrCodeGrantNotFound, ErrCodeGrantTargetGone, ErrCodeServerGroupNotFound,
	ErrCodeServerGroupExists, ErrCodeServerGroupMemberNotFound, ErrCodeHostAllowNotFound,
	ErrCodeAuditActionNotAllowed, ErrCodeUnsupportedParameter, ErrCodeKeycloakAdminAPIDisabled,
	ErrCodeKeycloakUserNotFound, ErrCodeKeycloakUserDisabled, ErrCodeKeycloakUnavailable,
	ErrCodeKeycloakTokenRejected, ErrCodeKeycloakClientExists, ErrCodeNodeClientCreateFailed,
	ErrCodeNodeClientRotateFailed, ErrCodeNodeClientNotManaged, ErrCodeNodeClientMissing,
	ErrCodePublicURLMissing, ErrCodeInstallNotScriptSafe, ErrCodeInstallSecretUnsafe,
	ErrCodeInstallTemplateInvalid,
	// 0.18.0
	ErrCodeWorkloadDisabled, ErrCodeWorkloadNotFound, ErrCodeWorkloadExists, ErrCodeWorkloadNotActive,
	ErrCodeWorkloadIdentityMismatch, ErrCodeWorkloadTokenTooOld, ErrCodeWorkloadIssuerUnavailable,
	ErrCodeWorkloadClaimRequired, ErrCodeWorkloadSubjectForbidden, ErrCodeWorkloadClientReserved,
	ErrCodeWorkloadTooManyPending, ErrCodeWorkloadAccessNotFound, ErrCodeWorkloadAccessNotApproved,
	ErrCodeWorkloadAccessTooWeak, ErrCodeWorkloadServerNotCovered, ErrCodeWorkloadStatusConflict,
	ErrCodeExecProfileNotFound, ErrCodeExecProfileInUse, ErrCodeApprovalDigestMismatch,
	ErrCodeApprovalAlreadyVoted, ErrCodeApprovalNoteRequired, ErrCodeApprovalNarrowingRefused,
	// 0.18.1
	ErrCodeAccessRequestInvalid,
}

// ======== Workload access: runners and agents (API 0.18.0, see api/openapi.yaml) ========
//
// Trust zones (docs/vi/dev/plans/agent-clients.md section 1): the workload
// endpoints take a platform token and are the REQUEST zone (anything the
// workload says is untrusted data); the admin endpoints take human tokens only
// and are the DECISION zone; the CA decides with fixed rules. Nothing here
// carries a "sensitive" flag a caller can set: the CA computes it.

// Workload limits.
const (
	// WorkloadApprovalNoteMin is the minimum note (characters, after
	// trimming) for approving a sensitive access entry.
	WorkloadApprovalNoteMin = 10
	// WorkloadMaxRequests caps the access requests of one enroll call.
	WorkloadMaxRequests = 10
	// WorkloadTTLMinSeconds / WorkloadTTLMaxSeconds bound a requested TTL
	// (workload.max_ttl may lower the maximum).
	WorkloadTTLMinSeconds = 60
	WorkloadTTLMaxSeconds = 900
)

// Workload kinds, statuses and origins.
const (
	WorkloadKindCI    = "ci"
	WorkloadKindAgent = "agent"

	WorkloadStatusPending   = "pending"
	WorkloadStatusActive    = "active"
	WorkloadStatusSuspended = "suspended"
	WorkloadStatusRejected  = "rejected"

	WorkloadOriginSelf  = "self"
	WorkloadOriginAdmin = "admin"

	AccessStatusPending  = "pending"
	AccessStatusApproved = "approved"
	AccessStatusRejected = "rejected"
	AccessStatusRevoked  = "revoked"

	ApprovalDecisionApprove = "approve"
	ApprovalDecisionReject  = "reject"
)

// WorkloadNameRe is the format of workload, access entry and exec profile names.
var WorkloadNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,40}$`)

// WorkloadAccessRequest asks for one access entry (POST /v1/workload/enroll,
// POST /v1/admin/workloads/{id}/access). Exactly one target: Server (name),
// ServerGroup (name) or Tag. Every field is a claim of the requester, not a
// fact. There is deliberately no field for sensitivity or approval.
type WorkloadAccessRequest struct {
	Name        string `json:"name"`                   // entry name, WorkloadNameRe, unique per workload
	Server      string `json:"server,omitempty"`       // server name
	ServerGroup string `json:"server_group,omitempty"` // server group name
	Tag         string `json:"tag,omitempty"`
	Account     string `json:"account"`
	// Profile / ProfileVersion: the command profile; ProfileVersion 0 = the
	// newest version at request time (the entry pins the number). Empty
	// Profile = free shell (non-sensitive entries only; sensitive ones need a
	// profile and are refused otherwise when approved).
	Profile        string   `json:"profile,omitempty"`
	ProfileVersion int      `json:"profile_version,omitempty"`
	TTLSeconds     int      `json:"ttl_seconds,omitempty"` // default 300
	SourceCIDRs    []string `json:"source_cidrs,omitempty"`
	// ExpiresInSeconds asks for a time-limited (JIT) entry; the administrator
	// sets the real expires_at when approving.
	ExpiresInSeconds int    `json:"expires_in_seconds,omitempty"`
	Reason           string `json:"reason,omitempty"` // untrusted, max 500
}

// WorkloadEnrollRequest is the body of POST /v1/workload/enroll. Issuer,
// subject and claims come from the VERIFIED token, never from the body.
// Name, Description and Owner are claims of the workload.
type WorkloadEnrollRequest struct {
	Name        string                  `json:"name"`
	Kind        string                  `json:"kind"` // ci | agent
	Description string                  `json:"description,omitempty"`
	Owner       string                  `json:"owner,omitempty"` // claimed username
	Requests    []WorkloadAccessRequest `json:"requests,omitempty"`
}

// WorkloadCreateRequest is the body of POST /v1/admin/workloads (an
// administrator registers a workload in advance) and PUT
// /v1/admin/workloads/{id} (replaces the mutable fields; changing issuer,
// subject or claims puts the workload back to pending and revokes its certs).
type WorkloadCreateRequest struct {
	Name        string            `json:"name"`
	Kind        string            `json:"kind"`
	Description string            `json:"description,omitempty"`
	Owner       string            `json:"owner,omitempty"`
	Issuer      string            `json:"issuer"`           // issuer name in workload.issuers
	Subject     string            `json:"subject"`          // exact sub; no wildcards
	Claims      map[string]string `json:"claims,omitempty"` // pinned claims, exact string match
	SourceCIDRs []string          `json:"source_cidrs,omitempty"`
}

// WorkloadApprovalResponse is one administrator's decision on an entry.
type WorkloadApprovalResponse struct {
	AdminSub     string    `json:"admin_sub"`
	AdminName    string    `json:"admin_name"`
	Decision     string    `json:"decision"` // approve | reject
	Note         string    `json:"note,omitempty"`
	Digest       string    `json:"digest"` // content the administrator saw
	SelfApproved bool      `json:"self_approved"`
	CreatedAt    time.Time `json:"created_at"`
}

// WorkloadAccessResponse is one access entry. Reason is the requester's
// claim; everything else is the CA's record.
type WorkloadAccessResponse struct {
	ID             string      `json:"id"`
	Name           string      `json:"name"`
	TargetType     string      `json:"target_type"` // server | server_group | tag
	ServerID       string      `json:"server_id,omitempty"`
	ServerGroupID  string      `json:"server_group_id,omitempty"`
	Tag            string      `json:"tag,omitempty"`
	Servers        []ServerRef `json:"servers"` // servers the target covers now (that have the account)
	Account        string      `json:"account"`
	Profile        string      `json:"profile,omitempty"`
	ProfileVersion int         `json:"profile_version,omitempty"`
	TTLSeconds     int         `json:"ttl_seconds"`
	SourceCIDRs    []string    `json:"source_cidrs"`
	Sensitive      bool        `json:"sensitive"`
	// SensitiveReasons: why the CA computed Sensitive (prod server, root
	// account, policy.sensitive pattern).
	SensitiveReasons []string   `json:"sensitive_reasons,omitempty"`
	ExpiresAt        *time.Time `json:"expires_at,omitempty"`
	Reason           string     `json:"reason,omitempty"` // UNTRUSTED
	Status           string     `json:"status"`           // pending | approved | rejected | revoked
	// ApprovedDigest: digest of the content that was approved; "" until
	// approved. Digest: the digest of the current content, the value an
	// approval must send back (admin endpoints only).
	ApprovedDigest string `json:"approved_digest,omitempty"`
	Digest         string `json:"digest,omitempty"`
	// RequiredApprovals: approvals this entry needs (1, or
	// workload.sensitive_approvals when Sensitive).
	RequiredApprovals int    `json:"required_approvals"`
	RequestedBy       string `json:"requested_by"` // "workload" or an admin username
	// Warnings: CA-generated hints for the approving administrator (no source
	// CIDR on a sensitive entry, weak workflow pin, broad regex in the profile).
	Warnings  []string                   `json:"warnings,omitempty"`
	Approvals []WorkloadApprovalResponse `json:"approvals,omitempty"` // admin endpoints
	CreatedAt time.Time                  `json:"created_at"`
}

// WorkloadResponse is a workload. Verified by the CA: Issuer, Subject, Claims,
// SeenClaims. Claimed by the workload (untrusted, shown escaped): Name,
// Description, Owner and every entry's Reason.
type WorkloadResponse struct {
	ID          string                   `json:"id"`
	Name        string                   `json:"name"`
	Kind        string                   `json:"kind"`
	Description string                   `json:"description,omitempty"`
	Owner       string                   `json:"owner,omitempty"`
	Issuer      string                   `json:"issuer"`
	Subject     string                   `json:"subject"`
	Claims      map[string]string        `json:"claims"`
	SeenClaims  map[string]string        `json:"seen_claims"`
	SourceCIDRs []string                 `json:"source_cidrs"`
	Status      string                   `json:"status"` // pending | active | suspended | rejected
	Origin      string                   `json:"origin"` // self | admin
	CreatedBy   string                   `json:"created_by,omitempty"`
	ReviewDue   *time.Time               `json:"review_due,omitempty"`
	LastSeenAt  *time.Time               `json:"last_seen_at,omitempty"`
	CreatedAt   time.Time                `json:"created_at"`
	UpdatedAt   time.Time                `json:"updated_at"`
	Access      []WorkloadAccessResponse `json:"access"`
	// Admin detail only: other workloads with the same owner or subject, and
	// IP of the last enroll call.
	Related  []string `json:"related,omitempty"`
	EnrollIP string   `json:"enroll_ip,omitempty"`
	// PendingAccess: entries awaiting a decision (list view badge).
	PendingAccess int `json:"pending_access"`
}

// WorkloadSignRequest is the body of POST /v1/workload/ssh/sign. Access names
// one approved entry of the calling workload; Servers are server names the
// entry covers. Proof is the signature of the key being certified over
// WorkloadSignMessage.
type WorkloadSignRequest struct {
	Access       string   `json:"access"`
	Servers      []string `json:"servers"`
	SSHPublicKey string   `json:"ssh_public_key"` // ephemeral ecdsa-sha2-nistp256 key
	Timestamp    int64    `json:"timestamp"`
	Proof        string   `json:"proof"`
}

// WorkloadSignResponse is the 200 body of POST /v1/workload/ssh/sign. The
// certificate has principals "<server>:<account>", KeyID
// "wl-<workload>@<fp16>" (fp16 = first 16 hex chars of the SHA-256 of the key
// blob), critical options force-command ("/usr/local/bin/sshtrust-node exec
// <profile>@<version>", absent for a shell entry) and source-address (when
// CIDRs apply), and permit-pty only for pty profiles.
type WorkloadSignResponse struct {
	Certificate string    `json:"certificate"`
	Serial      uint64    `json:"serial,string"`
	Principals  []string  `json:"principals"`
	ValidUntil  time.Time `json:"valid_until"`
	UserCA      string    `json:"user_ca"`
	HostCA      string    `json:"host_ca,omitempty"`
}

// WorkloadNarrowing is what an administrator may change while approving:
// only narrower. Absent fields keep the entry's value.
type WorkloadNarrowing struct {
	TTLSeconds  *int       `json:"ttl_seconds,omitempty"`  // lower
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`   // earlier (or set when unset)
	SourceCIDRs []string   `json:"source_cidrs,omitempty"` // inside the current CIDRs (or any when none)
	Server      string     `json:"server,omitempty"`       // group/tag entry -> one covered server (name)
	// Profile / ProfileVersion: a free-shell entry may be narrowed to a profile.
	Profile        string `json:"profile,omitempty"`
	ProfileVersion int    `json:"profile_version,omitempty"`
}

// WorkloadApproveRequest is the body of
// POST /v1/admin/workloads/{id}/access/{aid}/approve. Digest is the Digest of
// the entry as the administrator saw it (before Narrow); a mismatch is 409
// approval_digest_mismatch. Note is required (WorkloadApprovalNoteMin
// characters) for sensitive entries.
type WorkloadApproveRequest struct {
	Digest string             `json:"digest"`
	Note   string             `json:"note,omitempty"`
	Narrow *WorkloadNarrowing `json:"narrow,omitempty"`
}

// WorkloadRejectRequest is the body of .../access/{aid}/reject.
type WorkloadRejectRequest struct {
	Note string `json:"note,omitempty"`
}

// WorkloadApproveResponse is the 200 body of approve and reject.
type WorkloadApproveResponse struct {
	Access WorkloadAccessResponse `json:"access"`
	// Votes / Required: approvals counted for the current content / needed.
	Votes    int  `json:"votes"`
	Required int  `json:"required"`
	Approved bool `json:"approved"` // this call approved the entry
	// WorkloadActivated: this approval activated a pending workload.
	WorkloadActivated bool `json:"workload_activated"`
	SelfApproved      bool `json:"self_approved"`
}

// WorkloadDeleteResponse is the 200 body of DELETE /v1/admin/workloads/{id}
// and of the entry DELETE: what the deletion revoked.
type WorkloadDeleteResponse struct {
	RevokedCerts int64 `json:"revoked_certs"`
}

// ExecParam constrains one parameter of an exec profile: exactly one of Enum
// or Regex (anchored by the node; the CA refuses invalid regexes).
type ExecParam struct {
	Enum  []string `json:"enum,omitempty"`
	Regex string   `json:"regex,omitempty"`
}

// ExecProfileRequest is the body of POST /v1/admin/exec-profiles/{name}/versions:
// a new immutable version (the CA assigns the number). Argv nil = interactive
// shell. Placeholders "{param}" in Argv are replaced by the validated
// parameters, one argv element each; the node never uses a shell.
type ExecProfileRequest struct {
	Description string               `json:"description,omitempty"`
	Argv        []string             `json:"argv"`
	Params      map[string]ExecParam `json:"params,omitempty"`
	PTY         bool                 `json:"pty,omitempty"`
	MaxRuntime  int                  `json:"max_runtime_seconds"` // 1..3600
}

// ExecProfileResponse is one profile version.
type ExecProfileResponse struct {
	Name        string               `json:"name"`
	Version     int                  `json:"version"`
	Description string               `json:"description,omitempty"`
	Argv        []string             `json:"argv"`
	Params      map[string]ExecParam `json:"params"`
	PTY         bool                 `json:"pty"`
	MaxRuntime  int                  `json:"max_runtime_seconds"`
	CreatedBy   string               `json:"created_by"`
	CreatedAt   time.Time            `json:"created_at"`
	// Warnings: hints such as an over-broad regex ('.*').
	Warnings []string `json:"warnings,omitempty"`
	// UsedBy: access entries (workload/entry names) pointing at this version.
	UsedBy []string `json:"used_by,omitempty"`
}

// NodeExecProfilesResponse is GET /v1/node/exec-profiles: the profile versions
// that approved entries target on the servers of the calling node.
type NodeExecProfilesResponse struct {
	Profiles []ExecProfileResponse `json:"profiles"`
}

// NodeBinaryPath is where the node installer (deploy/install-node.sh) and the
// systemd unit put sshtrust-node. The force-command uses it as an absolute
// path so sshd does not search the session PATH for the binary (W5-L-c).
const NodeBinaryPath = "/usr/local/bin/sshtrust-node"

// WorkloadForceCommand returns the force-command of a certificate for profile
// name at version: what sshd runs instead of the client's command.
func WorkloadForceCommand(profile string, version int) string {
	return NodeBinaryPath + " exec " + profile + "@" + strconv.Itoa(version)
}

// WorkloadKeyIDPrefix opens the KeyID of every workload certificate and is
// reserved: the CA refuses to sign for a user whose preferred_username starts
// with it.
const WorkloadKeyIDPrefix = "wl-"

// WorkloadKeyID is the KeyID of a workload certificate:
// "wl-<workload>@<fp16>" keeps the "<name>@<code>" shape sshd logs and the
// node's login verification rely on.
func WorkloadKeyID(workload string, pub ssh.PublicKey) string {
	return WorkloadKeyIDPrefix + workload + "@" + WorkloadKeyFP16(pub)
}

// WorkloadKeyFP16 is the first 16 hex characters of the SHA-256 of the key's
// wire form: issued_certs.device_id of a workload certificate.
func WorkloadKeyFP16(pub ssh.PublicKey) string {
	h := sha256.Sum256(pub.Marshal())
	return hex.EncodeToString(h[:8])
}

// MaxClockSkew bounds how old a proof timestamp may be.
const MaxClockSkew = 2 * time.Minute

func EnrollMessage(ts int64, devicePub ssh.PublicKey) []byte {
	return []byte("sshtrust-enroll-v1\n" + strconv.FormatInt(ts, 10) + "\n" +
		base64.StdEncoding.EncodeToString(devicePub.Marshal()))
}

func SignMessage(ts int64, deviceID string, sshPub ssh.PublicKey) []byte {
	return []byte("sshtrust-sign-v1\n" + strconv.FormatInt(ts, 10) + "\n" + deviceID + "\n" +
		base64.StdEncoding.EncodeToString(sshPub.Marshal()))
}

// WorkloadSignMessage is what the ephemeral key signs for
// POST /v1/workload/ssh/sign: the access entry name, the requested server
// names (sorted bytewise and joined by ',', so order never matters) and the
// SHA-256 fingerprint ("SHA256:...") of the key being certified. Changing the
// access or servers after signing, or using another key, breaks the proof.
func WorkloadSignMessage(ts int64, access string, servers []string, sshPub ssh.PublicKey) []byte {
	sorted := slices.Clone(servers)
	slices.Sort(sorted)
	return []byte("sshtrust-workload-sign-v1\n" + strconv.FormatInt(ts, 10) + "\n" + access + "\n" +
		strings.Join(sorted, ",") + "\n" + ssh.FingerprintSHA256(sshPub))
}

// HostSignMessage is what the host key signs for POST /v1/hosts/sign.
// Hostnames are joined exactly as sent in the request, in request order.
func HostSignMessage(ts int64, hostnames []string, hostPub ssh.PublicKey) []byte {
	return []byte("sshtrust-host-sign-v1\n" + strconv.FormatInt(ts, 10) + "\n" +
		strings.Join(hostnames, ",") + "\n" +
		base64.StdEncoding.EncodeToString(hostPub.Marshal()))
}

// Prove signs msg with the device key and returns the base64 proof.
func Prove(device ssh.Signer, msg []byte) (string, error) {
	sig, err := device.Sign(rand.Reader, msg)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), nil
}

// ErrProofClockSkew is returned by VerifyProof when the timestamp is outside
// MaxClockSkew of now (a client or CA clock problem, not a bad signature).
var ErrProofClockSkew = fmt.Errorf("proof timestamp outside ±%s", MaxClockSkew)

// VerifyProof checks freshness and the device signature.
func VerifyProof(devicePub ssh.PublicKey, msg []byte, ts int64, proof string, now time.Time) error {
	t := time.Unix(ts, 0)
	if d := now.Sub(t); d > MaxClockSkew || d < -MaxClockSkew {
		return ErrProofClockSkew
	}
	raw, err := base64.StdEncoding.DecodeString(proof)
	if err != nil {
		return errors.New("proof is not base64")
	}
	var sig ssh.Signature
	if err := ssh.Unmarshal(raw, &sig); err != nil {
		return errors.New("proof is not an SSH signature")
	}
	// ssh.Unmarshal puts unparsed trailing bytes in Rest; a proof must be
	// exactly one signature so it has a single canonical encoding.
	if len(sig.Rest) != 0 {
		return errors.New("proof has trailing bytes after the SSH signature")
	}
	return devicePub.Verify(msg, &sig)
}
