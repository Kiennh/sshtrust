package registry

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Env classifies a server; prod principals are sensitive (see internal/policy).
type Env string

const (
	EnvDev     Env = "dev"
	EnvStaging Env = "staging"
	EnvProd    Env = "prod"
)

// Server is a machine users may SSH into, with the login accounts that exist
// on it. The certificate principal for (server, account) is
// "<Name>:<account>" (api.ServerPrincipal); Name is therefore immutable.
type Server struct {
	ID          string // 32 lowercase hex chars
	Name        string // unique slug, ^[a-z0-9][a-z0-9.-]{0,62}$
	Hostname    string // DNS name or IP clients connect to
	Port        int
	Env         Env
	Description string
	Accounts    []string // login accounts on the server, sorted, unique
	NodeClient  string   // Keycloak client ID (azp) of the sshtrust-node serving it; may be ""
	// NodeClientSub: the `sub` of NodeClient's service-account user, pinned
	// when the CA itself created the client (PinNodeClientSub); "" for
	// clients attached by hand. Cleared whenever NodeClient changes.
	NodeClientSub string
	CreatedAt     time.Time
	UpdatedAt     time.Time
}

// HasAccount reports whether account is a login account of s.
func (s *Server) HasAccount(account string) bool { return slices.Contains(s.Accounts, account) }

type SubjectType string

const (
	SubjectUser  SubjectType = "user"  // Subject = Keycloak preferred_username
	SubjectGroup SubjectType = "group" // Subject = group name directly under policy.group_prefix
	// SubjectRole: Subject = Keycloak realm role name (claim
	// realm_access.roles); see ValidRoleName and ReservedRole.
	SubjectRole SubjectType = "role"
	// SubjectDevice: Subject = device ID (Device.ID). The principal goes only
	// into certificates requested from that very device (proven by the
	// proof-of-possession of /v1/ssh/sign), never to other devices of the
	// same owner.
	SubjectDevice SubjectType = "device"
)

// ValidSubjectType reports whether t is a known grant subject type (matches
// the CHECK constraint on grants.subject_type).
func ValidSubjectType(t SubjectType) bool {
	switch t {
	case SubjectUser, SubjectGroup, SubjectRole, SubjectDevice:
		return true
	}
	return false
}

// RoleNamePattern is the format of a grantable realm role name: at most 128
// characters, no space, '/' or ':' (':' stays free for "<client>:<role>"
// client roles).
const RoleNamePattern = `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`

var roleNameRe = regexp.MustCompile(RoleNamePattern)

// ValidRoleName reports whether name is a well-formed realm role name for a
// role grant (mirrored by the grants_role_subject_check constraint).
func ValidRoleName(name string) bool { return roleNameRe.MatchString(name) }

// ReservedRole reports whether name is a realm role Keycloak gives every user
// (offline_access, uma_authorization, default-roles-<realm>), compared
// case-insensitively. A grant to such a role would grant the whole realm, so
// role grants to them are refused and never match (mirrored by
// grants_role_subject_check).
func ReservedRole(name string) bool {
	n := strings.ToLower(name)
	return n == "offline_access" || n == "uma_authorization" || strings.HasPrefix(n, "default-roles-")
}

// AccessSubjects are the grant subjects of one caller, derived from a
// verified token (policy.Config.AccessSubjects) and, for DeviceID, a proof
// of possession.
type AccessSubjects struct {
	Username string   // type user; "" = none
	Groups   []string // type group: group names under policy.group_prefix
	Roles    []string // type role: grantable realm roles
	DeviceID string   // type device; "" = no device grants
}

// Grant lets Subject log into Account on ServerID. Unique per
// (ServerID, Account, SubjectType, Subject).
type Grant struct {
	ID          string
	ServerID    string
	Account     string
	SubjectType SubjectType
	Subject     string
	ExpiresAt   *time.Time // nil = no expiry
	Reason      string
	CreatedBy   string // admin preferred_username, or "seed"
	CreatedAt   time.Time
}

// ActiveAt reports whether the grant has not expired at now.
func (g *Grant) ActiveAt(now time.Time) bool { return g.ExpiresAt == nil || g.ExpiresAt.After(now) }

// Access pairs a grant with its server, as input to policy evaluation.
type Access struct {
	Grant  Grant
	Server Server
}

// GrantFilter selects grants; empty fields match everything.
type GrantFilter struct {
	ServerID    string
	SubjectType SubjectType
	Subject     string
	// After continues after this position of the (created_at, id) order
	// (keyset pagination); nil = from the start. Ignored by CountGrants.
	After *GrantCursor
	// Limit caps the number of grants returned; 0 = no limit. Ignored by
	// CountGrants.
	Limit int
}

// GrantCursor is a position in the (CreatedAt, ID) ascending order of grants.
type GrantCursor struct {
	CreatedAt time.Time
	ID        string
}

const grantCursorPrefix = "g1."

var grantIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)

// Encode returns the opaque cursor string: base64url (no padding) of
// "g1.<unix-nanoseconds>.<grant-id>".
func (c GrantCursor) Encode() string {
	return c.encodeRaw(grantCursorPrefix + strconv.FormatInt(c.CreatedAt.UnixNano(), 10) + "." + c.ID)
}

func (GrantCursor) encodeRaw(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }

// ParseGrantCursor accepts exactly the strings Encode produces (canonical
// form only) and returns ErrBadCursor for anything else.
func ParseGrantCursor(s string) (*GrantCursor, error) {
	if s == "" || len(s) > 96 {
		return nil, ErrBadCursor
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, ErrBadCursor
	}
	rest, ok := strings.CutPrefix(string(b), grantCursorPrefix)
	if !ok {
		return nil, ErrBadCursor
	}
	ns, id, ok := strings.Cut(rest, ".")
	if !ok || !grantIDRe.MatchString(id) {
		return nil, ErrBadCursor
	}
	n, err := strconv.ParseInt(ns, 10, 64)
	if err != nil || n < 0 {
		return nil, ErrBadCursor
	}
	c := &GrantCursor{CreatedAt: time.Unix(0, n).UTC(), ID: id}
	if c.Encode() != s { // rejects "+1", "01", other non-canonical spellings
		return nil, ErrBadCursor
	}
	return c, nil
}

// after reports whether g comes strictly after c in (CreatedAt, ID) order.
func (c *GrantCursor) after(g *Grant) bool {
	if !g.CreatedAt.Equal(c.CreatedAt) {
		return g.CreatedAt.After(c.CreatedAt)
	}
	return g.ID > c.ID
}

// ErrNodeClientInUse: another server already uses this node_client. Each
// sshtrust-node client serves exactly one server, so a node never merges
// principals of two servers into one account's principals file.
var ErrNodeClientInUse = errors.New("registry: node_client already assigned to another server")

// ErrInvalidGrant: subject_type/subject out of range (Postgres CHECK).
var ErrInvalidGrant = errors.New("registry: invalid grant")

// RevokePlan returns the accounts of before whose principals must be revoked
// when the server changes from before to after (policy.ServerRevokePlan).
type RevokePlan func(before, after *Server) []string

// ServerMutation reports the side effects of UpdateServer / DeleteServer.
type ServerMutation struct {
	RemovedAccounts []string // accounts no longer on the server
	RevokedAccounts []string // accounts whose principals were revoked
	DeletedGrants   []string // IDs of grants deleted by cascade
	RevokedCerts    int64    // live certs put on the KRL
}

// AccessStore holds servers, their login accounts and grants. Mutations
// that take access away delete and revoke atomically (one transaction /
// one lock): there is never a committed deletion whose live certificates
// are not yet on the KRL.
type AccessStore interface {
	// CreateServer fails with ErrExists if the name is taken and with
	// ErrNodeClientInUse if a non-empty NodeClient is taken.
	CreateServer(ctx context.Context, s *Server) error
	GetServer(ctx context.Context, id string) (*Server, error)
	ListServers(ctx context.Context) ([]*Server, error) // ordered by name
	// PinNodeClientSub records sub as NodeClientSub of server id, only if its
	// NodeClient is still nodeClient (non-empty); otherwise ErrNotFound.
	PinNodeClientSub(ctx context.Context, id, nodeClient, sub string) error
	// UpdateServer replaces every field except ID, Name, CreatedAt and
	// NodeClientSub (kept while NodeClient is unchanged, cleared otherwise;
	// s.NodeClientSub is ignored).
	// Grants on removed accounts are deleted, and live certs carrying the
	// principals of plan(before, after) accounts (plus removed ones) are
	// revoked at now, in the same transaction. ErrNodeClientInUse as above.
	UpdateServer(ctx context.Context, s *Server, now time.Time, plan RevokePlan) (*ServerMutation, error)
	// DeleteServer deletes the server and its grants and revokes live certs
	// carrying any of its principals, atomically.
	DeleteServer(ctx context.Context, id string, now time.Time) (*Server, *ServerMutation, error)

	// CreateGrant fails with ErrExists on a duplicate (server, account,
	// subject_type, subject) and ErrNotFound if the server or account is gone.
	CreateGrant(ctx context.Context, g *Grant) error
	GetGrant(ctx context.Context, id string) (*Grant, error)
	// ListGrants returns grants matching f ordered by (created_at, id),
	// starting after f.After and at most f.Limit of them (0 = all).
	ListGrants(ctx context.Context, f GrantFilter) ([]*Grant, error)
	// CountGrants counts grants matching f's ServerID/SubjectType/Subject
	// (After and Limit ignored).
	CountGrants(ctx context.Context, f GrantFilter) (int64, error)
	// DeleteGrant deletes the grant and atomically revokes live certs
	// carrying its principal: only the subject's certs for a user grant,
	// only certs issued to that device for a device grant, everyone's for a
	// group or role grant (membership lives in Keycloak). Returns the grant, its
	// server name ("" if the server is gone) and the count.
	DeleteGrant(ctx context.Context, id string, now time.Time) (g *Grant, server string, revoked int64, err error)
	// AccessFor returns grants not expired at now whose subject is exactly
	// subj.Username (type user), one of subj.Groups (type group), one of
	// subj.Roles (type role) or subj.DeviceID (type device; "" = no device
	// grants), with their servers. The caller must have proven possession
	// of DeviceID's key.
	AccessFor(ctx context.Context, subj AccessSubjects, now time.Time) ([]Access, error)
	// AccessForRecheck is AccessFor serialised against DeleteGrant,
	// UpdateServer and DeleteServer of lockServers (PostgreSQL: shared
	// per-server advisory lock in the same transaction; Memory: the store
	// mutex). /v1/ssh/sign calls it after RecordCert so that a concurrent
	// mutation either is visible here or revokes the recorded cert.
	AccessForRecheck(ctx context.Context, subj AccessSubjects, now time.Time, lockServers []string) ([]Access, error)
}

// NewID returns a random 128-bit identifier as 32 lowercase hex chars.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b[:])
}

// serverPrincipal mirrors api.ServerPrincipal (registry cannot import api).
func serverPrincipal(server, account string) string { return server + ":" + account }

// revokeAccounts merges removed accounts into the plan's list, deduplicated.
func revokeAccounts(removed, planned []string) []string {
	out := slices.Clone(removed)
	for _, a := range planned {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	slices.Sort(out)
	return out
}

// revokeScope returns the (username, deviceID) restriction of the
// revocation triggered by deleting g: user grants touch only that user's
// certs, device grants only certs issued to that device, group and role
// grants everyone's.
func revokeScope(g *Grant) (username, deviceID string) {
	switch g.SubjectType {
	case SubjectUser:
		return g.Subject, ""
	case SubjectDevice:
		return "", g.Subject
	}
	return "", ""
}

// keyIDOwnedBy reports whether keyID is exactly "<username>@<deviceID>".
func keyIDOwnedBy(keyID, username, deviceID string) bool {
	return keyID == username+"@"+deviceID
}

// keptNodeClientSub is the NodeClientSub of cur after its node_client
// becomes nodeClient: a pin belongs to one client and never carries over.
func keptNodeClientSub(cur *Server, nodeClient string) string {
	if nodeClient != "" && nodeClient == cur.NodeClient {
		return cur.NodeClientSub
	}
	return ""
}

func cloneServer(s *Server) *Server {
	cp := *s
	cp.Accounts = slices.Clone(s.Accounts)
	return &cp
}

func cloneGrant(g *Grant) *Grant {
	cp := *g
	if g.ExpiresAt != nil {
		t := *g.ExpiresAt
		cp.ExpiresAt = &t
	}
	return &cp
}
