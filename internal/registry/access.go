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
	ID       string // 32 lowercase hex chars
	Name     string // unique slug, ^[a-z0-9][a-z0-9.-]{0,62}$
	Hostname string // DNS name or IP: host certificate principal (what host_allow checks)
	// Address: where clients connect (IP or DNS name, no port); "" = connect
	// to Hostname. Not a principal: changing it revokes no host certificate.
	Address     string
	Port        int
	Env         Env
	Description string
	Accounts    []string // login accounts on the server, sorted, unique
	NodeClient  string   // Keycloak client ID (azp) of the sshtrust-node serving it; may be ""
	// NodeClientSub: the `sub` of NodeClient's service-account user, pinned
	// when the CA itself created the client (PinNodeClientSub); "" for
	// clients attached by hand. Cleared whenever NodeClient changes.
	NodeClientSub string
	// NodeClientRotatedAt: when the secret of NodeClient was last rotated
	// (CA clock; zero = never), set only by RotateNodeClient. Tokens of the
	// client issued at or before it are refused on the node endpoints
	// (policy.NodeTokenPredatesRotation). Only moves forward while NodeClient
	// is unchanged; cleared whenever NodeClient changes (it is about one
	// client's secret, like NodeClientSub); CreateServer and UpdateServer
	// ignore the value they are given.
	NodeClientRotatedAt time.Time
	// Tags (sorted, unique; ValidTag) and GroupIDs (IDs of the server groups
	// it belongs to, sorted) are read-only here: CreateServer and UpdateServer
	// ignore them (SetServerTags, AddServerGroupMembers and
	// RemoveServerGroupMember change them).
	Tags      []string
	GroupIDs  []string
	CreatedAt time.Time
	UpdatedAt time.Time
}

// HasTag reports whether s carries tag.
func (s *Server) HasTag(tag string) bool { return tag != "" && slices.Contains(s.Tags, tag) }

// InGroup reports whether s is a member of server group id.
func (s *Server) InGroup(id string) bool { return id != "" && slices.Contains(s.GroupIDs, id) }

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
	// SubjectEveryone: every authenticated human user; Subject is always
	// EveryoneSubject. Never applies to sensitive principals (policy), and
	// never to the root account (also a CHECK constraint).
	SubjectEveryone SubjectType = "everyone"
)

// EveryoneSubject is the Subject of every SubjectEveryone grant.
const EveryoneSubject = "everyone"

// RootAccount mirrors policy.RootAccount (registry cannot import policy).
const rootAccount = "root"

// ValidSubjectType reports whether t is a known grant subject type (matches
// the CHECK constraint on grants.subject_type).
func ValidSubjectType(t SubjectType) bool {
	switch t {
	case SubjectUser, SubjectGroup, SubjectRole, SubjectDevice, SubjectEveryone:
		return true
	}
	return false
}

// TargetType is what a grant points at: one server, a server group, or a tag.
type TargetType string

const (
	TargetServer      TargetType = "server"       // Grant.ServerID
	TargetServerGroup TargetType = "server_group" // Grant.GroupID: every member server
	TargetTag         TargetType = "tag"          // Grant.Tag: every server carrying it
)

// ValidTargetType reports whether t is a known grant target type.
func ValidTargetType(t TargetType) bool {
	switch t {
	case TargetServer, TargetServerGroup, TargetTag:
		return true
	}
	return false
}

// TagPattern is the format of a server tag (mirrored by server_tags and
// grants_target_check).
const TagPattern = `^[a-z0-9][a-z0-9-]{0,31}$`

var tagRe = regexp.MustCompile(TagPattern)

// ValidTag reports whether tag is a well-formed server tag.
func ValidTag(tag string) bool { return tagRe.MatchString(tag) }

// MaxTagsPerServer caps the tags of one server (mirrored by api).
const MaxTagsPerServer = 16

// ServerGroupNamePattern is the format of a server group name (same as
// server names).
const ServerGroupNamePattern = `^[a-z0-9][a-z0-9.-]{0,62}$`

var groupNameRe = regexp.MustCompile(ServerGroupNamePattern)

// ValidServerGroupName reports whether name is a well-formed group name.
func ValidServerGroupName(name string) bool { return groupNameRe.MatchString(name) }

var accountRe = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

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
	// Everyone: type everyone (the caller is an authenticated human user).
	Everyone bool
}

// Grant lets Subject log into Account on its target: ServerID (TargetServer,
// also when TargetType is ""), every member of server group GroupID
// (TargetServerGroup) or every server tagged Tag (TargetTag) that has Account.
// Unique per (target, Account, SubjectType, Subject).
type Grant struct {
	ID          string
	TargetType  TargetType // "" = TargetServer
	ServerID    string     // TargetServer only
	GroupID     string     // TargetServerGroup only
	Tag         string     // TargetTag only
	Account     string
	SubjectType SubjectType
	Subject     string
	ExpiresAt   *time.Time // nil = no expiry
	Reason      string
	CreatedBy   string // admin preferred_username, or "seed"
	CreatedAt   time.Time
	// GroupName: name of server group GroupID, filled by reads (ignored by
	// CreateGrant); "" if unknown.
	GroupName string
}

// Target returns the target type, TargetServer for "".
func (g *Grant) Target() TargetType {
	if g.TargetType == "" {
		return TargetServer
	}
	return g.TargetType
}

// ActiveAt reports whether the grant has not expired at now.
func (g *Grant) ActiveAt(now time.Time) bool { return g.ExpiresAt == nil || g.ExpiresAt.After(now) }

// Covers reports whether s is within the grant's target (ignoring the
// account): the server itself, a member of the group, or a server carrying
// the tag.
func (g *Grant) Covers(s *Server) bool {
	switch g.Target() {
	case TargetServer:
		return g.ServerID != "" && g.ServerID == s.ID
	case TargetServerGroup:
		return s.InGroup(g.GroupID)
	case TargetTag:
		return ValidTag(g.Tag) && s.HasTag(g.Tag)
	}
	return false
}

// Access pairs a grant with one server it covers, as input to policy
// evaluation. A group or tag grant yields one Access per covered server.
type Access struct {
	Grant  Grant
	Server Server
}

// GrantFilter selects grants; empty fields match everything.
type GrantFilter struct {
	ServerID    string
	TargetType  TargetType
	GroupID     string
	Tag         string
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

// ErrInvalidGrant: subject_type/subject/target out of range (Postgres CHECK).
var ErrInvalidGrant = errors.New("registry: invalid grant")

// ErrInvalidTag: a malformed tag, or more than MaxTagsPerServer.
var ErrInvalidTag = errors.New("registry: invalid tag")

// validGrant mirrors the CHECK constraints on grants (memory store, and a
// pre-check for PostgreSQL).
func validGrant(g *Grant) bool {
	if !ValidSubjectType(g.SubjectType) || g.Subject == "" || !accountRe.MatchString(g.Account) ||
		(g.SubjectType == SubjectDevice && !grantIDRe.MatchString(g.Subject)) ||
		(g.SubjectType == SubjectRole && (!ValidRoleName(g.Subject) || ReservedRole(g.Subject))) ||
		(g.SubjectType == SubjectEveryone && (g.Subject != EveryoneSubject || g.Account == rootAccount)) {
		return false
	}
	switch g.Target() {
	case TargetServer:
		return g.ServerID != "" && g.GroupID == "" && g.Tag == ""
	case TargetServerGroup:
		return g.ServerID == "" && g.GroupID != "" && g.Tag == ""
	case TargetTag:
		return g.ServerID == "" && g.GroupID == "" && ValidTag(g.Tag)
	}
	return false
}

// sameGrantKey reports whether a and b have the same uniqueness key.
func sameGrantKey(a, b *Grant) bool {
	return a.Target() == b.Target() && a.ServerID == b.ServerID && a.GroupID == b.GroupID && a.Tag == b.Tag &&
		a.Account == b.Account && a.SubjectType == b.SubjectType && a.Subject == b.Subject
}

// RevokePlan returns the accounts of before whose principals must be revoked
// when the server changes from before to after (policy.ServerRevokePlan).
type RevokePlan func(before, after *Server) []string

// ServerMutation reports the side effects of UpdateServer / DeleteServer.
type ServerMutation struct {
	RemovedAccounts []string // accounts no longer on the server
	RevokedAccounts []string // accounts whose principals were revoked
	DeletedGrants   []string // IDs of grants deleted by cascade
	RevokedCerts    int64    // live certs put on the KRL
	// RevokedHostCerts: live host certs put on the Host CA's KRL because the
	// server was deleted, or its hostname / node_client changed (they name
	// the old hostname or were requested by the old node client).
	RevokedHostCerts int64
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
	// GetServerForRecheck is GetServer for the post-issuance re-check of
	// /v1/hosts/sign (R3-02). On PostgreSQL it reads the row with SELECT ...
	// FOR SHARE: UpdateServer, DeleteServer and RotateNodeClient all
	// UPDATE/DELETE this row before their host cert sweep, so the read waits
	// for such a transaction and then sees its result (a plain read under
	// READ COMMITTED would return the old row), while a change that starts
	// after the read sweeps a cert recorded before it. The lock lasts for the
	// statement only (autocommit): callers hold no other lock while calling.
	// It also takes the per-server advisory lock shared (the lock that group
	// membership, tag, account and delete mutations hold exclusively) and
	// reads in a new statement, so tag/group/account changes in flight are
	// seen too (M2).
	// ErrNotFound if the server is gone.
	GetServerForRecheck(ctx context.Context, id string) (*Server, error)
	ListServers(ctx context.Context) ([]*Server, error) // ordered by name
	// PinNodeClientSub records sub as NodeClientSub of server id, only if its
	// NodeClient is still nodeClient (non-empty); otherwise ErrNotFound.
	PinNodeClientSub(ctx context.Context, id, nodeClient, sub string) error
	// RotateNodeClient records that the secret of server id's node client was
	// rotated at now (NodeClientRotatedAt, never moved backwards) and revokes
	// the live host certs requested by nodeClient, in ONE transaction: either
	// both happen or neither (the old secret must not stay usable for new
	// certs while its certs are on the KRL). Returns the number of host certs
	// revoked. ErrNotFound when the server is gone or its NodeClient is no
	// longer nodeClient (nothing changes then; those certs were revoked when
	// it changed).
	RotateNodeClient(ctx context.Context, id, nodeClient string, now time.Time) (int64, error)
	// UpdateServer replaces every field except ID, Name, CreatedAt and
	// NodeClientSub and NodeClientRotatedAt (kept while NodeClient is
	// unchanged, cleared otherwise; the values in s are ignored). When the hostname changes, live host certs
	// naming the old hostname are revoked; when the NodeClient changes, so are
	// those requested by the old (non-empty) NodeClient, in the same
	// transaction.
	// Grants on removed accounts are deleted, and live certs carrying the
	// principals of plan(before, after) accounts (plus removed ones) are
	// revoked at now, in the same transaction. ErrNodeClientInUse as above.
	UpdateServer(ctx context.Context, s *Server, now time.Time, plan RevokePlan) (*ServerMutation, error)
	// DeleteServer deletes the server and its grants and revokes live certs
	// carrying any of its principals, and live host certs naming its hostname
	// or requested by its NodeClient, atomically.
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
	// carrying its principal(s) (for a group/tag grant: '<server>:<account>'
	// of every server it covers that has the account): only the subject's
	// certs for a user grant, only certs issued to that device for a device
	// grant, everyone's for a group, role or everyone grant (membership lives
	// in Keycloak). Returns the grant, its server name ("" if the server is
	// gone, and for group/tag grants) and the count.
	DeleteGrant(ctx context.Context, id string, now time.Time) (g *Grant, server string, revoked int64, err error)
	// DeleteGrantDetail is DeleteGrant that also reports the revoked
	// principals (audit).
	DeleteGrantDetail(ctx context.Context, id string, now time.Time) (*GrantDeletion, error)
	// AccessFor returns grants not expired at now whose subject is exactly
	// subj.Username (type user), one of subj.Groups (type group), one of
	// subj.Roles (type role), subj.DeviceID (type device; "" = no device
	// grants) or, when subj.Everyone, type everyone; paired with every server
	// they cover (a group/tag grant: each member/tagged server that has the
	// account), ordered by grant (created_at, id) then server name. The caller
	// must have proven possession of DeviceID's key.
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
// revocation triggered by deleting g (or taking a server out of its target):
// user grants touch only that user's certs, device grants only certs issued
// to that device, group, role and everyone grants everyone's.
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

// keptNodeClientRotatedAt: the rotation mark belongs to one client, like the
// pinned sub.
func keptNodeClientRotatedAt(cur *Server, nodeClient string) time.Time {
	if nodeClient != "" && nodeClient == cur.NodeClient {
		return cur.NodeClientRotatedAt
	}
	return time.Time{}
}

func cloneServer(s *Server) *Server {
	cp := *s
	cp.Accounts = slices.Clone(s.Accounts)
	cp.Tags = slices.Clone(s.Tags)
	cp.GroupIDs = slices.Clone(s.GroupIDs)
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

// hostCertRevocation says which live host certs must be revoked when server
// before becomes after (nil = deleted): those naming the old hostname when it
// changes or the server goes, and those requested by the old non-empty
// node_client when it changes or the server goes. Servers merely edited
// otherwise (port, env, accounts) revoke nothing.
func hostCertRevocation(before, after *Server) (hostnames []string, nodeClient string) {
	if after == nil || before.Hostname != after.Hostname {
		hostnames = []string{before.Hostname}
	}
	if after == nil || before.NodeClient != after.NodeClient {
		nodeClient = before.NodeClient
	}
	return hostnames, nodeClient
}
