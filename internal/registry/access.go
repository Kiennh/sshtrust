package registry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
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
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

// HasAccount reports whether account is a login account of s.
func (s *Server) HasAccount(account string) bool { return slices.Contains(s.Accounts, account) }

type SubjectType string

const (
	SubjectUser  SubjectType = "user"  // Subject = Keycloak preferred_username
	SubjectGroup SubjectType = "group" // Subject = role, i.e. group name under policy.group_prefix
)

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
}

// ErrNodeClientInUse: another server already uses this node_client. Each
// sshtrust-node client serves exactly one server, so a node never merges
// principals of two servers into one account's principals file.
var ErrNodeClientInUse = errors.New("registry: node_client already assigned to another server")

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
	// UpdateServer replaces every field except ID, Name and CreatedAt.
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
	ListGrants(ctx context.Context, f GrantFilter) ([]*Grant, error) // ordered by created_at, id
	// DeleteGrant deletes the grant and atomically revokes live certs
	// carrying its principal: only the subject's certs for a user grant,
	// everyone's for a group grant (membership lives in Keycloak). Returns
	// the grant, its server name ("" if the server is gone) and the count.
	DeleteGrant(ctx context.Context, id string, now time.Time) (g *Grant, server string, revoked int64, err error)
	// AccessFor returns grants not expired at now whose subject is exactly
	// username (type user) or one of roles (type group), with their servers.
	AccessFor(ctx context.Context, username string, roles []string, now time.Time) ([]Access, error)
	// AccessForRecheck is AccessFor serialised against DeleteGrant,
	// UpdateServer and DeleteServer of lockServers (PostgreSQL: shared
	// per-server advisory lock in the same transaction; Memory: the store
	// mutex). /v1/ssh/sign calls it after RecordCert so that a concurrent
	// mutation either is visible here or revokes the recorded cert.
	AccessForRecheck(ctx context.Context, username string, roles []string, now time.Time, lockServers []string) ([]Access, error)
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

// keyIDOwnedBy reports whether keyID is exactly "<username>@<deviceID>".
func keyIDOwnedBy(keyID, username, deviceID string) bool {
	return keyID == username+"@"+deviceID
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
