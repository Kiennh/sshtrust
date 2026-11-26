package registry

import (
	"context"
	"crypto/rand"
	"encoding/hex"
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

// AccessStore holds servers, their login accounts and grants.
type AccessStore interface {
	// CreateServer fails with ErrExists if the name is taken.
	CreateServer(ctx context.Context, s *Server) error
	GetServer(ctx context.Context, id string) (*Server, error)
	ListServers(ctx context.Context) ([]*Server, error) // ordered by name
	// UpdateServer replaces every field except ID, Name and CreatedAt.
	// Grants on accounts no longer listed are deleted in the same
	// transaction; the removed accounts are returned so the caller can
	// revoke certificates carrying their principals.
	UpdateServer(ctx context.Context, s *Server) (removedAccounts []string, err error)
	// DeleteServer deletes the server and all its grants and returns it.
	DeleteServer(ctx context.Context, id string) (*Server, error)

	// CreateGrant fails with ErrExists on a duplicate (server, account,
	// subject_type, subject) and ErrNotFound if the server or account is gone.
	CreateGrant(ctx context.Context, g *Grant) error
	GetGrant(ctx context.Context, id string) (*Grant, error)
	ListGrants(ctx context.Context, f GrantFilter) ([]*Grant, error) // ordered by created_at, id
	// DeleteGrant deletes the grant and returns it.
	DeleteGrant(ctx context.Context, id string) (*Grant, error)
	// AccessFor returns grants not expired at now whose subject is exactly
	// username (type user) or one of roles (type group), with their servers.
	AccessFor(ctx context.Context, username string, roles []string, now time.Time) ([]Access, error)
}

// NewID returns a random 128-bit identifier as 32 lowercase hex chars.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b[:])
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
