package registry

import (
	"context"
	"errors"
	"slices"
	"time"
)

// ServerGroup is a named set of servers that grants may target
// (TargetServerGroup). Membership is evaluated when a certificate is
// requested: adding a server to a group gives it every grant of the group,
// removing it takes them away (and revokes, see RemoveServerGroupMember).
type ServerGroup struct {
	ID          string // 32 lowercase hex chars
	Name        string // unique, ValidServerGroupName
	Description string
	// ServerIDs of the members, sorted. CreateServerGroup adds them;
	// UpdateServerGroup ignores them.
	ServerIDs []string
	CreatedBy string // admin preferred_username
	CreatedAt time.Time
	UpdatedAt time.Time
}

// TargetMutation reports the side effects of a mutation that takes servers
// out of grant targets (group member removal, tag removal, group deletion).
type TargetMutation struct {
	// RevokedPrincipals: '<server>:<account>' whose live certs were revoked
	// (within each grant's subject scope), sorted, unique.
	RevokedPrincipals []string
	RevokedCerts      int64
	DeletedGrants     []string // IDs of grants deleted by cascade (group deletion)
}

// ErrTagAddNotAllowed: SetServerTags with allowAdd false would add a tag.
var ErrTagAddNotAllowed = errors.New("registry: adding a tag not allowed here")

// GrantDeletion is the result of DeleteGrantDetail.
type GrantDeletion struct {
	Grant  *Grant
	Server string // server name of a server grant ("" if gone, and for group/tag grants)
	// RevokedPrincipals: '<server>:<account>' whose live certs were revoked
	// (within the grant's subject scope), sorted.
	RevokedPrincipals []string
	RevokedCerts      int64
}

// TagMutation is the result of SetServerTags.
type TagMutation struct {
	Before, After  []string // the server's tags, sorted
	Added, Removed []string
	TargetMutation
}

// ServerGroupStore holds server groups, their members and server tags.
// Mutations that take access away revoke atomically, like AccessStore.
type ServerGroupStore interface {
	// CreateServerGroup stores g with members g.ServerIDs: ErrExists if the
	// name is taken, ErrNotFound if a server does not exist.
	CreateServerGroup(ctx context.Context, g *ServerGroup) error
	GetServerGroup(ctx context.Context, id string) (*ServerGroup, error)
	ListServerGroups(ctx context.Context) ([]*ServerGroup, error) // ordered by name
	// UpdateServerGroup changes Name, Description and UpdatedAt only
	// (membership is keyed by ID, so no access changes): ErrNotFound,
	// ErrExists (name taken).
	UpdateServerGroup(ctx context.Context, g *ServerGroup) error
	// DeleteServerGroup deletes the group, its memberships and every grant
	// targeting it, and revokes live certs those grants could have put
	// '<member>:<account>' into, atomically.
	DeleteServerGroup(ctx context.Context, id string, now time.Time) (*ServerGroup, *TargetMutation, error)
	// AddServerGroupMembers adds servers (already-members are skipped) and
	// returns the IDs actually added, sorted: ErrNotFound if the group or a
	// server does not exist (nothing added).
	AddServerGroupMembers(ctx context.Context, id string, serverIDs []string, at time.Time) ([]string, error)
	// RemoveServerGroupMember removes one member and revokes live certs
	// carrying '<server>:<account>' for every grant of the group (subject
	// scope as DeleteGrant), atomically: ErrNotFound if the group does not
	// exist or the server is not a member.
	RemoveServerGroupMember(ctx context.Context, id, serverID string, now time.Time) (*TargetMutation, error)
	// SetServerTags replaces the tags of a server (each ValidTag, at most
	// MaxTagsPerServer, else ErrInvalidTag) and, for every removed tag,
	// revokes live certs carrying '<server>:<account>' of each grant
	// targeting that tag, atomically: ErrNotFound if the server is gone.
	// allowAdd false: the change may only remove tags; if, against the tags
	// read inside the transaction, it would add one, nothing changes and
	// ErrTagAddNotAllowed is returned (the caller decided "no re-login
	// needed" from a read outside the transaction; security review L1).
	SetServerTags(ctx context.Context, serverID string, tags []string, allowAdd bool, now time.Time) (*TagMutation, error)
}

// normalizeTags validates tags and returns them sorted and deduplicated.
func normalizeTags(tags []string) ([]string, error) {
	out := make([]string, 0, len(tags))
	for _, t := range tags {
		if !ValidTag(t) {
			return nil, ErrInvalidTag
		}
		if !slices.Contains(out, t) {
			out = append(out, t)
		}
	}
	if len(out) > MaxTagsPerServer {
		return nil, ErrInvalidTag
	}
	slices.Sort(out)
	return out, nil
}

// tagDiff returns the tags of after not in before, and of before not in after.
func tagDiff(before, after []string) (added, removed []string) {
	added, removed = []string{}, []string{}
	for _, t := range after {
		if !slices.Contains(before, t) {
			added = append(added, t)
		}
	}
	for _, t := range before {
		if !slices.Contains(after, t) {
			removed = append(removed, t)
		}
	}
	return added, removed
}

// addPrincipal inserts p into the sorted set ps.
func addPrincipal(ps []string, p string) []string {
	i, found := slices.BinarySearch(ps, p)
	if found {
		return ps
	}
	return slices.Insert(ps, i, p)
}

func cloneGroup(g *ServerGroup) *ServerGroup {
	cp := *g
	cp.ServerIDs = slices.Clone(g.ServerIDs)
	return &cp
}
