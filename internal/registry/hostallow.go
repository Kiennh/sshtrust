package registry

import (
	"context"
	"errors"
	"strings"
	"time"
	"unicode"
)

// Admin-managed policy.host_allow patterns (migration 0013, API 0.8.0).
//
// The registry stores only the patterns administrators added; the static
// patterns of the CA config never reach it. The CA validates and
// canonicalises a pattern (policy.NormalizeHostAllowPattern) before calling
// AddHostAllow; the store re-checks only what keeps the table sane
// (validHostAllowPattern, mirrored by the CHECK constraints).
//
// Audit: like DeleteDevice, the host_allow.add / host_allow.remove event is
// written in the same transaction as the change (HostAllowAudit): a change
// that commits always has its event, and a failed audit write rolls it back.
// These rows widen or narrow the hostnames nodes may obtain host certificates
// for, so they get the strict treatment rather than best-effort audit.

var (
	// ErrHostAllowLimit: AddHostAllow refused a pattern because the table
	// already holds the maximum number of patterns.
	ErrHostAllowLimit = errors.New("registry: too many host_allow patterns")
	// ErrInvalidHostAllow: empty, oversize or non-canonical pattern, empty
	// creator, or nil audit builder.
	ErrInvalidHostAllow = errors.New("registry: invalid host_allow pattern")
)

// HostAllowEntry is one admin-managed host_allow pattern.
type HostAllowEntry struct {
	Pattern           string // canonical (lowercase, no trailing dot)
	CreatedBy         string // Keycloak sub of the administrator
	CreatedByUsername string // their preferred_username (display only)
	CreatedAt         time.Time
}

// HostAllowAudit builds the audit event AddHostAllow / DeleteHostAllow store
// in their own transaction, from the entry about to be added or removed. An
// error, a nil event or a failure to store it aborts the change.
type HostAllowAudit func(e *HostAllowEntry) (*AuditEvent, error)

// HostAllowStore holds the admin-managed host_allow patterns.
type HostAllowStore interface {
	// ListHostAllow returns every admin-managed pattern, sorted by pattern.
	ListHostAllow(ctx context.Context) ([]*HostAllowEntry, error)
	// AddHostAllow stores e and its audit event atomically. Refusals
	// (nothing changed): ErrExists (pattern already stored, also when two
	// administrators add it concurrently), ErrHostAllowLimit (max > 0 patterns
	// already stored; count and insert are atomic across CA replicas),
	// ErrInvalidHostAllow.
	AddHostAllow(ctx context.Context, e *HostAllowEntry, max int, audit HostAllowAudit) error
	// DeleteHostAllow removes pattern and stores its audit event atomically,
	// returning the removed entry. ErrNotFound when it is not stored (also
	// for the loser of two concurrent removals).
	DeleteHostAllow(ctx context.Context, pattern string, audit HostAllowAudit) (*HostAllowEntry, error)
}

// validHostAllowPattern: the store-level sanity rules of a pattern (the CHECK
// constraints of host_allow_patterns): non-empty, at most 253 bytes,
// lowercase, no whitespace, control character, '/' or '\'.
func validHostAllowPattern(p string) bool {
	if p == "" || len(p) > 253 || p != strings.ToLower(p) {
		return false
	}
	for _, r := range p {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '/' || r == '\\' || r > unicode.MaxASCII {
			return false
		}
	}
	return true
}

func validHostAllowAdd(e *HostAllowEntry, audit HostAllowAudit) bool {
	return e != nil && validHostAllowPattern(e.Pattern) && e.CreatedBy != "" && len(e.CreatedBy) <= 255 &&
		len(e.CreatedByUsername) <= 255 && audit != nil
}

// errNoHostAllowAudit / errHostAllowAuditDup abort a change whose audit event
// is missing or was not stored.
var (
	errNoHostAllowAudit  = errors.New("registry: host_allow: no audit event")
	errHostAllowAuditDup = errors.New("registry: host_allow: audit event not stored (duplicate idempotency key)")
)
