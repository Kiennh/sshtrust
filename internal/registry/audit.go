package registry

import (
	"context"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"time"
)

type AuditResult string

const (
	ResultOK     AuditResult = "ok"
	ResultDenied AuditResult = "denied"
	ResultError  AuditResult = "error"
)

// SourceCA marks events the CA generated itself; node-reported events use
// "node:<client-id>" and are claims by that node, never input to policy.
const SourceCA = "ca"

// AuditEvent is one row of audit_events.
type AuditEvent struct {
	ID            int64 // assigned by the store
	At            time.Time
	Source        string // SourceCA or "node:<client>"
	ActorSub      string
	ActorUsername string
	Action        string // e.g. "cert.issue", "grant.delete", "ssh.login"
	TargetType    string // device | cert | host_cert | server | grant | user | login
	TargetID      string
	User          string // preferred_username of the affected user
	UserSub       string // Keycloak sub of the affected user, when known for sure
	Server        string // server name
	Account       string
	DeviceID      string
	Serial        *uint64
	Result        AuditResult
	RemoteAddr    string
	Verified      *bool // node events only: serial+key_id matched issued_certs
	Detail        map[string]any
	// IdemKey deduplicates node-reported events; "" = no deduplication.
	IdemKey string
}

// AuditFilter selects events; empty fields match everything. Exact matches
// except Actions entries ending in '.', which match as prefixes.
type AuditFilter struct {
	User     string
	UserSub  string
	Actor    string // actor_username or actor_sub
	Actions  []string
	Server   string
	Account  string
	DeviceID string
	Serial   *uint64
	Result   AuditResult
	Source   string
	From     time.Time // inclusive; zero = unbounded
	To       time.Time // exclusive; zero = unbounded
	After    *Cursor   // continue after this position (newest-first order)
	Limit    int       // > 0
}

// Cursor is a position in newest-first (At desc, ID desc) order. For audit
// events ID is the event ID; for certs At is CreatedAt and ID the serial.
type Cursor struct {
	At time.Time
	ID uint64
}

// Encode returns an opaque URL-safe token.
func (c Cursor) Encode() string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(c.At.UnixNano(), 10) + "." + strconv.FormatUint(c.ID, 10)))
}

var ErrBadCursor = errors.New("registry: bad cursor")

func ParseCursor(s string) (*Cursor, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) > 64 {
		return nil, ErrBadCursor
	}
	a, c, ok := strings.Cut(string(b), ".")
	if !ok {
		return nil, ErrBadCursor
	}
	ns, err1 := strconv.ParseInt(a, 10, 64)
	id, err2 := strconv.ParseUint(c, 10, 64)
	if err1 != nil || err2 != nil {
		return nil, ErrBadCursor
	}
	return &Cursor{At: time.Unix(0, ns).UTC(), ID: id}, nil
}

// CertFilter selects issued user certificates for GET /v1/admin/certs.
type CertFilter struct {
	Username string    // KeyID == Username + "@" + DeviceID
	Server   string    // any principal "<Server>:<account>"
	ActiveAt time.Time // non-zero: only unrevoked certs valid at ActiveAt
	After    *Cursor   // Cursor.At = CreatedAt, Cursor.ID = serial
	Limit    int
}

// AuditStore holds the audit trail.
type AuditStore interface {
	// AppendAudit stores e and sets e.ID. With a non-empty IdemKey that is
	// already stored it returns inserted=false and stores nothing.
	AppendAudit(ctx context.Context, e *AuditEvent) (inserted bool, err error)
	// QueryAudit returns up to f.Limit events, newest first.
	QueryAudit(ctx context.Context, f AuditFilter) ([]*AuditEvent, error)
	// AuditCursorAt returns the position of the offset-th (0-based) event
	// matching f (ignoring f.Limit) in newest-first order, or ErrNotFound.
	// Lets the CSV export know its truncation point before streaming.
	AuditCursorAt(ctx context.Context, f AuditFilter, offset int) (*Cursor, error)
	// PurgeAudit deletes audit events older than cutoff, except those whose
	// serial belongs to a certificate still valid at now, and issued/host
	// cert records that expired before cutoff. Returns rows deleted.
	PurgeAudit(ctx context.Context, cutoff, now time.Time) (int64, error)

	// GetCert returns the issued user cert with this serial.
	GetCert(ctx context.Context, serial uint64) (*IssuedCert, error)
	// ListCerts returns up to f.Limit issued user certs, newest first.
	ListCerts(ctx context.Context, f CertFilter) ([]*IssuedCert, error)
}

// matchAction applies the Actions filter semantics.
func matchAction(action string, want []string) bool {
	if len(want) == 0 {
		return true
	}
	for _, w := range want {
		if w == action || (strings.HasSuffix(w, ".") && strings.HasPrefix(action, w)) {
			return true
		}
	}
	return false
}

// Beyond reports whether (at, id) comes strictly after c in newest-first
// order, i.e. would be returned by a query with After = c.
func (c *Cursor) Beyond(at time.Time, id uint64) bool { return c.before(at, id) }

// before reports whether (at, id) comes after c in newest-first order.
func (c *Cursor) before(at time.Time, id uint64) bool {
	return at.Before(c.At) || (at.Equal(c.At) && id < c.ID)
}
