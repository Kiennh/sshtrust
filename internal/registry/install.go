package registry

import (
	"bytes"
	"context"
	"time"
)

// InstallSession is a one-time node install session (GET /i/{token}). Only
// the SHA-256 of the token is stored.
type InstallSession struct {
	ID         string // 32 lowercase hex chars
	ServerID   string
	NodeClient string // server's node_client when the session was created
	TokenHash  []byte // SHA-256(token), 32 bytes
	CreatedBy  string // admin preferred_username
	CreatedAt  time.Time
	ExpiresAt  time.Time
	ConsumedAt *time.Time
	ConsumedIP string
}

// InstallSessionStore holds one-time install sessions.
type InstallSessionStore interface {
	// CreateInstallSession stores s and, in the same transaction, deletes
	// every unconsumed session of s.ServerID (at most one live session per
	// server). Returns the number of sessions superseded, ErrNotFound if the
	// server does not exist and ErrExists on a token hash collision.
	CreateInstallSession(ctx context.Context, s *InstallSession) (superseded int64, err error)
	// ConsumeInstallSession atomically marks the session with tokenHash
	// consumed (at now, from ip) if it is unconsumed and not expired at now,
	// and returns it. Unknown, already consumed and expired sessions all
	// yield ErrNotFound: callers must not tell them apart.
	ConsumeInstallSession(ctx context.Context, tokenHash []byte, ip string, now time.Time) (*InstallSession, error)
	// PurgeInstallSessions deletes sessions (consumed or not) that expired
	// before before. Returns rows deleted.
	PurgeInstallSessions(ctx context.Context, before time.Time) (int64, error)
}

func cloneInstallSession(s *InstallSession) *InstallSession {
	cp := *s
	cp.TokenHash = bytes.Clone(s.TokenHash)
	if s.ConsumedAt != nil {
		t := *s.ConsumedAt
		cp.ConsumedAt = &t
	}
	return &cp
}
