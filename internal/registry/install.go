package registry

import (
	"bytes"
	"context"
	"time"
)

// InstallSession is a one-time node install session (GET /i/{token}). Only
// the SHA-256 of the token is stored, and the node client secret (read from
// Keycloak when the session was created) only encrypted with a key derived from the
// token: the store alone can neither find a token nor read a secret.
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
	// SecretCiphertext: the node client secret, sealed by the server package
	// (AES-256-GCM, key derived from the token). Set while the session is
	// live; cleared atomically by ConsumeInstallSession and by
	// ClearExpiredInstallSecrets. Nil for sessions created before migration
	// 0007 (unusable).
	SecretCiphertext []byte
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
	// clears its stored SecretCiphertext in the same operation, and returns
	// it with the ciphertext it held. Unknown, already consumed and expired
	// sessions all yield ErrNotFound: callers must not tell them apart.
	ConsumeInstallSession(ctx context.Context, tokenHash []byte, ip string, now time.Time) (*InstallSession, error)
	// PurgeInstallSessions deletes sessions (consumed or not) that expired
	// before before. Returns rows deleted.
	PurgeInstallSessions(ctx context.Context, before time.Time) (int64, error)
	// CancelInstallSessions deletes every unconsumed session of serverID
	// (e.g. after its node client secret was rotated: they carry the old
	// secret). Returns rows deleted.
	CancelInstallSessions(ctx context.Context, serverID string) (int64, error)
	// ClearExpiredInstallSecrets clears SecretCiphertext of every session
	// expired at now (the row stays until PurgeInstallSessions). Returns
	// rows changed.
	ClearExpiredInstallSecrets(ctx context.Context, now time.Time) (int64, error)
}

func cloneInstallSession(s *InstallSession) *InstallSession {
	cp := *s
	cp.TokenHash = bytes.Clone(s.TokenHash)
	cp.SecretCiphertext = bytes.Clone(s.SecretCiphertext)
	if s.ConsumedAt != nil {
		t := *s.ConsumedAt
		cp.ConsumedAt = &t
	}
	return &cp
}
