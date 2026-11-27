package registry

import (
	"bytes"
	"context"
	"time"
)

func (m *MemoryStore) CreateInstallSession(_ context.Context, s *InstallSession) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[s.ServerID]; !ok {
		return 0, ErrNotFound
	}
	for _, o := range m.installs {
		if o.ID == s.ID || bytes.Equal(o.TokenHash, s.TokenHash) {
			return 0, ErrExists
		}
	}
	var n int64
	keep := m.installs[:0]
	for _, o := range m.installs {
		if o.ServerID == s.ServerID && o.ConsumedAt == nil {
			n++
			continue
		}
		keep = append(keep, o)
	}
	m.installs = append(keep, cloneInstallSession(s))
	return n, nil
}

func (m *MemoryStore) ConsumeInstallSession(_ context.Context, tokenHash []byte, ip string, now time.Time) (*InstallSession, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, o := range m.installs {
		if !bytes.Equal(o.TokenHash, tokenHash) {
			continue
		}
		if o.ConsumedAt != nil || !o.ExpiresAt.After(now) {
			return nil, ErrNotFound
		}
		t := now
		o.ConsumedAt, o.ConsumedIP = &t, ip
		out := cloneInstallSession(o)
		clear(o.SecretCiphertext)
		o.SecretCiphertext = nil
		return out, nil
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) PurgeInstallSessions(_ context.Context, before time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	keep := m.installs[:0]
	for _, o := range m.installs {
		if o.ExpiresAt.Before(before) {
			n++
			continue
		}
		keep = append(keep, o)
	}
	m.installs = keep
	return n, nil
}

func (m *MemoryStore) CancelInstallSessions(_ context.Context, serverID string) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	keep := m.installs[:0]
	for _, o := range m.installs {
		if o.ServerID == serverID && o.ConsumedAt == nil {
			clear(o.SecretCiphertext)
			n++
			continue
		}
		keep = append(keep, o)
	}
	m.installs = keep
	return n, nil
}

func (m *MemoryStore) ClearExpiredInstallSecrets(_ context.Context, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var n int64
	for _, o := range m.installs {
		if o.SecretCiphertext != nil && !o.ExpiresAt.After(now) {
			clear(o.SecretCiphertext)
			o.SecretCiphertext = nil
			n++
		}
	}
	return n, nil
}

// deleteInstallSessionsLocked mirrors ON DELETE CASCADE. Caller holds m.mu.
func (m *MemoryStore) deleteInstallSessionsLocked(serverID string) {
	keep := m.installs[:0]
	for _, o := range m.installs {
		if o.ServerID != serverID {
			keep = append(keep, o)
		}
	}
	m.installs = keep
}

// InstallSessions returns a copy of the stored sessions (tests, dev tooling).
func (m *MemoryStore) InstallSessions() []*InstallSession {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*InstallSession, 0, len(m.installs))
	for _, o := range m.installs {
		out = append(out, cloneInstallSession(o))
	}
	return out
}
