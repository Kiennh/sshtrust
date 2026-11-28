package registry

import (
	"context"
	"sort"
)

func (m *MemoryStore) ListHostAllow(_ context.Context) ([]*HostAllowEntry, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*HostAllowEntry, 0, len(m.hostAllow))
	for _, e := range m.hostAllow {
		cp := e
		out = append(out, &cp)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Pattern < out[j].Pattern })
	return out, nil
}

func (m *MemoryStore) AddHostAllow(_ context.Context, e *HostAllowEntry, max int, audit HostAllowAudit) error {
	if !validHostAllowAdd(e, audit) {
		return ErrInvalidHostAllow
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.hostAllow[e.Pattern]; ok {
		return ErrExists
	}
	if max > 0 && len(m.hostAllow) >= max {
		return ErrHostAllowLimit
	}
	cp := *e
	ev, err := audit(&cp)
	if err != nil {
		return err
	}
	if ev == nil {
		return errNoHostAllowAudit
	}
	if !m.appendAuditLocked(ev) {
		return errHostAllowAuditDup
	}
	if m.hostAllow == nil {
		m.hostAllow = map[string]HostAllowEntry{}
	}
	m.hostAllow[e.Pattern] = cp
	return nil
}

func (m *MemoryStore) DeleteHostAllow(_ context.Context, pattern string, audit HostAllowAudit) (*HostAllowEntry, error) {
	if audit == nil {
		return nil, ErrInvalidHostAllow
	}
	if !validHostAllowPattern(pattern) {
		return nil, ErrNotFound // could never have been stored
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.hostAllow[pattern]
	if !ok {
		return nil, ErrNotFound
	}
	cp := e
	ev, err := audit(&cp)
	if err != nil {
		return nil, err
	}
	if ev == nil {
		return nil, errNoHostAllowAudit
	}
	if !m.appendAuditLocked(ev) {
		return nil, errHostAllowAuditDup
	}
	delete(m.hostAllow, pattern)
	return &cp, nil
}
