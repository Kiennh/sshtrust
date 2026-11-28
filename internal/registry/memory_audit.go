package registry

import (
	"context"
	"maps"
	"slices"
	"sort"
	"strings"
	"time"
)

type memAudit struct {
	events []*AuditEvent // append order = ID order
	idem   map[string]bool
	nextID int64
}

func cloneEvent(e *AuditEvent) *AuditEvent {
	cp := *e
	if e.Serial != nil {
		v := *e.Serial
		cp.Serial = &v
	}
	if e.Verified != nil {
		v := *e.Verified
		cp.Verified = &v
	}
	cp.Detail = maps.Clone(e.Detail)
	return &cp
}

func (m *MemoryStore) AppendAudit(_ context.Context, e *AuditEvent) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.appendAuditLocked(e), nil
}

// appendAuditLocked stores e (false: duplicate idempotency key, not
// stored). Caller holds m.mu for writing.
func (m *MemoryStore) appendAuditLocked(e *AuditEvent) bool {
	if m.audit.idem == nil {
		m.audit.idem = map[string]bool{}
	}
	if e.IdemKey != "" {
		if m.audit.idem[e.IdemKey] {
			return false
		}
		m.audit.idem[e.IdemKey] = true
	}
	m.audit.nextID++
	e.ID = m.audit.nextID
	m.audit.events = append(m.audit.events, cloneEvent(e))
	return true
}

func (m *MemoryStore) QueryAudit(_ context.Context, f AuditFilter) ([]*AuditEvent, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := m.matchAuditLocked(f)
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *MemoryStore) AuditCursorAt(_ context.Context, f AuditFilter, offset int) (*Cursor, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := m.matchAuditLocked(f)
	if offset < 0 || offset >= len(out) {
		return nil, ErrNotFound
	}
	return &Cursor{At: out[offset].At, ID: uint64(out[offset].ID)}, nil
}

// matchAuditLocked returns all events matching f, newest first.
func (m *MemoryStore) matchAuditLocked(f AuditFilter) []*AuditEvent {
	var out []*AuditEvent
	for _, e := range m.audit.events {
		if f.User != "" && e.User != f.User ||
			f.UserSub != "" && e.UserSub != f.UserSub ||
			f.Actor != "" && e.ActorUsername != f.Actor && e.ActorSub != f.Actor ||
			!matchAction(e.Action, f.Actions) ||
			f.Server != "" && e.Server != f.Server ||
			f.Account != "" && e.Account != f.Account ||
			f.DeviceID != "" && e.DeviceID != f.DeviceID ||
			f.Serial != nil && (e.Serial == nil || *e.Serial != *f.Serial) ||
			f.Result != "" && e.Result != f.Result ||
			f.Source != "" && e.Source != f.Source ||
			!f.From.IsZero() && e.At.Before(f.From) ||
			!f.To.IsZero() && !e.At.Before(f.To) ||
			f.After != nil && !f.After.before(e.At, uint64(e.ID)) {
			continue
		}
		out = append(out, cloneEvent(e))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].At.Equal(out[j].At) {
			return out[i].At.After(out[j].At)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

func (m *MemoryStore) PurgeAudit(_ context.Context, cutoff, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	live := map[uint64]bool{}
	for _, c := range m.certs {
		if c.ValidUntil.After(now) {
			live[c.Serial] = true
		}
	}
	for _, c := range m.hosts {
		if c.ValidUntil.After(now) {
			live[c.Serial] = true
		}
	}
	var n int64
	keep := m.audit.events[:0]
	for _, e := range m.audit.events {
		if e.At.Before(cutoff) && (e.Serial == nil || !live[*e.Serial]) {
			n++
			// The idempotency key goes too: an event this old is refused
			// by POST /v1/node/events anyway.
			delete(m.audit.idem, e.IdemKey)
			continue
		}
		keep = append(keep, e)
	}
	m.audit.events = keep
	certs := m.certs[:0]
	for _, c := range m.certs {
		if c.ValidUntil.Before(cutoff) {
			n++
			continue
		}
		certs = append(certs, c)
	}
	m.certs = certs
	hosts := m.hosts[:0]
	for _, c := range m.hosts {
		if c.ValidUntil.Before(cutoff) {
			n++
			continue
		}
		hosts = append(hosts, c)
	}
	m.hosts = hosts
	return n, nil
}

func (m *MemoryStore) GetCert(_ context.Context, serial uint64) (*IssuedCert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, c := range m.certs {
		if c.Serial == serial {
			return m.certCopyLocked(c), nil
		}
	}
	return nil, ErrNotFound
}

func (m *MemoryStore) ListCerts(_ context.Context, f CertFilter) ([]*IssuedCert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*IssuedCert
	for _, c := range m.certs {
		if f.Username != "" && !keyIDOwnedBy(c.KeyID, f.Username, c.DeviceID) {
			continue
		}
		if f.Server != "" && !slices.ContainsFunc(c.Principals, func(p string) bool { return strings.HasPrefix(p, f.Server+":") }) {
			continue
		}
		if !f.ActiveAt.IsZero() && (m.certRevokedLocked(c) || !c.ValidUntil.After(f.ActiveAt) || c.ValidAfter.After(f.ActiveAt)) {
			continue
		}
		if f.After != nil && !f.After.before(c.CreatedAt, c.Serial) {
			continue
		}
		out = append(out, m.certCopyLocked(c))
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].Serial > out[j].Serial
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}
