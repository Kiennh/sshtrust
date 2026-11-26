package registry

import (
	"context"
	"sync"
	"time"
)

// MemoryStore is an in-process Store for tests and local development.
type MemoryStore struct {
	mu      sync.RWMutex
	devices map[string]*Device
	certs   []*IssuedCert
	hosts   []*HostCert
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{devices: map[string]*Device{}} }

func (m *MemoryStore) CreateDevice(_ context.Context, d *Device) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.devices[d.ID]; ok {
		return ErrExists
	}
	cp := *d
	m.devices[d.ID] = &cp
	return nil
}

func (m *MemoryStore) GetDevice(_ context.Context, id string) (*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	d, ok := m.devices[id]
	if !ok {
		return nil, ErrNotFound
	}
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) ListDevices(_ context.Context, owner string) ([]*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Device
	for _, d := range m.devices {
		if owner == "" || d.OwnerSub == owner {
			cp := *d
			out = append(out, &cp)
		}
	}
	return out, nil
}

func (m *MemoryStore) SetDeviceStatus(_ context.Context, id string, s DeviceStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	d.Status = s
	return nil
}

func (m *MemoryStore) TouchDevice(_ context.Context, id string, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if d, ok := m.devices[id]; ok {
		d.LastSeenAt = at
	}
	return nil
}

func (m *MemoryStore) RecordCert(_ context.Context, c *IssuedCert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	m.certs = append(m.certs, &cp)
	return nil
}

func (m *MemoryStore) RevokedSerials(_ context.Context, now time.Time) ([]uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []uint64
	for _, c := range m.certs {
		if c.Revoked && c.ValidUntil.After(now) {
			out = append(out, c.Serial)
		}
	}
	return out, nil
}

func (m *MemoryStore) RevokeCertsForDevice(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.certs {
		if c.DeviceID == id {
			c.Revoked = true
		}
	}
	return nil
}

func (m *MemoryStore) RevokeCertsForOwner(_ context.Context, sub string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.certs {
		if c.OwnerSub == sub {
			c.Revoked = true
		}
	}
	return nil
}

func (m *MemoryStore) RecordHostCert(_ context.Context, c *HostCert) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	cp.Hostnames = append([]string(nil), c.Hostnames...)
	m.hosts = append(m.hosts, &cp)
	return nil
}

// HostCerts returns a copy of recorded host certificates (tests, dev tooling).
func (m *MemoryStore) HostCerts() []HostCert {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]HostCert, 0, len(m.hosts))
	for _, c := range m.hosts {
		out = append(out, *c)
	}
	return out
}
