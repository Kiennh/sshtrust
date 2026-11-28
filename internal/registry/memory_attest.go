package registry

import (
	"context"
	"time"
)

func (m *MemoryStore) AdminAttestDevice(_ context.Context, id, adminSub, note string, at time.Time) (*Device, error) {
	if !validAttestArgs(adminSub, note) {
		return nil, ErrInvalidDevice
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return nil, ErrNotFound
	}
	if err := attestRefusal(d, adminSub); err != nil {
		return nil, err
	}
	// Attested stays false: it means platform attestation only.
	d.Attested, d.AttestationMethod = false, AttestAdmin
	d.AttestedBy, d.AttestedAt, d.AttestationNote = adminSub, at, note
	cp := *d
	return &cp, nil
}

func (m *MemoryStore) AdminUnattestDevice(_ context.Context, id string, now time.Time) (*Device, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return nil, 0, ErrNotFound
	}
	if d.AttestationMethod != AttestAdmin {
		return nil, 0, ErrNotAdminAttested
	}
	d.Attested, d.AttestationMethod = false, AttestNone
	d.AttestedBy, d.AttestedAt, d.AttestationNote = "", time.Time{}, ""
	var n int64
	for _, c := range m.certs {
		if c.DeviceID == id && !c.Revoked && c.ValidUntil.After(now) {
			c.Revoked = true
			n++
		}
	}
	cp := *d
	return &cp, n, nil
}

func (m *MemoryStore) RevokeCertsOfAdminAttested(_ context.Context, now time.Time) (int64, int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	devs := map[string]bool{}
	var n int64
	for _, c := range m.certs {
		d, ok := m.devices[c.DeviceID]
		if !ok || d.AttestationMethod != AttestAdmin || c.Revoked || !c.ValidUntil.After(now) {
			continue
		}
		c.Revoked = true
		devs[c.DeviceID] = true
		n++
	}
	return int64(len(devs)), n, nil
}
