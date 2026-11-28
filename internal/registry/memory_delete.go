package registry

import (
	"context"
	"errors"
	"slices"
	"time"
)

func (m *MemoryStore) DeleteDevice(_ context.Context, id, adminSub string, now time.Time, audit DeviceDeleteAudit) (*DeviceDeletion, error) {
	if !validDeleteArgs(id, adminSub, audit) {
		return nil, ErrInvalidDevice
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return nil, ErrNotFound
	}
	if d.OwnerSub == adminSub {
		return nil, ErrSelfDelete
	}
	// Plan everything first, build and check the audit event, then apply:
	// one critical section, nothing changes when the audit step fails.
	before := *d
	res := &DeviceDeletion{Device: &before, DeletedGrants: []string{}}
	var certs []*IssuedCert
	for _, c := range m.certs {
		if c.DeviceID == id && !c.Revoked && c.ValidUntil.After(now) {
			certs = append(certs, c)
		}
	}
	res.RevokedCerts = int64(len(certs))
	for gid, g := range m.grants {
		if g.SubjectType == SubjectDevice && g.Subject == id {
			res.DeletedGrants = append(res.DeletedGrants, gid)
		}
	}
	slices.Sort(res.DeletedGrants)
	e, err := audit(res)
	if err != nil {
		return nil, err
	}
	if e == nil {
		return nil, errors.New("registry: device delete: no audit event")
	}
	if !m.appendAuditLocked(e) {
		return nil, errors.New("registry: device delete: audit event not stored (duplicate idempotency key)")
	}
	for _, c := range certs {
		c.Revoked = true
	}
	for _, gid := range res.DeletedGrants {
		delete(m.grants, gid)
	}
	delete(m.devices, id)
	m.deleted[id] = DeletedDevice{ID: id, OwnerSub: d.OwnerSub, OwnerUsername: d.OwnerUsername, Name: d.Name,
		DeviceFingerprint: deviceKeyFingerprint(d.PublicKey), DeletedBy: adminSub, DeletedAt: now}
	return res, nil
}

// certRevokedLocked: c counts as revoked if its flag is set or its device
// has a tombstone (device_delete.go, effective revocation). Caller holds m.mu.
func (m *MemoryStore) certRevokedLocked(c *IssuedCert) bool {
	if c.Revoked {
		return true
	}
	_, deleted := m.deleted[c.DeviceID]
	return deleted
}

// certCopyLocked returns a copy of c with Revoked = certRevokedLocked(c).
// Caller holds m.mu.
func (m *MemoryStore) certCopyLocked(c *IssuedCert) *IssuedCert {
	cp := *c
	cp.Principals = slices.Clone(c.Principals)
	cp.Revoked = m.certRevokedLocked(c)
	return &cp
}

// Tombstone returns the tombstone of a deleted device (tests, dev tooling).
func (m *MemoryStore) Tombstone(id string) (DeletedDevice, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.deleted[id]
	return t, ok
}
