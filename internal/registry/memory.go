package registry

import (
	"context"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// MemoryStore is an in-process Store for tests and local development.
type MemoryStore struct {
	mu      sync.RWMutex
	devices map[string]*Device
	certs   []*IssuedCert
	hosts   []*HostCert
	servers map[string]*Server
	grants  map[string]*Grant
	audit   memAudit
	// installs: one-time install sessions (memory_install.go).
	installs []*InstallSession
	// deleted: tombstones of deleted devices (memory_delete.go).
	deleted map[string]DeletedDevice
	// hostAllow: admin-managed host_allow patterns (memory_hostallow.go).
	hostAllow map[string]HostAllowEntry
	// groups: server groups (memory_groups.go). Membership lives in
	// Server.GroupIDs of the stored servers; ServerGroup.ServerIDs is filled
	// on read.
	groups map[string]*ServerGroup
	// Workload access (memory_workload.go).
	workloads map[string]*Workload
	profiles  map[profileKey]*ExecProfile
	waccess   map[string]*WorkloadAccess
	wvotes    map[string]map[string]*WorkloadApproval // access id -> admin sub -> vote
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{devices: map[string]*Device{}, servers: map[string]*Server{}, grants: map[string]*Grant{},
		deleted: map[string]DeletedDevice{}, hostAllow: map[string]HostAllowEntry{}, groups: map[string]*ServerGroup{},
		workloads: map[string]*Workload{}, profiles: map[profileKey]*ExecProfile{}, waccess: map[string]*WorkloadAccess{},
		wvotes: map[string]map[string]*WorkloadApproval{}}
}

// deviceIDTakenLocked reports why id cannot be used for a new device (nil
// if it can). Caller holds m.mu.
func (m *MemoryStore) deviceIDTakenLocked(id string) error {
	if _, ok := m.deleted[id]; ok {
		return ErrDeviceDeleted
	}
	if _, ok := m.devices[id]; ok {
		return ErrExists
	}
	return nil
}

func (m *MemoryStore) CreateDevice(_ context.Context, d *Device) error {
	// Mirror the Postgres CHECK constraints so tests catch bad values.
	cp := *d
	if err := prepareNewDevice(&cp); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.deviceIDTakenLocked(d.ID); err != nil {
		return err
	}
	m.devices[d.ID] = &cp
	d.AttestationMethod = cp.AttestationMethod
	return nil
}

func (m *MemoryStore) CreateDeviceLimited(_ context.Context, d *Device, maxPending int) error {
	cp := *d
	if err := prepareNewDevice(&cp); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.deviceIDTakenLocked(d.ID); err != nil {
		return err
	}
	if d.Status == StatusPending && maxPending > 0 {
		n := 0
		for _, x := range m.devices {
			if x.OwnerSub == d.OwnerSub && x.Status == StatusPending {
				n++
			}
		}
		if n >= maxPending {
			return ErrTooManyPending
		}
	}
	m.devices[d.ID] = &cp
	d.AttestationMethod = cp.AttestationMethod
	return nil
}

// sortDevicesNewest orders like the Postgres queries: created_at DESC, id.
func sortDevicesNewest(ds []*Device) {
	sort.Slice(ds, func(i, j int) bool {
		if !ds[i].CreatedAt.Equal(ds[j].CreatedAt) {
			return ds[i].CreatedAt.After(ds[j].CreatedAt)
		}
		return ds[i].ID < ds[j].ID
	})
}

func (m *MemoryStore) ListDevicesFiltered(_ context.Context, f DeviceFilter) ([]*Device, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Device
	for _, d := range m.devices {
		if f.Status != "" && d.Status != f.Status {
			continue
		}
		if f.Owner != "" && d.OwnerUsername != f.Owner && d.OwnerSub != f.Owner {
			continue
		}
		cp := *d
		out = append(out, &cp)
	}
	sortDevicesNewest(out)
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *MemoryStore) ListDeviceOwners(_ context.Context, limit int) ([]DeviceOwner, error) {
	m.mu.RLock()
	ds := make([]*Device, 0, len(m.devices))
	for _, d := range m.devices {
		ds = append(ds, d)
	}
	m.mu.RUnlock()
	sortDevicesNewest(ds) // newest first: its username wins
	bySub := map[string]*DeviceOwner{}
	var order []*DeviceOwner
	for _, d := range ds {
		o, ok := bySub[d.OwnerSub]
		if !ok {
			o = &DeviceOwner{Sub: d.OwnerSub, Username: d.OwnerUsername}
			bySub[d.OwnerSub] = o
			order = append(order, o)
		}
		o.Devices++
		if d.Status == StatusActive {
			o.ActiveDevices++
		}
		seen := d.LastSeenAt
		if seen.IsZero() {
			seen = d.CreatedAt
		}
		if seen.After(o.LastSeenAt) {
			o.LastSeenAt = seen
		}
	}
	sort.Slice(order, func(i, j int) bool {
		if order[i].Username != order[j].Username {
			return order[i].Username < order[j].Username
		}
		return order[i].Sub < order[j].Sub
	})
	if limit > 0 && len(order) > limit {
		order = order[:limit]
	}
	out := make([]DeviceOwner, len(order))
	for i, o := range order {
		out[i] = *o
	}
	return out, nil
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

// GetDeviceForRecheck: the mutex already serialises every device change.
func (m *MemoryStore) GetDeviceForRecheck(ctx context.Context, id string) (*Device, error) {
	return m.GetDevice(ctx, id)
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

func (m *MemoryStore) TransitionDeviceStatus(_ context.Context, id string, from, to DeviceStatus) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.devices[id]
	if !ok {
		return ErrNotFound
	}
	if d.Status != from {
		return ErrWrongStatus
	}
	d.Status = to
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
	if c.Serial == 0 {
		return ErrInvalidSerial
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	cp.Principals = slices.Clone(c.Principals)
	m.certs = append(m.certs, &cp)
	return nil
}

func (m *MemoryStore) RevokedSerials(_ context.Context, now time.Time) ([]uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []uint64
	for _, c := range m.certs {
		if m.certRevokedLocked(c) && c.ValidUntil.After(now) {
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
	if c.Serial == 0 {
		return ErrInvalidSerial
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := *c
	cp.Hostnames = append([]string(nil), c.Hostnames...)
	m.hosts = append(m.hosts, &cp)
	return nil
}

func (m *MemoryStore) RevokedHostSerials(_ context.Context, now time.Time) ([]uint64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []uint64
	for _, c := range m.hosts {
		if c.Revoked && c.ValidUntil.After(now) {
			out = append(out, c.Serial)
		}
	}
	return out, nil
}

func (m *MemoryStore) RevokeHostCerts(_ context.Context, hostnames []string, nodeClient string, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revokeHostCertsLocked(hostnames, nodeClient, now), nil
}

func (m *MemoryStore) RevokeHostSerial(_ context.Context, serial uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.hosts {
		if c.Serial == serial {
			c.Revoked = true
		}
	}
	return nil
}

// revokeHostCertsLocked: see Store.RevokeHostCerts. Caller holds m.mu.
func (m *MemoryStore) revokeHostCertsLocked(hostnames []string, nodeClient string, now time.Time) int64 {
	var n int64
	for _, c := range m.hosts {
		if c.Revoked || !c.ValidUntil.After(now) {
			continue
		}
		hit := nodeClient != "" && c.NodeClient == nodeClient
		for _, h := range c.Hostnames {
			if slices.ContainsFunc(hostnames, func(x string) bool { return strings.EqualFold(x, h) }) {
				hit = true
			}
		}
		if hit {
			c.Revoked = true
			n++
		}
	}
	return n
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

func (m *MemoryStore) RevokeCertsWithPrincipal(_ context.Context, principal, username string, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.revokePrincipalLocked(principal, username, "", now), nil
}

func (m *MemoryStore) LiveCertsForOwner(_ context.Context, sub string, now time.Time) ([]*IssuedCert, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*IssuedCert
	for _, c := range m.certs {
		if c.OwnerSub == sub && c.ValidUntil.After(now) {
			out = append(out, m.certCopyLocked(c))
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].ValidUntil.Before(out[j].ValidUntil) })
	return out, nil
}

// ---- servers and grants ----

func (m *MemoryStore) CreateServer(_ context.Context, s *Server) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.servers[s.ID]; ok {
		return ErrExists
	}
	for _, o := range m.servers {
		if o.Name == s.Name {
			return ErrExists
		}
	}
	if m.nodeClientTaken(s.NodeClient, s.ID) {
		return ErrNodeClientInUse
	}
	cp := cloneServer(s)
	cp.Tags, cp.GroupIDs = nil, nil      // SetServerTags / AddServerGroupMembers only
	cp.NodeClientRotatedAt = time.Time{} // RotateNodeClient only
	m.servers[s.ID] = cp
	return nil
}

func (m *MemoryStore) nodeClientTaken(client, exceptID string) bool {
	if client == "" {
		return false
	}
	for _, o := range m.servers {
		if o.ID != exceptID && o.NodeClient == client {
			return true
		}
	}
	return false
}

// revokePrincipalLocked revokes live certs with principal; username != ""
// limits it to that user's certs, deviceID != "" to certs issued to that
// device. Caller holds m.mu.
func (m *MemoryStore) revokePrincipalLocked(principal, username, deviceID string, now time.Time) int64 {
	var n int64
	for _, c := range m.certs {
		// Certs of deleted devices are revoked already (not "newly").
		if m.certRevokedLocked(c) || !c.ValidUntil.After(now) || !slices.Contains(c.Principals, principal) {
			continue
		}
		if username != "" && !keyIDOwnedBy(c.KeyID, username, c.DeviceID) {
			continue
		}
		if deviceID != "" && c.DeviceID != deviceID {
			continue
		}
		c.Revoked = true
		n++
	}
	return n
}
func (m *MemoryStore) GetServer(_ context.Context, id string) (*Server, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	s, ok := m.servers[id]
	if !ok {
		return nil, ErrNotFound
	}
	return cloneServer(s), nil
}

// GetServerForRecheck: the mutex already serialises every server change.
func (m *MemoryStore) GetServerForRecheck(ctx context.Context, id string) (*Server, error) {
	return m.GetServer(ctx, id)
}

func (m *MemoryStore) ListServers(_ context.Context) ([]*Server, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Server, 0, len(m.servers))
	for _, s := range m.servers {
		out = append(out, cloneServer(s))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) PinNodeClientSub(_ context.Context, id, nodeClient, sub string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[id]
	if !ok || nodeClient == "" || s.NodeClient != nodeClient {
		return ErrNotFound
	}
	s.NodeClientSub = sub
	return nil
}

func (m *MemoryStore) RotateNodeClient(_ context.Context, id, nodeClient string, now time.Time) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[id]
	if !ok || nodeClient == "" || s.NodeClient != nodeClient {
		return 0, ErrNotFound
	}
	if now.After(s.NodeClientRotatedAt) {
		s.NodeClientRotatedAt = now
	}
	return m.revokeHostCertsLocked(nil, nodeClient, now), nil
}

func (m *MemoryStore) UpdateServer(_ context.Context, s *Server, now time.Time, plan RevokePlan) (*ServerMutation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.servers[s.ID]
	if !ok {
		return nil, ErrNotFound
	}
	if m.nodeClientTaken(s.NodeClient, s.ID) {
		return nil, ErrNodeClientInUse
	}
	upd := cloneServer(s)
	upd.Name, upd.CreatedAt = cur.Name, cur.CreatedAt
	upd.NodeClientSub = keptNodeClientSub(cur, upd.NodeClient)
	upd.NodeClientRotatedAt = keptNodeClientRotatedAt(cur, upd.NodeClient) // only RotateNodeClient sets it
	upd.Tags, upd.GroupIDs = slices.Clone(cur.Tags), slices.Clone(cur.GroupIDs)
	res := &ServerMutation{RemovedAccounts: []string{}, DeletedGrants: []string{}}
	for _, a := range cur.Accounts {
		if !slices.Contains(upd.Accounts, a) {
			res.RemovedAccounts = append(res.RemovedAccounts, a)
		}
	}
	var planned []string
	if plan != nil {
		planned = plan(cloneServer(cur), cloneServer(upd))
	}
	res.RevokedAccounts = revokeAccounts(res.RemovedAccounts, planned)
	for id, g := range m.grants {
		if g.ServerID == s.ID && slices.Contains(res.RemovedAccounts, g.Account) {
			res.DeletedGrants = append(res.DeletedGrants, id)
			delete(m.grants, id)
		}
	}
	slices.Sort(res.DeletedGrants)
	m.dropWorkloadAccessLocked(func(a *WorkloadAccess) bool {
		return a.ServerID == s.ID && slices.Contains(res.RemovedAccounts, a.Account)
	})
	for _, a := range res.RevokedAccounts {
		res.RevokedCerts += m.revokePrincipalLocked(serverPrincipal(cur.Name, a), "", "", now)
	}
	names, client := hostCertRevocation(cur, upd)
	res.RevokedHostCerts = m.revokeHostCertsLocked(names, client, now)
	m.servers[s.ID] = upd
	return res, nil
}
func (m *MemoryStore) DeleteServer(_ context.Context, id string, now time.Time) (*Server, *ServerMutation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	res := &ServerMutation{RemovedAccounts: slices.Clone(s.Accounts), RevokedAccounts: slices.Clone(s.Accounts), DeletedGrants: []string{}}
	delete(m.servers, id)
	m.deleteInstallSessionsLocked(id)
	for gid, g := range m.grants {
		if g.ServerID == id {
			res.DeletedGrants = append(res.DeletedGrants, gid)
			delete(m.grants, gid)
		}
	}
	slices.Sort(res.DeletedGrants)
	m.dropWorkloadAccessLocked(func(a *WorkloadAccess) bool { return a.ServerID == id })
	for _, a := range s.Accounts {
		res.RevokedCerts += m.revokePrincipalLocked(serverPrincipal(s.Name, a), "", "", now)
	}
	names, client := hostCertRevocation(s, nil)
	res.RevokedHostCerts = m.revokeHostCertsLocked(names, client, now)
	return s, res, nil
}
func (m *MemoryStore) CreateGrant(_ context.Context, g *Grant) error {
	// Mirror the Postgres CHECK constraints so tests catch bad values.
	if !validGrant(g) {
		return ErrInvalidGrant
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	switch g.Target() {
	case TargetServer:
		s, ok := m.servers[g.ServerID]
		if !ok || !s.HasAccount(g.Account) {
			return ErrNotFound
		}
	case TargetServerGroup:
		if _, ok := m.groups[g.GroupID]; !ok {
			return ErrNotFound
		}
	}
	if _, ok := m.grants[g.ID]; ok {
		return ErrExists
	}
	for _, o := range m.grants {
		if sameGrantKey(o, g) {
			return ErrExists
		}
	}
	cp := cloneGrant(g)
	cp.TargetType, cp.GroupName = g.Target(), ""
	m.grants[g.ID] = cp
	return nil
}

// grantOutLocked returns a copy of g with GroupName filled. Caller holds m.mu.
func (m *MemoryStore) grantOutLocked(g *Grant) *Grant {
	cp := cloneGrant(g)
	if gr, ok := m.groups[g.GroupID]; ok && g.GroupID != "" {
		cp.GroupName = gr.Name
	}
	return cp
}

func (m *MemoryStore) GetGrant(_ context.Context, id string) (*Grant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.grants[id]
	if !ok {
		return nil, ErrNotFound
	}
	return m.grantOutLocked(g), nil
}

func (f *GrantFilter) match(g *Grant) bool {
	return (f.ServerID == "" || g.ServerID == f.ServerID) &&
		(f.TargetType == "" || g.Target() == f.TargetType) &&
		(f.GroupID == "" || g.GroupID == f.GroupID) &&
		(f.Tag == "" || g.Tag == f.Tag) &&
		(f.SubjectType == "" || g.SubjectType == f.SubjectType) &&
		(f.Subject == "" || g.Subject == f.Subject)
}

func (m *MemoryStore) ListGrants(_ context.Context, f GrantFilter) ([]*Grant, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []*Grant
	for _, g := range m.grants {
		if f.match(g) && (f.After == nil || f.After.after(g)) {
			out = append(out, m.grantOutLocked(g))
		}
	}
	sortGrants(out)
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

func (m *MemoryStore) CountGrants(_ context.Context, f GrantFilter) (int64, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var n int64
	for _, g := range m.grants {
		if f.match(g) {
			n++
		}
	}
	return n, nil
}

func (m *MemoryStore) DeleteGrant(ctx context.Context, id string, now time.Time) (*Grant, string, int64, error) {
	d, err := m.DeleteGrantDetail(ctx, id, now)
	if err != nil {
		return nil, "", 0, err
	}
	return d.Grant, d.Server, d.RevokedCerts, nil
}

func (m *MemoryStore) DeleteGrantDetail(_ context.Context, id string, now time.Time) (*GrantDeletion, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.grants[id]
	if !ok {
		return nil, ErrNotFound
	}
	res := &GrantDeletion{Grant: m.grantOutLocked(g), RevokedPrincipals: []string{}}
	delete(m.grants, id)
	if g.Target() != TargetServer {
		for _, sv := range m.coveredLocked(g) {
			res.RevokedCerts += m.revokeCoveredLocked(g, sv, now, &res.RevokedPrincipals)
		}
		return res, nil
	}
	sv, ok := m.servers[g.ServerID]
	if !ok {
		return res, nil
	}
	res.Server = sv.Name
	res.RevokedCerts = m.revokeCoveredLocked(g, sv, now, &res.RevokedPrincipals)
	return res, nil
}

// coveredLocked returns the servers g covers that have g.Account, sorted by
// name. Caller holds m.mu.
func (m *MemoryStore) coveredLocked(g *Grant) []*Server {
	var out []*Server
	for _, s := range m.servers {
		if g.Covers(s) && s.HasAccount(g.Account) {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// revokeCoveredLocked revokes live certs carrying '<s>:<g.Account>' within
// g's subject scope (nothing if s lacks the account) and records the
// principal in *principals when non-nil. Caller holds m.mu.
func (m *MemoryStore) revokeCoveredLocked(g *Grant, s *Server, now time.Time, principals *[]string) int64 {
	if !s.HasAccount(g.Account) {
		return 0
	}
	p := serverPrincipal(s.Name, g.Account)
	if principals != nil {
		*principals = addPrincipal(*principals, p)
	}
	username, deviceID := revokeScope(g)
	return m.revokePrincipalLocked(p, username, deviceID, now)
}

func (m *MemoryStore) RevokeSerial(_ context.Context, serial uint64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, c := range m.certs {
		if c.Serial == serial {
			c.Revoked = true
		}
	}
	return nil
}

// AccessForRecheck: every MemoryStore method holds m.mu, so the re-check is
// already serialised with mutations.
func (m *MemoryStore) AccessForRecheck(ctx context.Context, subj AccessSubjects, now time.Time, _ []string) ([]Access, error) {
	return m.AccessFor(ctx, subj, now)
}

func (m *MemoryStore) AccessFor(_ context.Context, subj AccessSubjects, now time.Time) ([]Access, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var gs []*Grant
	for _, g := range m.grants {
		if !g.ActiveAt(now) {
			continue
		}
		if (g.SubjectType == SubjectUser && subj.Username != "" && g.Subject == subj.Username) ||
			(g.SubjectType == SubjectGroup && slices.Contains(subj.Groups, g.Subject)) ||
			(g.SubjectType == SubjectRole && slices.Contains(subj.Roles, g.Subject)) ||
			(g.SubjectType == SubjectDevice && subj.DeviceID != "" && g.Subject == subj.DeviceID) ||
			(g.SubjectType == SubjectEveryone && subj.Everyone) {
			gs = append(gs, g)
		}
	}
	sortGrants(gs)
	out := make([]Access, 0, len(gs))
	for _, g := range gs {
		if g.Target() != TargetServer {
			for _, s := range m.coveredLocked(g) {
				out = append(out, Access{Grant: *m.grantOutLocked(g), Server: *cloneServer(s)})
			}
			continue
		}
		s, ok := m.servers[g.ServerID]
		if !ok {
			continue
		}
		out = append(out, Access{Grant: *m.grantOutLocked(g), Server: *cloneServer(s)})
	}
	return out, nil
}

func sortGrants(gs []*Grant) {
	sort.Slice(gs, func(i, j int) bool {
		if !gs[i].CreatedAt.Equal(gs[j].CreatedAt) {
			return gs[i].CreatedAt.Before(gs[j].CreatedAt)
		}
		return gs[i].ID < gs[j].ID
	})
}
