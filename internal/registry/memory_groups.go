package registry

import (
	"context"
	"slices"
	"sort"
	"time"
)

// groupOutLocked returns a copy of g with ServerIDs filled from the servers'
// GroupIDs. Caller holds m.mu.
func (m *MemoryStore) groupOutLocked(g *ServerGroup) *ServerGroup {
	cp := cloneGroup(g)
	cp.ServerIDs = []string{}
	for _, s := range m.servers {
		if s.InGroup(g.ID) {
			cp.ServerIDs = append(cp.ServerIDs, s.ID)
		}
	}
	slices.Sort(cp.ServerIDs)
	return cp
}

func (m *MemoryStore) groupNameTakenLocked(name, exceptID string) bool {
	for _, o := range m.groups {
		if o.ID != exceptID && o.Name == name {
			return true
		}
	}
	return false
}

func (m *MemoryStore) CreateServerGroup(_ context.Context, g *ServerGroup) error {
	if !grantIDRe.MatchString(g.ID) || !ValidServerGroupName(g.Name) || len(g.Description) > 1000 {
		return ErrInvalidGrant
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.groups[g.ID]; ok || m.groupNameTakenLocked(g.Name, "") {
		return ErrExists
	}
	for _, sid := range g.ServerIDs {
		if _, ok := m.servers[sid]; !ok {
			return ErrNotFound
		}
	}
	cp := cloneGroup(g)
	cp.ServerIDs = nil
	m.groups[g.ID] = cp
	for _, sid := range g.ServerIDs {
		m.addMemberLocked(m.servers[sid], g.ID)
	}
	return nil
}

func (m *MemoryStore) addMemberLocked(s *Server, groupID string) bool {
	if s.InGroup(groupID) {
		return false
	}
	s.GroupIDs = append(s.GroupIDs, groupID)
	slices.Sort(s.GroupIDs)
	return true
}

func (m *MemoryStore) GetServerGroup(_ context.Context, id string) (*ServerGroup, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	g, ok := m.groups[id]
	if !ok {
		return nil, ErrNotFound
	}
	return m.groupOutLocked(g), nil
}

func (m *MemoryStore) ListServerGroups(_ context.Context) ([]*ServerGroup, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*ServerGroup, 0, len(m.groups))
	for _, g := range m.groups {
		out = append(out, m.groupOutLocked(g))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

func (m *MemoryStore) UpdateServerGroup(_ context.Context, g *ServerGroup) error {
	if !ValidServerGroupName(g.Name) || len(g.Description) > 1000 {
		return ErrInvalidGrant
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	cur, ok := m.groups[g.ID]
	if !ok {
		return ErrNotFound
	}
	if m.groupNameTakenLocked(g.Name, g.ID) {
		return ErrExists
	}
	cur.Name, cur.Description, cur.UpdatedAt = g.Name, g.Description, g.UpdatedAt
	return nil
}

func (m *MemoryStore) DeleteServerGroup(_ context.Context, id string, now time.Time) (*ServerGroup, *TargetMutation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return nil, nil, ErrNotFound
	}
	out := m.groupOutLocked(g)
	res := &TargetMutation{RevokedPrincipals: []string{}, DeletedGrants: []string{}}
	for gid, gr := range m.grants {
		if gr.Target() != TargetServerGroup || gr.GroupID != id {
			continue
		}
		for _, s := range m.coveredLocked(gr) {
			res.RevokedCerts += m.revokeCoveredLocked(gr, s, now, &res.RevokedPrincipals)
		}
		res.DeletedGrants = append(res.DeletedGrants, gid)
		delete(m.grants, gid)
	}
	slices.Sort(res.DeletedGrants)
	// Workload entries of the group go with it (below); so do the certs they
	// allowed, revoked while the members are still members.
	for _, a := range m.waccess {
		if a.Target() == TargetServerGroup && a.GroupID == id {
			for _, s := range m.servers {
				if s.InGroup(id) {
					res.RevokedCerts += m.revokeWorkloadCoveredLocked(a, s, now, &res.RevokedPrincipals)
				}
			}
		}
	}
	for _, s := range m.servers {
		if i := slices.Index(s.GroupIDs, id); i >= 0 {
			s.GroupIDs = slices.Delete(s.GroupIDs, i, i+1)
		}
	}
	m.dropWorkloadAccessLocked(func(a *WorkloadAccess) bool { return a.GroupID == id })
	delete(m.groups, id)
	return out, res, nil
}

func (m *MemoryStore) AddServerGroupMembers(_ context.Context, id string, serverIDs []string, at time.Time) ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return nil, ErrNotFound
	}
	for _, sid := range serverIDs {
		if _, ok := m.servers[sid]; !ok {
			return nil, ErrNotFound
		}
	}
	added := []string{}
	for _, sid := range serverIDs {
		if m.addMemberLocked(m.servers[sid], id) {
			added = append(added, sid)
		}
	}
	slices.Sort(added)
	if len(added) > 0 {
		g.UpdatedAt = at
	}
	return added, nil
}

func (m *MemoryStore) RemoveServerGroupMember(_ context.Context, id, serverID string, now time.Time) (*TargetMutation, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	g, ok := m.groups[id]
	if !ok {
		return nil, ErrNotFound
	}
	s, ok := m.servers[serverID]
	if !ok || !s.InGroup(id) {
		return nil, ErrNotFound
	}
	res := &TargetMutation{RevokedPrincipals: []string{}, DeletedGrants: []string{}}
	// Revoke while s is still a member: coveredLocked is not needed, s is
	// the only server leaving the target.
	for _, gr := range m.grants {
		if gr.Target() == TargetServerGroup && gr.GroupID == id {
			res.RevokedCerts += m.revokeCoveredLocked(gr, s, now, &res.RevokedPrincipals)
		}
	}
	for _, a := range m.waccess {
		if a.Target() == TargetServerGroup && a.GroupID == id {
			res.RevokedCerts += m.revokeWorkloadCoveredLocked(a, s, now, &res.RevokedPrincipals)
		}
	}
	i := slices.Index(s.GroupIDs, id)
	s.GroupIDs = slices.Delete(s.GroupIDs, i, i+1)
	g.UpdatedAt = now
	return res, nil
}

func (m *MemoryStore) SetServerTags(_ context.Context, serverID string, tags []string, allowAdd bool, now time.Time) (*TagMutation, error) {
	after, err := normalizeTags(tags)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.servers[serverID]
	if !ok {
		return nil, ErrNotFound
	}
	res := &TagMutation{Before: slices.Clone(s.Tags), After: after,
		TargetMutation: TargetMutation{RevokedPrincipals: []string{}, DeletedGrants: []string{}}}
	if res.Before == nil {
		res.Before = []string{}
	}
	res.Added, res.Removed = tagDiff(res.Before, after)
	if !allowAdd && len(res.Added) > 0 {
		return nil, ErrTagAddNotAllowed
	}
	for _, gr := range m.grants {
		if gr.Target() == TargetTag && slices.Contains(res.Removed, gr.Tag) {
			res.RevokedCerts += m.revokeCoveredLocked(gr, s, now, &res.RevokedPrincipals)
		}
	}
	for _, a := range m.waccess {
		if a.Target() == TargetTag && slices.Contains(res.Removed, a.Tag) {
			res.RevokedCerts += m.revokeWorkloadCoveredLocked(a, s, now, &res.RevokedPrincipals)
		}
	}
	s.Tags = slices.Clone(after)
	return res, nil
}
