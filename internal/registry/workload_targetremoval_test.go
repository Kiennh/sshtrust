package registry

import (
	"context"
	"slices"
	"testing"
	"time"
)

// Taking a server out of the group or tag an access entry targets revokes the
// live certificates of that workload for the server (until now only grants did).
func TestStoreWorkloadCertsRevokedWhenServerLeavesTarget(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newWLFixture(t, s, 120)
			grp := &ServerGroup{ID: hexID(1120), Name: "wl-grp-rm", CreatedBy: "x", CreatedAt: t0, UpdatedAt: t0, ServerIDs: []string{f.server.ID}}
			if err := s.CreateServerGroup(ctx, grp); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SetServerTags(ctx, f.server.ID, []string{"staging"}, true, t0); err != nil {
				t.Fatal(err)
			}
			ga := *f.acc
			ga.ID, ga.Name, ga.TargetType, ga.ServerID, ga.GroupID, ga.Profile, ga.ProfileVersion = hexID(2920), "grp", TargetServerGroup, "", grp.ID, "", 0
			ta := ga
			ta.ID, ta.Name, ta.TargetType, ta.GroupID, ta.Tag = hexID(2921), "tag", TargetTag, "", "staging"
			for _, a := range []*WorkloadAccess{&ga, &ta} {
				if err := s.CreateWorkloadAccess(ctx, a); err != nil {
					t.Fatal(err)
				}
			}
			princ := f.server.Name + ":deploy"
			until := time.Now().Add(time.Hour)
			revoked := func() []uint64 { r, _ := s.RevokedSerials(ctx, time.Now()); slices.Sort(r); return r }

			workloadCert(t, s, 9201, f.w, until, princ)
			// A certificate of another workload with the same principal is untouched.
			other := *f.w
			other.ID, other.Name, other.Subject = hexID(1121), "other-wl", "other-sub"
			if err := s.CreateWorkload(ctx, &other); err != nil {
				t.Fatal(err)
			}
			workloadCert(t, s, 9202, &other, until, princ)

			res, err := s.RemoveServerGroupMember(ctx, grp.ID, f.server.ID, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if res.RevokedCerts != 1 || !slices.Equal(revoked(), []uint64{9201}) {
				t.Fatalf("member removal: result %+v revoked %v", res, revoked())
			}

			workloadCert(t, s, 9203, f.w, until, princ)
			tm, err := s.SetServerTags(ctx, f.server.ID, nil, true, time.Now())
			if err != nil {
				t.Fatal(err)
			}
			if tm.RevokedCerts != 1 || !slices.Equal(revoked(), []uint64{9201, 9203}) {
				t.Fatalf("tag removal: result %+v revoked %v", tm, revoked())
			}

			// Deleting the group revokes too (its entries are deleted with it).
			if _, err := s.AddServerGroupMembers(ctx, grp.ID, []string{f.server.ID}, t0); err != nil {
				t.Fatal(err)
			}
			workloadCert(t, s, 9204, f.w, until, princ)
			if _, dm, err := s.DeleteServerGroup(ctx, grp.ID, time.Now()); err != nil || dm.RevokedCerts != 1 {
				t.Fatalf("group delete: %+v %v", dm, err)
			}
			if got := revoked(); !slices.Equal(got, []uint64{9201, 9203, 9204}) {
				t.Fatalf("after group delete: %v (cert 9202 of the other workload must stay live)", got)
			}
		})
	}
}
