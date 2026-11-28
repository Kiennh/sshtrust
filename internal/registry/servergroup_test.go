package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// groupFixture: servers web1 (dev; deploy, app), web2 (staging; deploy),
// db1 (prod; app) and group "web" = {web1, web2}.
type groupFixture struct {
	web1, web2, db1 *Server
	group           *ServerGroup
}

func newGroupFixture(t *testing.T, s Store) *groupFixture {
	t.Helper()
	ctx := context.Background()
	f := &groupFixture{
		web1: &Server{ID: hexID(1001), Name: "web1", Hostname: "web1", Port: 22, Env: EnvDev, Accounts: []string{"app", "deploy"}, CreatedAt: t0, UpdatedAt: t0},
		web2: &Server{ID: hexID(1002), Name: "web2", Hostname: "web2", Port: 22, Env: EnvStaging, Accounts: []string{"deploy"}, CreatedAt: t0, UpdatedAt: t0},
		db1:  &Server{ID: hexID(1003), Name: "db1", Hostname: "db1", Port: 22, Env: EnvProd, Accounts: []string{"app"}, CreatedAt: t0, UpdatedAt: t0},
	}
	for _, sv := range []*Server{f.web1, f.web2, f.db1} {
		// Tags and memberships passed to CreateServer are ignored.
		sv.Tags, sv.GroupIDs = []string{"ignored"}, []string{hexID(9)}
		if err := s.CreateServer(ctx, sv); err != nil {
			t.Fatal(err)
		}
	}
	f.group = &ServerGroup{ID: hexID(1010), Name: "web", Description: "web tier", ServerIDs: []string{f.web2.ID, f.web1.ID},
		CreatedBy: "admin", CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateServerGroup(ctx, f.group); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestStoreServerGroupsCRUD(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGroupFixture(t, s)
			sv, err := s.GetServer(ctx, f.web1.ID)
			if err != nil || len(sv.Tags) != 0 || !slices.Equal(sv.GroupIDs, []string{f.group.ID}) {
				t.Fatalf("server: %+v %v", sv, err)
			}
			g, err := s.GetServerGroup(ctx, f.group.ID)
			if err != nil || g.Name != "web" || g.Description != "web tier" || g.CreatedBy != "admin" ||
				!slices.Equal(g.ServerIDs, []string{f.web1.ID, f.web2.ID}) {
				t.Fatalf("group: %+v %v", g, err)
			}
			dup := &ServerGroup{ID: hexID(1011), Name: "web", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServerGroup(ctx, dup); !errors.Is(err, ErrExists) {
				t.Fatalf("dup name: %v", err)
			}
			missing := &ServerGroup{ID: hexID(1012), Name: "x", ServerIDs: []string{hexID(4040)}, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServerGroup(ctx, missing); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing server: %v", err)
			}
			if _, err := s.GetServerGroup(ctx, missing.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("half-created group: %v", err)
			}
			for _, bad := range []string{"", "Web", "a b", "a:b", "-x"} {
				if err := s.CreateServerGroup(ctx, &ServerGroup{ID: hexID(1013), Name: bad, CreatedAt: t0, UpdatedAt: t0}); !errors.Is(err, ErrInvalidGrant) {
					t.Fatalf("bad name %q: %v", bad, err)
				}
			}
			db := &ServerGroup{ID: hexID(1014), Name: "db", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServerGroup(ctx, db); err != nil {
				t.Fatal(err)
			}
			gs, err := s.ListServerGroups(ctx)
			if err != nil || len(gs) != 2 || gs[0].Name != "db" || gs[1].Name != "web" || len(gs[0].ServerIDs) != 0 {
				t.Fatalf("list: %+v %v", gs, err)
			}
			// Rename: name/description only.
			if err := s.UpdateServerGroup(ctx, &ServerGroup{ID: db.ID, Name: "web", UpdatedAt: t0}); !errors.Is(err, ErrExists) {
				t.Fatalf("rename to taken: %v", err)
			}
			if err := s.UpdateServerGroup(ctx, &ServerGroup{ID: hexID(4040), Name: "zz", UpdatedAt: t0}); !errors.Is(err, ErrNotFound) {
				t.Fatalf("rename missing: %v", err)
			}
			if err := s.UpdateServerGroup(ctx, &ServerGroup{ID: f.group.ID, Name: "frontend", Description: "d",
				ServerIDs: []string{}, UpdatedAt: t0.Add(time.Minute)}); err != nil {
				t.Fatal(err)
			}
			if g, _ := s.GetServerGroup(ctx, f.group.ID); g.Name != "frontend" || len(g.ServerIDs) != 2 || !g.UpdatedAt.Equal(t0.Add(time.Minute)) {
				t.Fatalf("after rename: %+v", g)
			}
			// Members: missing server adds nothing; already-members skipped.
			if _, err := s.AddServerGroupMembers(ctx, db.ID, []string{f.db1.ID, hexID(4040)}, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("add missing: %v", err)
			}
			if g, _ := s.GetServerGroup(ctx, db.ID); len(g.ServerIDs) != 0 {
				t.Fatalf("partial add: %+v", g)
			}
			if _, err := s.AddServerGroupMembers(ctx, hexID(4040), []string{f.db1.ID}, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("add to missing group: %v", err)
			}
			added, err := s.AddServerGroupMembers(ctx, f.group.ID, []string{f.db1.ID, f.web1.ID}, t0)
			if err != nil || !slices.Equal(added, []string{f.db1.ID}) {
				t.Fatalf("added %v %v", added, err)
			}
			if _, err := s.RemoveServerGroupMember(ctx, db.ID, f.web1.ID, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("remove non-member: %v", err)
			}
			// UpdateServer keeps tags and memberships; DeleteServer drops them.
			if _, err := s.SetServerTags(ctx, f.web1.ID, []string{"web", "linux", "web"}, true, t0); err != nil {
				t.Fatal(err)
			}
			upd := cloneServer(f.web1)
			upd.Tags, upd.GroupIDs, upd.Description = nil, nil, "changed"
			if _, err := s.UpdateServer(ctx, upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if sv, _ := s.GetServer(ctx, f.web1.ID); !slices.Equal(sv.Tags, []string{"linux", "web"}) || !slices.Equal(sv.GroupIDs, []string{f.group.ID}) {
				t.Fatalf("update lost tags/groups: %+v", sv)
			}
			if _, _, err := s.DeleteServer(ctx, f.db1.ID, t0); err != nil {
				t.Fatal(err)
			}
			if g, _ := s.GetServerGroup(ctx, f.group.ID); !slices.Equal(g.ServerIDs, []string{f.web1.ID, f.web2.ID}) {
				t.Fatalf("deleted server still a member: %+v", g)
			}
		})
	}
}

func TestStoreServerTagsValidation(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGroupFixture(t, s)
			for _, bad := range [][]string{{"Web"}, {"a b"}, {""}, {"-x"}, {"a.b"}, {"web*"},
				{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k", "l", "m", "n", "o", "p", "q"}} {
				if _, err := s.SetServerTags(ctx, f.web1.ID, bad, true, t0); !errors.Is(err, ErrInvalidTag) {
					t.Fatalf("%v: %v", bad, err)
				}
			}
			if _, err := s.SetServerTags(ctx, hexID(4040), []string{"web"}, true, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing server: %v", err)
			}
			res, err := s.SetServerTags(ctx, f.web1.ID, []string{"web", "linux"}, true, t0)
			if err != nil || !slices.Equal(res.Before, []string{}) || !slices.Equal(res.After, []string{"linux", "web"}) ||
				!slices.Equal(res.Added, []string{"linux", "web"}) || len(res.Removed) != 0 {
				t.Fatalf("set: %+v %v", res, err)
			}
			res, err = s.SetServerTags(ctx, f.web1.ID, []string{"web", "edge"}, true, t0)
			if err != nil || !slices.Equal(res.Added, []string{"edge"}) || !slices.Equal(res.Removed, []string{"linux"}) {
				t.Fatalf("replace: %+v %v", res, err)
			}
		})
	}
}

func TestStoreTargetGrants(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGroupFixture(t, s)
			if _, err := s.SetServerTags(ctx, f.web1.ID, []string{"linux"}, true, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SetServerTags(ctx, f.db1.ID, []string{"linux"}, true, t0); err != nil {
				t.Fatal(err)
			}
			gg := &Grant{ID: hexID(1100), TargetType: TargetServerGroup, GroupID: f.group.ID, Account: "deploy",
				SubjectType: SubjectGroup, Subject: "dev-team", CreatedBy: "a", CreatedAt: t0}
			gt := &Grant{ID: hexID(1101), TargetType: TargetTag, Tag: "linux", Account: "app",
				SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0.Add(time.Second)}
			ge := &Grant{ID: hexID(1102), TargetType: TargetServerGroup, GroupID: f.group.ID, Account: "app",
				SubjectType: SubjectEveryone, Subject: EveryoneSubject, CreatedBy: "a", CreatedAt: t0.Add(2 * time.Second)}
			gd := &Grant{ID: hexID(1103), ServerID: f.web2.ID, Account: "deploy", SubjectType: SubjectUser, Subject: "kien",
				CreatedBy: "a", CreatedAt: t0.Add(3 * time.Second)}
			gtag := &Grant{ID: hexID(1104), TargetType: TargetTag, Tag: "unused", Account: "app",
				SubjectType: SubjectRole, Subject: "ops", CreatedBy: "a", CreatedAt: t0.Add(4 * time.Second)}
			for _, g := range []*Grant{gg, gt, ge, gd, gtag} {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatalf("%s: %v", g.ID, err)
				}
			}
			dup := *gg
			dup.ID = hexID(1105)
			if err := s.CreateGrant(ctx, &dup); !errors.Is(err, ErrExists) {
				t.Fatalf("dup group grant: %v", err)
			}
			dupT := *gt
			dupT.ID = hexID(1106)
			if err := s.CreateGrant(ctx, &dupT); !errors.Is(err, ErrExists) {
				t.Fatalf("dup tag grant: %v", err)
			}
			// Same subject/account on another target is a different grant.
			other := &Grant{ID: hexID(1107), TargetType: TargetTag, Tag: "edge", Account: "app", SubjectType: SubjectUser,
				Subject: "kien", CreatedBy: "a", CreatedAt: t0.Add(5 * time.Second)}
			if err := s.CreateGrant(ctx, other); err != nil {
				t.Fatal(err)
			}
			missing := &Grant{ID: hexID(1108), TargetType: TargetServerGroup, GroupID: hexID(4040), Account: "app",
				SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0}
			if err := s.CreateGrant(ctx, missing); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing group: %v", err)
			}
			for i, bad := range []Grant{
				{TargetType: TargetTag, Tag: "Bad Tag", Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetTag, Tag: "web*", Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetTag, Tag: "", Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetTag, Tag: "web", ServerID: f.web1.ID, Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetServerGroup, GroupID: f.group.ID, Tag: "web", Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetServerGroup, Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetServer, Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: "cluster", ServerID: f.web1.ID, Account: "app", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetTag, Tag: "web", Account: "Bad", SubjectType: SubjectUser, Subject: "kien"},
				{TargetType: TargetTag, Tag: "web", Account: "root", SubjectType: SubjectEveryone, Subject: EveryoneSubject},
				{ServerID: f.web1.ID, Account: "root", SubjectType: SubjectEveryone, Subject: EveryoneSubject},
				{TargetType: TargetTag, Tag: "web", Account: "app", SubjectType: SubjectEveryone, Subject: "kien"},
				{TargetType: TargetTag, Tag: "web", Account: "app", SubjectType: SubjectEveryone, Subject: "*"},
			} {
				bad.ID, bad.CreatedBy, bad.CreatedAt = hexID(1200+i), "a", t0
				if err := s.CreateGrant(ctx, &bad); !errors.Is(err, ErrInvalidGrant) {
					t.Fatalf("bad %d (%+v): %v", i, bad, err)
				}
			}

			// Reads fill the target fields and the group name.
			g, err := s.GetGrant(ctx, gg.ID)
			if err != nil || g.Target() != TargetServerGroup || g.GroupID != f.group.ID || g.GroupName != "web" || g.ServerID != "" {
				t.Fatalf("get: %+v %v", g, err)
			}
			if g, _ := s.GetGrant(ctx, gd.ID); g.TargetType != TargetServer || g.ServerID != f.web2.ID {
				t.Fatalf("server grant target: %+v", g)
			}
			list := func(f GrantFilter) []string {
				t.Helper()
				gs, err := s.ListGrants(ctx, f)
				if err != nil {
					t.Fatal(err)
				}
				n, err := s.CountGrants(ctx, f)
				if err != nil || n != int64(len(gs)) {
					t.Fatalf("count %d vs %d: %v", n, len(gs), err)
				}
				var ids []string
				for _, g := range gs {
					ids = append(ids, g.ID)
				}
				return ids
			}
			if got := list(GrantFilter{TargetType: TargetTag}); !slices.Equal(got, []string{gt.ID, gtag.ID, other.ID}) {
				t.Fatalf("filter tag target: %v", got)
			}
			if got := list(GrantFilter{Tag: "linux"}); !slices.Equal(got, []string{gt.ID}) {
				t.Fatalf("filter tag: %v", got)
			}
			if got := list(GrantFilter{GroupID: f.group.ID}); !slices.Equal(got, []string{gg.ID, ge.ID}) {
				t.Fatalf("filter group: %v", got)
			}
			if got := list(GrantFilter{TargetType: TargetServer}); !slices.Equal(got, []string{gd.ID}) {
				t.Fatalf("filter server target: %v", got)
			}
			if got := list(GrantFilter{ServerID: f.web1.ID}); len(got) != 0 {
				t.Fatalf("server_id filter matched target grants: %v", got)
			}
			if got := list(GrantFilter{SubjectType: SubjectEveryone}); !slices.Equal(got, []string{ge.ID}) {
				t.Fatalf("filter everyone: %v", got)
			}

			// AccessFor: one entry per covered server that has the account.
			type pair struct{ grant, server string }
			access := func(subj AccessSubjects) []pair {
				t.Helper()
				acc, err := s.AccessFor(ctx, subj, t0)
				if err != nil {
					t.Fatal(err)
				}
				acc2, err := s.AccessForRecheck(ctx, subj, t0, []string{f.web1.ID, f.web2.ID, f.db1.ID})
				if err != nil || len(acc2) != len(acc) {
					t.Fatalf("recheck %d vs %d: %v", len(acc2), len(acc), err)
				}
				var out []pair
				for _, a := range acc {
					if a.Grant.Target() == TargetServerGroup && a.Grant.GroupName != "web" {
						t.Fatalf("group name missing: %+v", a.Grant)
					}
					if !a.Grant.Covers(&a.Server) {
						t.Fatalf("store paired a server the grant does not cover: %+v", a)
					}
					out = append(out, pair{a.Grant.ID, a.Server.Name})
				}
				return out
			}
			got := access(AccessSubjects{Username: "kien", Groups: []string{"dev-team"}})
			want := []pair{{gg.ID, "web1"}, {gg.ID, "web2"}, {gt.ID, "db1"}, {gt.ID, "web1"}, {gd.ID, "web2"}}
			if !slices.Equal(got, want) {
				t.Fatalf("kien:\n got %v\nwant %v", got, want)
			}
			// Everyone grants only with subj.Everyone; web2 has no "app".
			if got := access(AccessSubjects{Username: "lan", Everyone: true}); !slices.Equal(got, []pair{{ge.ID, "web1"}}) {
				t.Fatalf("everyone: %v", got)
			}
			if got := access(AccessSubjects{Username: "lan"}); len(got) != 0 {
				t.Fatalf("not everyone: %v", got)
			}
			// A server leaving the group/tag leaves the grant's coverage.
			if _, err := s.RemoveServerGroupMember(ctx, f.group.ID, f.web2.ID, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SetServerTags(ctx, f.db1.ID, []string{}, true, t0); err != nil {
				t.Fatal(err)
			}
			got = access(AccessSubjects{Username: "kien", Groups: []string{"dev-team"}})
			want = []pair{{gg.ID, "web1"}, {gt.ID, "web1"}, {gd.ID, "web2"}}
			if !slices.Equal(got, want) {
				t.Fatalf("after removal:\n got %v\nwant %v", got, want)
			}
			// Expired target grants are not returned.
			exp := t0.Add(-time.Minute)
			old := &Grant{ID: hexID(1300), TargetType: TargetTag, Tag: "linux", Account: "app", SubjectType: SubjectUser,
				Subject: "lan", ExpiresAt: &exp, CreatedBy: "a", CreatedAt: t0}
			if err := s.CreateGrant(ctx, old); err != nil {
				t.Fatal(err)
			}
			if got := access(AccessSubjects{Username: "lan"}); len(got) != 0 {
				t.Fatalf("expired: %v", got)
			}
		})
	}
}

// Every mutation that takes a server out of a target revokes, in the same
// transaction, the live certs of the affected '<server>:<account>' within
// each grant's subject scope.
func TestStoreTargetRevocation(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGroupFixture(t, s)
			devK, devL := hexID(1401), hexID(1402)
			if _, err := s.SetServerTags(ctx, f.web1.ID, []string{"linux"}, true, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := s.SetServerTags(ctx, f.web2.ID, []string{"linux"}, true, t0); err != nil {
				t.Fatal(err)
			}
			// User grant via the group (only kien's certs), role grant via the
			// tag (everyone's certs).
			gUser := &Grant{ID: hexID(1410), TargetType: TargetServerGroup, GroupID: f.group.ID, Account: "deploy",
				SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0}
			gRole := &Grant{ID: hexID(1411), TargetType: TargetTag, Tag: "linux", Account: "app",
				SubjectType: SubjectRole, Subject: "ops", CreatedBy: "a", CreatedAt: t0}
			for _, g := range []*Grant{gUser, gRole} {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatal(err)
				}
			}
			live := t0.Add(time.Hour)
			mustCert(t, s, 1, "kien", "u1", devK, live, t0, "web1:deploy")
			mustCert(t, s, 2, "lan", "u2", devL, live, t0, "web1:deploy") // not kien: kept by user scope
			mustCert(t, s, 3, "kien", "u1", devK, live, t0, "web2:deploy")
			mustCert(t, s, 4, "lan", "u2", devL, live, t0, "web1:app")
			mustCert(t, s, 5, "lan", "u2", devL, live, t0, "web2:app")                                     // web2 has no app account
			mustCert(t, s, 6, "kien", "u1", devK, t0.Add(-time.Second), t0.Add(-time.Hour), "web2:deploy") // expired
			revoked := func() []uint64 {
				t.Helper()
				r, err := s.RevokedSerials(ctx, t0)
				if err != nil {
					t.Fatal(err)
				}
				sort.Slice(r, func(i, j int) bool { return r[i] < r[j] })
				return r
			}

			// Remove web2 from the group: kien's web2:deploy only.
			res, err := s.RemoveServerGroupMember(ctx, f.group.ID, f.web2.ID, t0)
			if err != nil || res.RevokedCerts != 1 || !slices.Equal(res.RevokedPrincipals, []string{"web2:deploy"}) {
				t.Fatalf("remove member: %+v %v", res, err)
			}
			if got := revoked(); !slices.Equal(got, []uint64{3}) {
				t.Fatalf("revoked %v", got)
			}
			// Untag web1: everyone's web1:app.
			tr, err := s.SetServerTags(ctx, f.web1.ID, []string{"edge"}, true, t0)
			if err != nil || tr.RevokedCerts != 1 || !slices.Equal(tr.RevokedPrincipals, []string{"web1:app"}) ||
				!slices.Equal(tr.Removed, []string{"linux"}) {
				t.Fatalf("untag: %+v %v", tr, err)
			}
			if got := revoked(); !slices.Equal(got, []uint64{3, 4}) {
				t.Fatalf("revoked %v", got)
			}
			// Adding a tag revokes nothing.
			if tr, err := s.SetServerTags(ctx, f.web1.ID, []string{"edge", "linux"}, true, t0); err != nil || tr.RevokedCerts != 0 || len(tr.Removed) != 0 {
				t.Fatalf("retag: %+v %v", tr, err)
			}
			mustCert(t, s, 7, "lan", "u2", devL, live, t0, "web1:app")
			// Delete the tag grant: every covered server (web1 now; web2 has
			// no app), everyone's certs.
			g, server, n, err := s.DeleteGrant(ctx, gRole.ID, t0)
			if err != nil || g.Target() != TargetTag || g.Tag != "linux" || server != "" || n != 1 {
				t.Fatalf("delete tag grant: %+v %q %d %v", g, server, n, err)
			}
			if got := revoked(); !slices.Equal(got, []uint64{3, 4, 7}) {
				t.Fatalf("revoked %v", got)
			}
			// Delete the group: its grants go, kien's web1:deploy revoked,
			// lan's kept.
			gr, gm, err := s.DeleteServerGroup(ctx, f.group.ID, t0)
			if err != nil || gr.Name != "web" || gm.RevokedCerts != 1 || !slices.Equal(gm.DeletedGrants, []string{gUser.ID}) ||
				!slices.Equal(gm.RevokedPrincipals, []string{"web1:deploy"}) {
				t.Fatalf("delete group: %+v %+v %v", gr, gm, err)
			}
			if got := revoked(); !slices.Equal(got, []uint64{1, 3, 4, 7}) {
				t.Fatalf("revoked %v", got)
			}
			if _, err := s.GetGrant(ctx, gUser.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("group grant survived: %v", err)
			}
			if sv, _ := s.GetServer(ctx, f.web1.ID); len(sv.GroupIDs) != 0 {
				t.Fatalf("membership survived: %+v", sv)
			}
			if _, _, err := s.DeleteServerGroup(ctx, f.group.ID, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second delete: %v", err)
			}
			// Deleting a group grant: device scope.
			g2 := &ServerGroup{ID: hexID(1420), Name: "g2", ServerIDs: []string{f.web1.ID}, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServerGroup(ctx, g2); err != nil {
				t.Fatal(err)
			}
			gDev := &Grant{ID: hexID(1421), TargetType: TargetServerGroup, GroupID: g2.ID, Account: "app",
				SubjectType: SubjectDevice, Subject: devL, CreatedBy: "a", CreatedAt: t0}
			if err := s.CreateGrant(ctx, gDev); err != nil {
				t.Fatal(err)
			}
			mustCert(t, s, 8, "lan", "u2", devL, live, t0, "web1:app")
			mustCert(t, s, 9, "lan", "u2", hexID(1403), live, t0, "web1:app")
			if g, _, n, err := s.DeleteGrant(ctx, gDev.ID, t0); err != nil || n != 1 || g.GroupName != "g2" {
				t.Fatalf("delete device group grant: %+v %d %v", g, n, err)
			}
			if got := revoked(); !slices.Equal(got, []uint64{1, 3, 4, 7, 8}) {
				t.Fatalf("revoked %v", got)
			}
		})
	}
}

// 0015 upgrades a database holding grants: rows keep their meaning
// (target_type server), the new constraints hold.
func TestMigration0015ServerGroupsUpgrade(t *testing.T) {
	dsn := os.Getenv("SSHTRUST_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	reset := func() {
		if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	defer reset()
	files, _ := filepath.Glob("../../migrations/*.sql")
	sort.Strings(files)
	apply := func(f string) error {
		b, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		_, err = pool.Exec(ctx, string(b))
		return err
	}
	var later []string
	for _, f := range files {
		if filepath.Base(f) >= "0015" {
			later = append(later, f)
			continue
		}
		if err := apply(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if len(later) < 1 || filepath.Base(later[0]) != "0015_server_groups_tags.sql" {
		t.Fatalf("0015 missing: %v", later)
	}
	exec := func(sql string, args ...any) error {
		_, err := pool.Exec(ctx, sql, args...)
		return err
	}
	if err := exec(`INSERT INTO servers (id, name, hostname, env) VALUES ($1, 'web', 'h', 'dev')`, hexID(1)); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO server_accounts VALUES ($1, 'app'), ($1, 'root')`, hexID(1)); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO grants (id, server_id, account, subject_type, subject, created_by) VALUES ($1, $2, 'app', $3, $4, 'a')`
	for i, g := range [][2]string{{"user", "kien"}, {"role", "ops"}} {
		if err := exec(ins, hexID(2+i), hexID(1), g[0], g[1]); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range later {
		if err := apply(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM grants WHERE target_type = 'server' AND group_id IS NULL AND tag IS NULL`).Scan(&n); err != nil || n != 2 {
		t.Fatalf("rows after upgrade: %d %v", n, err)
	}
	if err := exec(`INSERT INTO server_groups (id, name) VALUES ($1, 'g')`, hexID(10)); err != nil {
		t.Fatal(err)
	}
	insT := `INSERT INTO grants (id, server_id, group_id, tag, target_type, account, subject_type, subject, created_by)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'a')`
	ok := [][]any{
		{nil, hexID(10), nil, "server_group", "app", "user", "kien"},
		{nil, nil, "web", "tag", "app", "everyone", "everyone"},
		{hexID(1), nil, nil, "server", "app", "everyone", "everyone"},
	}
	for i, r := range ok {
		if err := exec(insT, append([]any{hexID(20 + i)}, r...)...); err != nil {
			t.Fatalf("ok %d: %v", i, err)
		}
	}
	bad := [][]any{
		{nil, nil, nil, "server", "app", "user", "x1"},                  // server target without server
		{hexID(1), hexID(10), nil, "server_group", "app", "user", "x2"}, // two targets
		{nil, nil, "Web", "tag", "app", "user", "x3"},                   // bad tag
		{nil, nil, nil, "tag", "app", "user", "x3b"},                    // tag target without tag (NULL)
		{nil, nil, "web", "cluster", "app", "user", "x4"},               // unknown target
		{nil, nil, "web", "tag", "Bad", "user", "x5"},                   // bad account
		{nil, nil, "web", "tag", "root", "everyone", "everyone"},        // everyone on root
		{nil, nil, "web", "tag", "app", "everyone", "kien"},             // everyone subject
		{hexID(1), nil, nil, "server", "root", "everyone", "everyone"},  // everyone on root
	}
	for i, r := range bad {
		if err := exec(insT, append([]any{hexID(40 + i)}, r...)...); pgCode(err) != "23514" {
			t.Fatalf("bad %d: want check violation, got %v", i, err)
		}
	}
	// Duplicate tag grant, and a group that does not exist.
	if err := exec(insT, hexID(60), nil, nil, "web", "tag", "app", "everyone", "everyone"); pgCode(err) != "23505" {
		t.Fatalf("dup tag grant: %v", err)
	}
	if err := exec(insT, hexID(61), nil, hexID(11), nil, "server_group", "app", "user", "kien"); pgCode(err) != "23503" {
		t.Fatalf("missing group: %v", err)
	}
	if err := exec(`INSERT INTO server_tags VALUES ($1, 'Web')`, hexID(1)); pgCode(err) != "23514" {
		t.Fatalf("bad server tag: %v", err)
	}
	// Deleting the group cascades its grants.
	if err := exec(`DELETE FROM server_groups WHERE id = $1`, hexID(10)); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM grants WHERE target_type = 'server_group'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("group grants after delete: %d %v", n, err)
	}
}

// allowAdd=false refuses (and rolls back) a change that would add a tag
// against the tags read inside the transaction (security review L1), and
// DeleteGrantDetail reports the revoked principals (L2).
func TestStoreTagAddGuardAndGrantDetail(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			f := newGroupFixture(t, s)
			if _, err := s.SetServerTags(ctx, f.web1.ID, []string{"edge"}, false, t0); !errors.Is(err, ErrTagAddNotAllowed) {
				t.Fatalf("add without allowAdd: %v", err)
			}
			if sv, _ := s.GetServer(ctx, f.web1.ID); len(sv.Tags) != 0 {
				t.Fatalf("refused add changed tags: %v", sv.Tags)
			}
			if _, err := s.SetServerTags(ctx, f.web1.ID, []string{"edge", "linux"}, true, t0); err != nil {
				t.Fatal(err)
			}
			// Swap: removes linux but adds web: refused as a whole.
			if _, err := s.SetServerTags(ctx, f.web1.ID, []string{"edge", "web"}, false, t0); !errors.Is(err, ErrTagAddNotAllowed) {
				t.Fatalf("swap without allowAdd: %v", err)
			}
			if res, err := s.SetServerTags(ctx, f.web1.ID, []string{"edge"}, false, t0); err != nil || !slices.Equal(res.Removed, []string{"linux"}) {
				t.Fatalf("remove only: %+v %v", res, err)
			}

			gt := &Grant{ID: hexID(1500), TargetType: TargetServerGroup, GroupID: f.group.ID, Account: "deploy",
				SubjectType: SubjectRole, Subject: "ops", CreatedBy: "a", CreatedAt: t0}
			gs := &Grant{ID: hexID(1501), ServerID: f.web1.ID, Account: "app", SubjectType: SubjectUser, Subject: "kien",
				CreatedBy: "a", CreatedAt: t0}
			for _, g := range []*Grant{gt, gs} {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatal(err)
				}
			}
			mustCert(t, s, 1, "lan", "u2", hexID(1502), t0.Add(time.Hour), t0, "web2:deploy")
			d, err := s.DeleteGrantDetail(ctx, gt.ID, t0)
			if err != nil || d.Server != "" || d.RevokedCerts != 1 || d.Grant.GroupName != "web" ||
				!slices.Equal(d.RevokedPrincipals, []string{"web1:deploy", "web2:deploy"}) {
				t.Fatalf("group grant detail: %+v %v", d, err)
			}
			d, err = s.DeleteGrantDetail(ctx, gs.ID, t0)
			if err != nil || d.Server != "web1" || !slices.Equal(d.RevokedPrincipals, []string{"web1:app"}) {
				t.Fatalf("server grant detail: %+v %v", d, err)
			}
			if _, err := s.DeleteGrantDetail(ctx, gs.ID, t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second delete: %v", err)
			}
		})
	}
}

// Security review M1: a membership added by a transaction that held the
// group row lock while DeleteGrant / DeleteServerGroup waited for it must be
// seen by their revocation. The test holds the lock in its own transaction,
// adds web2 to the group, starts the deletion (which blocks), then commits:
// the cert carrying web2:deploy must end up revoked.
func TestPostgresGroupLockSeesConcurrentMember(t *testing.T) {
	dsn := os.Getenv("SSHTRUST_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	for _, mode := range []string{"delete grant", "delete group"} {
		t.Run(mode, func(t *testing.T) {
			s := stores(t)["postgres"]
			ctx := context.Background()
			pool, err := pgxpool.New(ctx, dsn)
			if err != nil {
				t.Fatal(err)
			}
			defer pool.Close()
			f := newGroupFixture(t, s)
			if _, err := s.RemoveServerGroupMember(ctx, f.group.ID, f.web2.ID, t0); err != nil {
				t.Fatal(err)
			}
			g := &Grant{ID: hexID(1600), TargetType: TargetServerGroup, GroupID: f.group.ID, Account: "deploy",
				SubjectType: SubjectRole, Subject: "ops", CreatedBy: "a", CreatedAt: t0}
			if err := s.CreateGrant(ctx, g); err != nil {
				t.Fatal(err)
			}
			mustCert(t, s, 7, "lan", "u2", hexID(1601), t0.Add(time.Hour), t0, "web2:deploy")

			tx, err := pool.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if _, err := tx.Exec(ctx, `SELECT id FROM server_groups WHERE id=$1 FOR UPDATE`, f.group.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := tx.Exec(ctx, `INSERT INTO server_group_members (group_id, server_id) VALUES ($1,$2)`, f.group.ID, f.web2.ID); err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				if mode == "delete grant" {
					_, _, _, err := s.DeleteGrant(ctx, g.ID, t0)
					done <- err
				} else {
					_, _, err := s.DeleteServerGroup(ctx, f.group.ID, t0)
					done <- err
				}
			}()
			// Wait until the deletion is blocked on the row lock.
			deadline := time.Now().Add(10 * time.Second)
			for {
				var waiting int
				if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE NOT granted`).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting > 0 {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("deletion did not wait for the group lock: %v", err)
				default:
				}
				if time.Now().After(deadline) {
					t.Fatal("deletion never blocked")
				}
				time.Sleep(10 * time.Millisecond)
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
			rev, err := s.RevokedSerials(ctx, t0)
			if err != nil || !slices.Contains(rev, uint64(7)) {
				t.Fatalf("cert of the member added concurrently not revoked: %v %v", rev, err)
			}
		})
	}
}
