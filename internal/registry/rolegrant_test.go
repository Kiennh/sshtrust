package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

func TestValidRoleNameAndReserved(t *testing.T) {
	for _, ok := range []string{"ssh-ops", "A", "dba.v2", "a_b-c.d", strings.Repeat("r", 128)} {
		if !ValidRoleName(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", "-x", ".x", "_x", "a b", "a/b", "client:role", "a*", "ä", "a\n", strings.Repeat("r", 129)} {
		if ValidRoleName(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, r := range []string{"offline_access", "OFFLINE_ACCESS", "uma_authorization", "default-roles-evg", "Default-Roles-Master"} {
		if !ReservedRole(r) {
			t.Errorf("%q not reserved", r)
		}
	}
	for _, r := range []string{"offline", "default-roles", "my-default-roles-x", "ssh-ops"} {
		if ReservedRole(r) {
			t.Errorf("%q reserved", r)
		}
	}
}

func TestStoreRoleGrants(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			devA := hexID(900)
			mustDevice(t, s, devA, "u1", "kien")
			sv := &Server{ID: hexID(901), Name: "web", Hostname: "h", Port: 22, Env: EnvDev,
				Accounts: []string{"app", "deploy"}, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			gr := &Grant{ID: hexID(902), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectRole, Subject: "ssh-ops", CreatedBy: "a", CreatedAt: t0}
			gg := &Grant{ID: hexID(903), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectGroup, Subject: "ssh-ops", CreatedBy: "a", CreatedAt: t0.Add(time.Second)}
			for _, g := range []*Grant{gr, gg} {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatalf("%s: %v", g.SubjectType, err)
				}
			}
			// Duplicate (server, account, subject_type, subject).
			dup := *gr
			dup.ID = hexID(904)
			if err := s.CreateGrant(ctx, &dup); !errors.Is(err, ErrExists) {
				t.Fatalf("dup role grant: %v", err)
			}
			for i, subj := range []string{"", "a b", "client:role", "a/b", "-x", strings.Repeat("r", 129),
				"offline_access", "Uma_Authorization", "default-roles-evg", "DEFAULT-ROLES-master"} {
				bad := &Grant{ID: hexID(910 + i), ServerID: sv.ID, Account: "app", SubjectType: SubjectRole, Subject: subj, CreatedBy: "a", CreatedAt: t0}
				if err := s.CreateGrant(ctx, bad); !errors.Is(err, ErrInvalidGrant) {
					t.Fatalf("invalid role grant %q accepted: %v", subj, err)
				}
			}

			// Role and group grants of the same name are separate subjects.
			acc, err := s.AccessFor(ctx, AccessSubjects{Username: "kien", Roles: []string{"ssh-ops"}}, t0)
			if err != nil || len(acc) != 1 || acc[0].Grant.ID != gr.ID || acc[0].Server.Name != "web" {
				t.Fatalf("roles: %+v %v", acc, err)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: "kien", Groups: []string{"ssh-ops"}}, t0); len(acc) != 1 || acc[0].Grant.ID != gg.ID {
				t.Fatalf("groups: %+v", acc)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: "ssh-ops", DeviceID: devA}, t0); len(acc) != 0 {
				t.Fatalf("username = role name matched: %+v", acc)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Roles: []string{"SSH-OPS", "ssh-op", "ssh-*"}}, t0); len(acc) != 0 {
				t.Fatalf("non-exact role match: %+v", acc)
			}
			if acc, _ := s.AccessForRecheck(ctx, AccessSubjects{Roles: []string{"ssh-ops"}, Groups: []string{"ssh-ops"}}, t0, []string{sv.ID}); len(acc) != 2 {
				t.Fatalf("recheck: %+v", acc)
			}

			// Filter by subject_type=role.
			gs, err := s.ListGrants(ctx, GrantFilter{SubjectType: SubjectRole})
			if err != nil || len(gs) != 1 || gs[0].ID != gr.ID {
				t.Fatalf("list role: %+v %v", gs, err)
			}
			if n, err := s.CountGrants(ctx, GrantFilter{SubjectType: SubjectRole, Subject: "ssh-ops"}); err != nil || n != 1 {
				t.Fatalf("count role: %d %v", n, err)
			}

			// Deleting a role grant revokes everyone's live certs with the
			// principal (membership lives in Keycloak), like a group grant.
			mustCert(t, s, 41, "kien", "u1", devA, t0.Add(time.Hour), t0, "web:deploy")
			mustCert(t, s, 42, "lan", "u2", hexID(905), t0.Add(time.Hour), t0, "web:deploy")
			mustCert(t, s, 43, "lan", "u2", hexID(905), t0.Add(time.Hour), t0, "web:app")
			g, server, n, err := s.DeleteGrant(ctx, gr.ID, t0)
			if err != nil || g.SubjectType != SubjectRole || server != "web" || n != 2 {
				t.Fatalf("delete: %+v %q %d %v", g, server, n, err)
			}
			rev, _ := s.RevokedSerials(ctx, t0)
			if !slices.Equal(rev, []uint64{41, 42}) {
				t.Fatalf("revoked %v", rev)
			}
		})
	}
}

// 0014 upgrades a database holding user/group/device grants: rows are kept,
// role grants become possible, malformed and reserved role subjects are
// refused, and the device subject check of 0008 still holds.
func TestMigration0014RoleGrantsUpgrade(t *testing.T) {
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
		if filepath.Base(f) >= "0014" {
			later = append(later, f)
			continue
		}
		if err := apply(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if len(later) < 1 || filepath.Base(later[0]) != "0014_grants_role.sql" {
		t.Fatalf("0014 missing: %v", later)
	}
	exec := func(sql string, args ...any) error {
		_, err := pool.Exec(ctx, sql, args...)
		return err
	}
	if err := exec(`INSERT INTO servers (id, name, hostname, env) VALUES ($1, 'web', 'h', 'dev')`, hexID(1)); err != nil {
		t.Fatal(err)
	}
	if err := exec(`INSERT INTO server_accounts VALUES ($1, 'app')`, hexID(1)); err != nil {
		t.Fatal(err)
	}
	ins := `INSERT INTO grants (id, server_id, account, subject_type, subject, created_by) VALUES ($1, $2, 'app', $3, $4, 'a')`
	for i, g := range [][2]string{{"user", "kien"}, {"group", "ssh-ops"}, {"device", hexID(9)}} {
		if err := exec(ins, hexID(2+i), hexID(1), g[0], g[1]); err != nil {
			t.Fatal(err)
		}
	}
	if err := exec(ins, hexID(5), hexID(1), "role", "ssh-ops"); pgCode(err) != "23514" {
		t.Fatalf("role grant before 0014: %v", err)
	}
	for _, f := range later {
		if err := apply(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM grants`).Scan(&n); err != nil || n != 3 {
		t.Fatalf("rows after upgrade: %d %v", n, err)
	}
	if err := exec(ins, hexID(5), hexID(1), "role", "ssh-ops"); err != nil {
		t.Fatalf("role grant after 0014: %v", err)
	}
	for i, bad := range [][2]string{
		{"role", ""}, {"role", "a b"}, {"role", "client:role"}, {"role", strings.Repeat("r", 129)},
		{"role", "offline_access"}, {"role", "UMA_AUTHORIZATION"}, {"role", "default-roles-evg"},
		{"device", "kien"}, {"robot", "x"},
	} {
		if err := exec(ins, hexID(10+i), hexID(1), bad[0], bad[1]); pgCode(err) != "23514" {
			t.Fatalf("%v: want check violation, got %v", bad, err)
		}
	}
}
