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

func TestStoreDeviceGrants(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			devA, devB := hexID(800), hexID(801)
			mustDevice(t, s, devA, "u1", "kien")
			mustDevice(t, s, devB, "u1", "kien") // same owner
			sv := &Server{ID: hexID(802), Name: "web", Hostname: "h", Port: 22, Env: EnvDev,
				Accounts: []string{"app", "deploy"}, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			gd := &Grant{ID: hexID(803), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectDevice, Subject: devA, CreatedBy: "a", CreatedAt: t0}
			gg := &Grant{ID: hexID(804), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectGroup, Subject: "ops", CreatedBy: "a", CreatedAt: t0}
			for _, g := range []*Grant{gd, gg} {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatal(err)
				}
			}
			for _, bad := range []*Grant{
				{ID: hexID(805), ServerID: sv.ID, Account: "app", SubjectType: SubjectDevice, Subject: "not-a-device", CreatedBy: "a", CreatedAt: t0},
				{ID: hexID(806), ServerID: sv.ID, Account: "app", SubjectType: SubjectDevice, Subject: "ABCDEF0123456789ABCDEF0123456789", CreatedBy: "a", CreatedAt: t0},
				{ID: hexID(807), ServerID: sv.ID, Account: "app", SubjectType: "robot", Subject: "x", CreatedBy: "a", CreatedAt: t0},
			} {
				if err := s.CreateGrant(ctx, bad); !errors.Is(err, ErrInvalidGrant) {
					t.Fatalf("invalid grant %+v accepted: %v", bad, err)
				}
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: "kien", DeviceID: devA}, t0); len(acc) != 1 || acc[0].Grant.ID != gd.ID {
				t.Fatalf("device A: %+v", acc)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: "kien", DeviceID: devB}, t0); len(acc) != 0 {
				t.Fatalf("device B got A's grant: %+v", acc)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: "kien"}, t0); len(acc) != 0 {
				t.Fatalf("no device got a device grant: %+v", acc)
			}
			// A user named like the device does not match a device grant.
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: devA}, t0); len(acc) != 0 {
				t.Fatalf("username = device ID matched: %+v", acc)
			}
			if acc, _ := s.AccessForRecheck(ctx, AccessSubjects{Username: "kien", Groups: []string{"ops"}, DeviceID: devA}, t0, []string{sv.ID}); len(acc) != 2 {
				t.Fatalf("recheck: %+v", acc)
			}

			// Both devices hold a live cert with web:deploy (B through the
			// group grant). Deleting A's device grant revokes only A's.
			mustCert(t, s, 31, "kien", "u1", devA, t0.Add(time.Hour), t0, "web:deploy")
			mustCert(t, s, 32, "kien", "u1", devB, t0.Add(time.Hour), t0, "web:deploy")
			mustCert(t, s, 33, "kien", "u1", devA, t0.Add(time.Hour), t0, "web:app")
			g, srvName, n, err := s.DeleteGrant(ctx, gd.ID, t0)
			if err != nil || srvName != "web" || n != 1 || g.SubjectType != SubjectDevice || g.Subject != devA {
				t.Fatalf("delete device grant: %+v %q %d %v", g, srvName, n, err)
			}
			if got, _ := s.RevokedSerials(ctx, t0); !slices.Equal(got, []uint64{31}) {
				t.Fatalf("revoked %v", got)
			}
		})
	}
}

func TestStoreListGrantsPaged(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sv := &Server{ID: hexID(900), Name: "web", Hostname: "h", Port: 22, Env: EnvDev,
				Accounts: []string{"a0", "a1", "a2", "a3", "a4", "a5", "a6"}, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			// 7 grants; 3 share one created_at (order falls back to id), and
			// IDs are deliberately not in created_at order.
			ats := []time.Duration{3, 1, 1, 1, 2, 5, 4}
			var want []string
			for i, d := range ats {
				st, subj := SubjectUser, "kien"
				if i%2 == 1 {
					st, subj = SubjectDevice, hexID(950)
				}
				g := &Grant{ID: hexID(920 - i), ServerID: sv.ID, Account: "a" + string(rune('0'+i)), SubjectType: st,
					Subject: subj, CreatedBy: "a", CreatedAt: t0.Add(d * time.Second)}
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatal(err)
				}
			}
			all, err := s.ListGrants(ctx, GrantFilter{})
			if err != nil || len(all) != 7 {
				t.Fatalf("all: %d %v", len(all), err)
			}
			for _, g := range all {
				want = append(want, g.ID)
			}
			// created_at ascending, then id.
			if all[0].ID != hexID(917) || all[1].ID != hexID(918) || all[2].ID != hexID(919) || all[6].ID != hexID(915) {
				t.Fatalf("order: %v", want)
			}
			page := func(f GrantFilter, limit int) []string {
				t.Helper()
				var ids []string
				f.Limit = limit
				for i := 0; i < 20; i++ {
					gs, err := s.ListGrants(ctx, f)
					if err != nil {
						t.Fatal(err)
					}
					for _, g := range gs {
						ids = append(ids, g.ID)
					}
					if len(gs) < limit {
						return ids
					}
					last := gs[len(gs)-1]
					// Round-trip through the opaque form, as the API does.
					c, err := ParseGrantCursor(GrantCursor{CreatedAt: last.CreatedAt, ID: last.ID}.Encode())
					if err != nil {
						t.Fatal(err)
					}
					f.After = c
				}
				t.Fatal("pagination does not terminate")
				return nil
			}
			for _, limit := range []int{1, 2, 3, 7, 10} {
				if got := page(GrantFilter{}, limit); !slices.Equal(got, want) {
					t.Fatalf("limit %d: %v want %v", limit, got, want)
				}
			}
			var wantDev []string
			for _, g := range all {
				if g.SubjectType == SubjectDevice {
					wantDev = append(wantDev, g.ID)
				}
			}
			if got := page(GrantFilter{SubjectType: SubjectDevice, Subject: hexID(950)}, 2); len(wantDev) != 3 || !slices.Equal(got, wantDev) {
				t.Fatalf("filtered: %v want %v", got, wantDev)
			}
			if n, err := s.CountGrants(ctx, GrantFilter{SubjectType: SubjectDevice, Limit: 1, After: &GrantCursor{CreatedAt: t0.Add(time.Hour), ID: hexID(1)}}); err != nil || n != 3 {
				t.Fatalf("count (After/Limit ignored): %d %v", n, err)
			}
			if n, _ := s.CountGrants(ctx, GrantFilter{}); n != 7 {
				t.Fatalf("count all: %d", n)
			}
			if n, _ := s.CountGrants(ctx, GrantFilter{ServerID: hexID(1)}); n != 0 {
				t.Fatalf("count none: %d", n)
			}
			// After the last row: empty page.
			last := all[6]
			if gs, _ := s.ListGrants(ctx, GrantFilter{Limit: 5, After: &GrantCursor{CreatedAt: last.CreatedAt, ID: last.ID}}); len(gs) != 0 {
				t.Fatalf("past the end: %+v", gs)
			}
		})
	}
}

func TestGrantCursorStrict(t *testing.T) {
	c := GrantCursor{CreatedAt: t0.Add(123 * time.Microsecond), ID: hexID(42)}
	got, err := ParseGrantCursor(c.Encode())
	if err != nil || !got.CreatedAt.Equal(c.CreatedAt) || got.ID != c.ID {
		t.Fatalf("%+v %v", got, err)
	}
	enc := func(s string) string { return GrantCursor{}.encodeRaw(s) }
	for _, bad := range []string{
		"", "!!", "====", c.Encode() + "=", c.Encode() + "A",
		enc("g1.123"),                                // no id
		enc("g2.123." + hexID(1)),                    // unknown version
		enc("g1.-5." + hexID(1)),                     // negative
		enc("g1.+5." + hexID(1)),                     // non-canonical
		enc("g1.05." + hexID(1)),                     // non-canonical
		enc("g1.5." + hexID(1) + "x"),                // bad id
		enc("g1.5.ABCDEF0123456789ABCDEF0123456789"), // uppercase id
		enc("g1.99999999999999999999." + hexID(1)),   // overflow
		enc("g1.5." + hexID(1) + ".7"),               // trailing field
	} {
		if _, err := ParseGrantCursor(bad); !errors.Is(err, ErrBadCursor) {
			t.Errorf("accepted %q", bad)
		}
	}
}

// 0008/0009 upgrade a database holding user/group grants: rows are kept,
// device grants become possible, malformed device subjects are refused.
func TestMigration0008DeviceGrantsUpgrade(t *testing.T) {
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
		if filepath.Base(f) >= "0008" {
			later = append(later, f)
			continue
		}
		if err := apply(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if len(later) < 2 {
		t.Fatalf("0008/0009 missing: %v", later)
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
	if err := exec(ins, hexID(2), hexID(1), "user", "kien"); err != nil {
		t.Fatal(err)
	}
	if err := exec(ins, hexID(3), hexID(1), "device", hexID(9)); err == nil {
		t.Fatal("device grant accepted before 0008")
	}
	for _, f := range later {
		if err := apply(f); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM grants`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("rows after upgrade: %d %v", n, err)
	}
	if err := exec(ins, hexID(3), hexID(1), "device", hexID(9)); err != nil {
		t.Fatalf("device grant after 0008: %v", err)
	}
	for i, bad := range [][2]string{{"device", "kien"}, {"device", "ABCDEF0123456789ABCDEF0123456789"}, {"robot", "x"}} {
		if err := exec(ins, hexID(10+i), hexID(1), bad[0], bad[1]); pgCode(err) != "23514" {
			t.Fatalf("%v: want check violation, got %v", bad, err)
		}
	}
}
