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

// Shared behavioural tests for every Store implementation. PostgreSQL runs
// only when SSHTRUST_TEST_PG_DSN points at an empty database (the test
// applies migrations/ itself and drops everything afterwards).

var t0 = time.Date(2026, 11, 26, 9, 0, 0, 0, time.UTC)

func stores(t *testing.T) map[string]Store {
	t.Helper()
	out := map[string]Store{"memory": NewMemoryStore()}
	dsn := os.Getenv("SSHTRUST_TEST_PG_DSN")
	if dsn == "" {
		return out
	}
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	reset := func() {
		if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
			t.Fatal(err)
		}
	}
	reset()
	files, _ := filepath.Glob("../../migrations/*.sql")
	sort.Strings(files)
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	pg, err := NewPostgresStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Close(); reset(); pool.Close() })
	out["postgres"] = pg
	return out
}

func hexID(n int) string {
	const h = "0123456789abcdef"
	b := []byte("00000000000000000000000000000000")
	for i := 31; n > 0 && i >= 0; i-- {
		b[i] = h[n%16]
		n /= 16
	}
	return string(b)
}

func mustDevice(t *testing.T, s Store, id, sub, user string) {
	t.Helper()
	if err := s.CreateDevice(context.Background(), &Device{ID: id, OwnerSub: sub, OwnerUsername: user, Name: "d",
		Platform: Linux, PublicKey: "k" + id, KeyProtection: KeyTPM, Status: StatusActive, CreatedAt: t0, LastSeenAt: t0}); err != nil {
		t.Fatal(err)
	}
}

func mustCert(t *testing.T, s Store, serial uint64, user, sub, dev string, until time.Time, created time.Time, principals ...string) {
	t.Helper()
	if err := s.RecordCert(context.Background(), &IssuedCert{Serial: serial, KeyID: user + "@" + dev, OwnerSub: sub,
		DeviceID: dev, Principals: principals, ValidAfter: created, ValidUntil: until, CreatedAt: created}); err != nil {
		t.Fatal(err)
	}
}

func TestStoreServersAndGrants(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sv := &Server{ID: hexID(1), Name: "sshd-1", Hostname: "localhost", Port: 2222, Env: EnvDev,
				Accounts: []string{"deploy", "ubuntu-dev"}, NodeClient: "node-a", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			dup := *sv
			dup.ID = hexID(2)
			if err := s.CreateServer(ctx, &dup); !errors.Is(err, ErrExists) {
				t.Fatalf("dup name: %v", err)
			}
			got, err := s.GetServer(ctx, sv.ID)
			if err != nil || !slices.Equal(got.Accounts, sv.Accounts) || got.Port != 2222 {
				t.Fatalf("get: %+v %v", got, err)
			}
			exp := t0.Add(time.Hour)
			g1 := &Grant{ID: hexID(10), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0}
			g2 := &Grant{ID: hexID(11), ServerID: sv.ID, Account: "ubuntu-dev", SubjectType: SubjectGroup, Subject: "dev-team", ExpiresAt: &exp, CreatedBy: "a", CreatedAt: t0.Add(time.Second)}
			for _, g := range []*Grant{g1, g2} {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatal(err)
				}
			}
			d := *g1
			d.ID = hexID(12)
			if err := s.CreateGrant(ctx, &d); !errors.Is(err, ErrExists) {
				t.Fatalf("dup grant: %v", err)
			}
			bad := *g1
			bad.ID, bad.Account = hexID(13), "root"
			if err := s.CreateGrant(ctx, &bad); !errors.Is(err, ErrNotFound) {
				t.Fatalf("grant on missing account: %v", err)
			}
			acc, err := s.AccessFor(ctx, "kien", []string{"dev-team"}, t0)
			if err != nil || len(acc) != 2 || acc[0].Server.Name != "sshd-1" || !slices.Equal(acc[0].Server.Accounts, sv.Accounts) {
				t.Fatalf("access: %+v %v", acc, err)
			}
			if acc, _ := s.AccessFor(ctx, "kien", []string{"dev-team"}, exp); len(acc) != 1 {
				t.Fatalf("expired grant returned: %+v", acc)
			}
			if acc, _ := s.AccessFor(ctx, "", []string{"Dev-Team", "dev-tea"}, t0); len(acc) != 0 {
				t.Fatalf("non-exact match: %+v", acc)
			}

			// Removing an account deletes its grants.
			upd := *sv
			upd.Accounts, upd.Hostname, upd.UpdatedAt = []string{"ubuntu-dev", "x"}, "h2", t0.Add(time.Minute)
			removed, err := s.UpdateServer(ctx, &upd)
			if err != nil || !slices.Equal(removed, []string{"deploy"}) {
				t.Fatalf("update: %v %v", removed, err)
			}
			if _, err := s.GetGrant(ctx, g1.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("grant survived: %v", err)
			}
			got, _ = s.GetServer(ctx, sv.ID)
			if got.Hostname != "h2" || !slices.Equal(got.Accounts, []string{"ubuntu-dev", "x"}) {
				t.Fatalf("after update: %+v", got)
			}
			if gs, _ := s.ListGrants(ctx, GrantFilter{ServerID: sv.ID}); len(gs) != 1 || gs[0].ID != g2.ID {
				t.Fatalf("list: %+v", gs)
			}
			dg, err := s.DeleteGrant(ctx, g2.ID)
			if err != nil || dg.Subject != "dev-team" {
				t.Fatalf("delete grant: %+v %v", dg, err)
			}
			if err := s.CreateGrant(ctx, g2); err != nil {
				t.Fatal(err)
			}
			ds, err := s.DeleteServer(ctx, sv.ID)
			if err != nil || ds.Name != "sshd-1" {
				t.Fatalf("delete server: %+v %v", ds, err)
			}
			if gs, _ := s.ListGrants(ctx, GrantFilter{}); len(gs) != 0 {
				t.Fatalf("grants survived server deletion: %+v", gs)
			}
			if _, err := s.DeleteServer(ctx, sv.ID); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second delete: %v", err)
			}
		})
	}
}

func TestStoreRevokeCertsWithPrincipal(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			devK, devA := hexID(100), hexID(101)
			mustDevice(t, s, devK, "u1", "kien")
			mustDevice(t, s, devA, "u2", "kien.a")
			mustCert(t, s, 1, "kien", "u1", devK, t0.Add(time.Hour), t0, "sshd-1:deploy", "dev-team")
			mustCert(t, s, 2, "kien.a", "u2", devA, t0.Add(time.Hour), t0, "sshd-1:deploy")
			mustCert(t, s, 3, "kien", "u1", devK, t0.Add(-time.Second), t0.Add(-time.Hour), "sshd-1:deploy") // expired
			mustCert(t, s, 4, "kien", "u1", devK, t0.Add(time.Hour), t0, "sshd-1:deploy-x")

			n, err := s.RevokeCertsWithPrincipal(ctx, "sshd-1:deploy", "kien", t0)
			if err != nil || n != 1 {
				t.Fatalf("user scoped: %d %v", n, err)
			}
			if got, _ := s.RevokedSerials(ctx, t0); !slices.Equal(got, []uint64{1}) {
				t.Fatalf("revoked %v", got)
			}
			n, _ = s.RevokeCertsWithPrincipal(ctx, "sshd-1:deploy", "", t0)
			got, _ := s.RevokedSerials(ctx, t0)
			slices.Sort(got)
			if n != 1 || !slices.Equal(got, []uint64{1, 2}) {
				t.Fatalf("all users: %d %v", n, got)
			}
			live, _ := s.LiveCertsForOwner(ctx, "u1", t0)
			if len(live) != 2 {
				t.Fatalf("live: %+v", live)
			}
		})
	}
}

func TestStoreAuditQueryAndPurge(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dev := hexID(200)
			mustDevice(t, s, dev, "u1", "kien")
			mustCert(t, s, 77, "kien", "u1", dev, t0.Add(400*24*time.Hour), t0.Add(-200*24*time.Hour), "x") // live, old
			mustCert(t, s, 78, "kien", "u1", dev, t0.Add(-199*24*time.Hour), t0.Add(-200*24*time.Hour), "x")
			add := func(at time.Time, action, user string, serial *uint64, idem string) bool {
				t.Helper()
				ok, err := s.AppendAudit(ctx, &AuditEvent{At: at, Source: SourceCA, Action: action, User: user,
					UserSub: "u-" + user, Server: "sshd-1", Serial: serial, Result: ResultOK, IdemKey: idem,
					Detail: map[string]any{"k": "v"}})
				if err != nil {
					t.Fatal(err)
				}
				return ok
			}
			s77, s78 := uint64(77), uint64(78)
			add(t0.Add(-200*24*time.Hour), "cert.issue", "kien", &s77, "") // old but cert live: kept
			add(t0.Add(-200*24*time.Hour), "cert.issue", "kien", &s78, "") // old, cert expired: purged
			add(t0.Add(-200*24*time.Hour), "grant.create", "lan", nil, "") // old: purged
			for i := 0; i < 5; i++ {
				add(t0.Add(time.Duration(i)*time.Minute), "ssh.login", "kien", nil, "")
			}
			add(t0, "grant.delete", "lan", nil, "")
			if !add(t0, "ssh.login_failed", "lan", nil, "k1") || add(t0, "ssh.login_failed", "lan", nil, "k1") {
				t.Fatal("idempotency key not honoured")
			}

			page, err := s.QueryAudit(ctx, AuditFilter{User: "kien", Actions: []string{"ssh.login"}, Limit: 2})
			if err != nil || len(page) != 2 || !page[0].At.After(page[1].At) || page[0].Detail["k"] != "v" {
				t.Fatalf("page1: %+v %v", page, err)
			}
			var all []*AuditEvent
			f := AuditFilter{User: "kien", Actions: []string{"ssh."}, Limit: 2}
			for {
				p, _ := s.QueryAudit(ctx, f)
				all = append(all, p...)
				if len(p) < 2 {
					break
				}
				f.After = &Cursor{At: p[len(p)-1].At, ID: uint64(p[len(p)-1].ID)}
			}
			if len(all) != 5 {
				t.Fatalf("paged %d events", len(all))
			}
			if p, _ := s.QueryAudit(ctx, AuditFilter{Actions: []string{"grant."}, Limit: 10}); len(p) != 2 {
				t.Fatalf("prefix: %d", len(p))
			}
			if p, _ := s.QueryAudit(ctx, AuditFilter{Actions: []string{"ssh_login."}, Limit: 10}); len(p) != 0 {
				t.Fatalf("underscore must not be a wildcard: %d", len(p))
			}
			if p, _ := s.QueryAudit(ctx, AuditFilter{Serial: &s77, Limit: 10}); len(p) != 1 {
				t.Fatalf("serial: %d", len(p))
			}
			if p, _ := s.QueryAudit(ctx, AuditFilter{From: t0.Add(time.Minute), To: t0.Add(3 * time.Minute), Limit: 10}); len(p) != 2 {
				t.Fatalf("time range: %d", len(p))
			}

			if _, err := s.PurgeAudit(ctx, t0.Add(-90*24*time.Hour), t0); err != nil {
				t.Fatal(err)
			}
			old, _ := s.QueryAudit(ctx, AuditFilter{To: t0.Add(-100 * 24 * time.Hour), Limit: 10})
			if len(old) != 1 || old[0].Serial == nil || *old[0].Serial != 77 {
				t.Fatalf("purge kept %+v", old)
			}
			if _, err := s.GetCert(ctx, 78); !errors.Is(err, ErrNotFound) {
				t.Fatalf("expired cert record not purged: %v", err)
			}
			if c, err := s.GetCert(ctx, 77); err != nil || c.KeyID != "kien@"+dev {
				t.Fatalf("live cert purged: %+v %v", c, err)
			}
			if p, _ := s.QueryAudit(ctx, AuditFilter{Limit: 100}); len(p) != 8 {
				t.Fatalf("recent events: %d", len(p))
			}
		})
	}
}

func TestStoreListCerts(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			devK, devL := hexID(300), hexID(301)
			mustDevice(t, s, devK, "u1", "kien")
			mustDevice(t, s, devL, "u2", "lan")
			mustCert(t, s, 10, "kien", "u1", devK, t0.Add(time.Hour), t0.Add(-time.Minute), "sshd-1:deploy")
			mustCert(t, s, 11, "kien", "u1", devK, t0.Add(-time.Second), t0.Add(-2*time.Minute), "db1:app")
			mustCert(t, s, 12, "lan", "u2", devL, t0.Add(time.Hour), t0, "sshd-10:x", "dev-team")
			if cs, _ := s.ListCerts(ctx, CertFilter{Username: "kien", Limit: 10}); len(cs) != 2 || cs[0].Serial != 10 {
				t.Fatalf("user: %+v", cs)
			}
			if cs, _ := s.ListCerts(ctx, CertFilter{Server: "sshd-1", Limit: 10}); len(cs) != 1 || cs[0].Serial != 10 {
				t.Fatalf("server must match whole name: %+v", cs)
			}
			if cs, _ := s.ListCerts(ctx, CertFilter{ActiveAt: t0, Limit: 10}); len(cs) != 2 {
				t.Fatalf("active: %+v", cs)
			}
			cs, _ := s.ListCerts(ctx, CertFilter{Limit: 2})
			if len(cs) != 2 || cs[0].Serial != 12 {
				t.Fatalf("order: %+v", cs)
			}
			rest, _ := s.ListCerts(ctx, CertFilter{Limit: 2, After: &Cursor{At: cs[1].CreatedAt, ID: cs[1].Serial}})
			if len(rest) != 1 || rest[0].Serial != 11 {
				t.Fatalf("cursor: %+v", rest)
			}
		})
	}
}

func TestCursorRoundTrip(t *testing.T) {
	c := Cursor{At: t0.Add(123 * time.Nanosecond), ID: 1<<64 - 1}
	got, err := ParseCursor(c.Encode())
	if err != nil || !got.At.Equal(c.At) || got.ID != c.ID {
		t.Fatalf("%+v %v", got, err)
	}
	for _, bad := range []string{"", "!!", "bm90LWEtY3Vyc29y", "MTIzLg"} {
		if _, err := ParseCursor(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}
