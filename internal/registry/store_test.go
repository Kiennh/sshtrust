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
			acc, err := s.AccessFor(ctx, AccessSubjects{Username: "kien", Groups: []string{"dev-team"}}, t0)
			if err != nil || len(acc) != 2 || acc[0].Server.Name != "sshd-1" || !slices.Equal(acc[0].Server.Accounts, sv.Accounts) {
				t.Fatalf("access: %+v %v", acc, err)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Username: "kien", Groups: []string{"dev-team"}}, exp); len(acc) != 1 {
				t.Fatalf("expired grant returned: %+v", acc)
			}
			if acc, _ := s.AccessFor(ctx, AccessSubjects{Groups: []string{"Dev-Team", "dev-tea"}}, t0); len(acc) != 0 {
				t.Fatalf("non-exact match: %+v", acc)
			}

			// Removing an account deletes its grants.
			upd := *sv
			upd.Accounts, upd.Hostname, upd.UpdatedAt = []string{"ubuntu-dev", "x"}, "h2", t0.Add(time.Minute)
			res, err := s.UpdateServer(ctx, &upd, t0, nil)
			if err != nil || !slices.Equal(res.RemovedAccounts, []string{"deploy"}) || !slices.Equal(res.DeletedGrants, []string{g1.ID}) {
				t.Fatalf("update: %+v %v", res, err)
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
			dg, srvName, _, err := s.DeleteGrant(ctx, g2.ID, t0)
			if err != nil || dg.Subject != "dev-team" || srvName != "sshd-1" {
				t.Fatalf("delete grant: %+v %q %v", dg, srvName, err)
			}
			if err := s.CreateGrant(ctx, g2); err != nil {
				t.Fatal(err)
			}
			ds, dres, err := s.DeleteServer(ctx, sv.ID, t0)
			if err != nil || ds.Name != "sshd-1" || !slices.Equal(dres.DeletedGrants, []string{g2.ID}) {
				t.Fatalf("delete server: %+v %+v %v", ds, dres, err)
			}
			if gs, _ := s.ListGrants(ctx, GrantFilter{}); len(gs) != 0 {
				t.Fatalf("grants survived server deletion: %+v", gs)
			}
			if _, _, err := s.DeleteServer(ctx, sv.ID, t0); !errors.Is(err, ErrNotFound) {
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

func TestStoreNodeClientUnique(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a := &Server{ID: hexID(400), Name: "dev1", Hostname: "h", Port: 22, Env: EnvDev, NodeClient: "node-a", CreatedAt: t0, UpdatedAt: t0}
			b := &Server{ID: hexID(401), Name: "prod1", Hostname: "h", Port: 22, Env: EnvProd, NodeClient: "node-a", CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, a); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateServer(ctx, b); !errors.Is(err, ErrNodeClientInUse) {
				t.Fatalf("shared node_client accepted: %v", err)
			}
			b.NodeClient = ""
			if err := s.CreateServer(ctx, b); err != nil {
				t.Fatal(err)
			}
			c := &Server{ID: hexID(402), Name: "other", Hostname: "h", Port: 22, Env: EnvDev, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, c); err != nil {
				t.Fatalf("two empty node_clients must be allowed: %v", err)
			}
			b.NodeClient = "node-a"
			if _, err := s.UpdateServer(ctx, b, t0, nil); !errors.Is(err, ErrNodeClientInUse) {
				t.Fatalf("update to shared node_client: %v", err)
			}
			a.Hostname = "h2" // keeping its own node_client is fine
			if _, err := s.UpdateServer(ctx, a, t0, nil); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// Deleting/narrowing access and revoking the affected certs commit together.
func TestStoreMutationsRevokeAtomically(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			dev := hexID(500)
			mustDevice(t, s, dev, "u1", "kien")
			sv := &Server{ID: hexID(501), Name: "web", Hostname: "h", Port: 22, Env: EnvDev,
				Accounts: []string{"app", "deploy", "ops"}, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			g := &Grant{ID: hexID(502), ServerID: sv.ID, Account: "app", SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0}
			if err := s.CreateGrant(ctx, g); err != nil {
				t.Fatal(err)
			}
			mustCert(t, s, 1, "kien", "u1", dev, t0.Add(time.Hour), t0, "web:app")
			mustCert(t, s, 2, "kien", "u1", dev, t0.Add(time.Hour), t0, "web:deploy")
			mustCert(t, s, 3, "kien", "u1", dev, t0.Add(time.Hour), t0, "web:ops")
			mustCert(t, s, 4, "kien", "u1", dev, t0.Add(time.Hour), t0, "dev-team")

			_, srvName, n, err := s.DeleteGrant(ctx, g.ID, t0)
			if err != nil || srvName != "web" || n != 1 {
				t.Fatalf("delete grant: %q %d %v", srvName, n, err)
			}
			// Remove "deploy" and let the plan revoke "ops" too.
			upd := *sv
			upd.Accounts = []string{"app", "ops"}
			res, err := s.UpdateServer(ctx, &upd, t0, func(before, after *Server) []string {
				if before.Name != "web" || after.HasAccount("deploy") {
					t.Errorf("plan got before=%+v after=%+v", before, after)
				}
				return []string{"ops"}
			})
			if err != nil || res.RevokedCerts != 2 || !slices.Equal(res.RevokedAccounts, []string{"deploy", "ops"}) {
				t.Fatalf("update: %+v %v", res, err)
			}
			got, _ := s.RevokedSerials(ctx, t0)
			slices.Sort(got)
			if !slices.Equal(got, []uint64{1, 2, 3}) {
				t.Fatalf("revoked %v", got)
			}
			if err := s.RevokeSerial(ctx, 4); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.RevokedSerials(ctx, t0); len(got) != 4 {
				t.Fatalf("RevokeSerial: %v", got)
			}
			if err := s.RevokeSerial(ctx, 999); err != nil {
				t.Fatalf("unknown serial: %v", err)
			}
		})
	}
}

func TestStoreAuditCursorAt(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for i := 0; i < 5; i++ {
				if _, err := s.AppendAudit(ctx, &AuditEvent{At: t0.Add(time.Duration(i) * time.Second), Source: SourceCA, Action: "cert.deny", Result: ResultDenied}); err != nil {
					t.Fatal(err)
				}
			}
			c, err := s.AuditCursorAt(ctx, AuditFilter{Actions: []string{"cert."}}, 1)
			if err != nil || !c.At.Equal(t0.Add(3*time.Second)) {
				t.Fatalf("%+v %v", c, err)
			}
			if _, err := s.AuditCursorAt(ctx, AuditFilter{}, 5); !errors.Is(err, ErrNotFound) {
				t.Fatalf("past end: %v", err)
			}
		})
	}
}

// Migration 0005 must refuse to run over servers sharing a node_client.
func TestMigration0005RejectsSharedNodeClient(t *testing.T) {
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
	var m5 string
	for _, f := range files {
		if filepath.Base(f) >= "0005" {
			if strings.HasPrefix(filepath.Base(f), "0005") {
				m5 = f
			}
			continue
		}
		b, _ := os.ReadFile(f)
		if _, err := pool.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if _, err := pool.Exec(ctx, `INSERT INTO servers (id, name, hostname, env, node_client) VALUES
		($1, 'dev1', 'h', 'dev', 'node-a'), ($2, 'prod1', 'h', 'prod', 'node-a')`, hexID(1), hexID(2)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(m5)
	_, err = pool.Exec(ctx, string(b))
	if err == nil || !strings.Contains(err.Error(), "node-a: dev1, prod1") {
		t.Fatalf("0005 must abort with the offending servers, got %v", err)
	}
	if _, err := pool.Exec(ctx, `UPDATE servers SET node_client = '' WHERE name = 'prod1'`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(b)); err != nil {
		t.Fatalf("0005 after fix: %v", err)
	}
}

// The sign re-check must wait for an in-flight mutation of the same server
// and then see its effect (READ COMMITTED alone would not guarantee it).
func TestRecheckWaitsForServerMutation(t *testing.T) {
	dsn := os.Getenv("SSHTRUST_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	s := stores(t)["postgres"].(*PostgresStore)
	ctx := context.Background()
	sv := &Server{ID: hexID(600), Name: "web", Hostname: "h", Port: 22, Env: EnvDev, Accounts: []string{"app"}, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateServer(ctx, sv); err != nil {
		t.Fatal(err)
	}
	g := &Grant{ID: hexID(601), ServerID: sv.ID, Account: "app", SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0}
	if err := s.CreateGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	// A mutation holding the exclusive lock, grant deleted but not committed.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := lockServerTx(ctx, tx, sv.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM grants WHERE id=$1`, g.ID); err != nil {
		t.Fatal(err)
	}
	type result struct {
		acc []Access
		err error
	}
	done := make(chan result, 1)
	go func() {
		acc, err := s.AccessForRecheck(ctx, AccessSubjects{Username: "kien"}, t0, []string{sv.ID})
		done <- result{acc, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("re-check did not wait for the lock: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || len(r.acc) != 0 {
			t.Fatalf("re-check after commit must see the deletion: %+v %v", r.acc, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("re-check still blocked after commit")
	}
	// Other servers are not blocked.
	tx2, _ := s.db.Begin(ctx)
	defer tx2.Rollback(ctx)
	_ = lockServerTx(ctx, tx2, hexID(999), false)
	if _, err := s.AccessForRecheck(ctx, AccessSubjects{Username: "kien"}, t0, []string{sv.ID}); err != nil {
		t.Fatal(err)
	}
}

// Approval is pending -> active only, atomically: a revoked device can never
// be re-activated by a concurrent or late approval.
func TestStoreTransitionDeviceStatus(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			mustDevice(t, s, hexID(700), "u1", "kien") // active
			if err := s.TransitionDeviceStatus(ctx, hexID(700), StatusPending, StatusActive); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("active device: %v", err)
			}
			if err := s.SetDeviceStatus(ctx, hexID(700), StatusRevoked); err != nil {
				t.Fatal(err)
			}
			if err := s.TransitionDeviceStatus(ctx, hexID(700), StatusPending, StatusActive); !errors.Is(err, ErrWrongStatus) {
				t.Fatalf("revoked device: %v", err)
			}
			if d, _ := s.GetDevice(ctx, hexID(700)); d.Status != StatusRevoked {
				t.Fatalf("status = %s", d.Status)
			}
			if err := s.SetDeviceStatus(ctx, hexID(700), StatusPending); err != nil {
				t.Fatal(err)
			}
			if err := s.TransitionDeviceStatus(ctx, hexID(700), StatusPending, StatusActive); err != nil {
				t.Fatalf("pending device: %v", err)
			}
			if d, _ := s.GetDevice(ctx, hexID(700)); d.Status != StatusActive {
				t.Fatalf("status = %s", d.Status)
			}
			if err := s.TransitionDeviceStatus(ctx, hexID(701), StatusPending, StatusActive); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown device: %v", err)
			}
		})
	}
}
