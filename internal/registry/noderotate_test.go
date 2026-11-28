package registry

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

// R2-01: RotateNodeClient records the mark and revokes the client's live host
// certs together; the mark only moves forward, survives edits that keep the
// client, and is cleared when node_client changes.
func TestStoreRotateNodeClient(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			live := t0.Add(24 * time.Hour)
			sv := mustServer(t, s, 1, "db1", "node-db1")
			mustServer(t, s, 2, "web", "node-web")
			mustHostCert(t, s, 10, "node-db1", live, "db1")
			mustHostCert(t, s, 11, "node-db1", t0.Add(-time.Minute), "db1") // expired
			mustHostCert(t, s, 12, "node-web", live, "web")
			mark := func() time.Time {
				t.Helper()
				got, err := s.GetServer(ctx, sv.ID)
				if err != nil {
					t.Fatal(err)
				}
				svs, err := s.ListServers(ctx)
				if err != nil {
					t.Fatal(err)
				}
				for _, o := range svs {
					if o.ID == sv.ID && !o.NodeClientRotatedAt.Equal(got.NodeClientRotatedAt) {
						t.Fatalf("ListServers %v != GetServer %v", o.NodeClientRotatedAt, got.NodeClientRotatedAt)
					}
				}
				return got.NodeClientRotatedAt
			}
			if !mark().IsZero() {
				t.Fatalf("fresh server has a mark: %v", mark())
			}

			// Wrong client, empty client, missing server: ErrNotFound, nothing changes.
			for _, c := range []struct{ id, client string }{{sv.ID, "node-web"}, {sv.ID, ""}, {hexID(99), "node-db1"}} {
				if n, err := s.RotateNodeClient(ctx, c.id, c.client, t0); !errors.Is(err, ErrNotFound) || n != 0 {
					t.Fatalf("%+v: n=%d err=%v", c, n, err)
				}
			}
			if len(hostSerials(t, s, t0)) != 0 || !mark().IsZero() {
				t.Fatal("a refused rotation changed something")
			}

			n, err := s.RotateNodeClient(ctx, sv.ID, "node-db1", t0)
			if err != nil || n != 1 {
				t.Fatalf("rotate: n=%d err=%v", n, err)
			}
			if got := mark(); !got.Equal(t0) {
				t.Fatalf("mark %v, want %v", got, t0)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{10}) {
				t.Fatalf("revoked %v, want only the live cert of node-db1", got)
			}
			// Earlier time: the mark does not move back.
			if _, err := s.RotateNodeClient(ctx, sv.ID, "node-db1", t0.Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
			if got := mark(); !got.Equal(t0) {
				t.Fatalf("mark moved back to %v", got)
			}
			// Later time: moves forward.
			if _, err := s.RotateNodeClient(ctx, sv.ID, "node-db1", t0.Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if got := mark(); !got.Equal(t0.Add(time.Hour)) {
				t.Fatalf("mark %v, want %v", got, t0.Add(time.Hour))
			}

			// An update keeping the client keeps the mark, whatever the caller sends.
			upd := *sv
			upd.Hostname, upd.NodeClientRotatedAt, upd.UpdatedAt = "db1-new", t0.Add(100*time.Hour), t0.Add(time.Minute)
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if got := mark(); !got.Equal(t0.Add(time.Hour)) {
				t.Fatalf("mark after update keeping the client: %v", got)
			}
			// A different node_client clears it; so does dropping the client.
			upd.NodeClient = "node-db1b"
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if !mark().IsZero() {
				t.Fatalf("mark kept across a node_client change: %v", mark())
			}
			if _, err := s.RotateNodeClient(ctx, sv.ID, "node-db1b", t0); err != nil {
				t.Fatal(err)
			}
			upd.NodeClient = ""
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if !mark().IsZero() {
				t.Fatalf("mark kept after the client was dropped: %v", mark())
			}
			// Creating a server ignores a mark in the input.
			cp := &Server{ID: hexID(3), Name: "n3", Hostname: "n3", Port: 22, Env: EnvDev, NodeClient: "node-n3",
				NodeClientRotatedAt: t0, CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, cp); err != nil {
				t.Fatal(err)
			}
			if got, _ := s.GetServer(ctx, cp.ID); !got.NodeClientRotatedAt.IsZero() {
				t.Fatalf("CreateServer accepted a mark: %v", got.NodeClientRotatedAt)
			}
		})
	}
}

// R2-05: PostgreSQL only. When the host cert UPDATE fails inside a server
// mutation, the whole transaction rolls back: the server row (hostname,
// node_client, rotation mark) is unchanged and nothing is revoked.
func TestPostgresServerMutationRollsBackWhenHostCertRevocationFails(t *testing.T) {
	if os.Getenv("SSHTRUST_TEST_PG_DSN") == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	s := stores(t)["postgres"].(*PostgresStore)
	ctx := context.Background()
	live := t0.Add(24 * time.Hour)
	sv := mustServer(t, s, 1, "db1", "node-db1")
	mustHostCert(t, s, 10, "node-db1", live, "db1")

	for _, sql := range []string{
		`CREATE FUNCTION fail_host_cert_update() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'host_certs update refused (test)'; END $$`,
		`CREATE TRIGGER fail_host_cert_update BEFORE UPDATE ON host_certs FOR EACH ROW EXECUTE FUNCTION fail_host_cert_update()`,
	} {
		if _, err := s.db.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	unchanged := func(step string) {
		t.Helper()
		got, err := s.GetServer(ctx, sv.ID)
		if err != nil {
			t.Fatalf("%s: server gone: %v", step, err)
		}
		if got.Hostname != "db1" || got.NodeClient != "node-db1" || got.Port != 22 || !got.NodeClientRotatedAt.IsZero() {
			t.Fatalf("%s: server row changed: %+v", step, got)
		}
		if serials := hostSerials(t, s, t0); len(serials) != 0 {
			t.Fatalf("%s: host certs revoked: %v", step, serials)
		}
	}

	if _, err := s.RotateNodeClient(ctx, sv.ID, "node-db1", t0); err == nil {
		t.Fatal("RotateNodeClient succeeded although the revocation failed")
	}
	unchanged("rotate")

	upd := *sv
	upd.Hostname, upd.UpdatedAt = "db1-new", t0.Add(time.Minute)
	if _, err := s.UpdateServer(ctx, &upd, t0, nil); err == nil {
		t.Fatal("UpdateServer (hostname change) succeeded although the revocation failed")
	}
	unchanged("update hostname")

	upd = *sv
	upd.NodeClient, upd.UpdatedAt = "node-db1b", t0.Add(time.Minute)
	if _, err := s.UpdateServer(ctx, &upd, t0, nil); err == nil {
		t.Fatal("UpdateServer (node_client change) succeeded although the revocation failed")
	}
	unchanged("update node_client")

	if _, _, err := s.DeleteServer(ctx, sv.ID, t0); err == nil {
		t.Fatal("DeleteServer succeeded although the revocation failed")
	}
	unchanged("delete")

	// Without the failing trigger the same rotation goes through.
	if _, err := s.db.Exec(ctx, `DROP TRIGGER fail_host_cert_update ON host_certs`); err != nil {
		t.Fatal(err)
	}
	if n, err := s.RotateNodeClient(ctx, sv.ID, "node-db1", t0); err != nil || n != 1 {
		t.Fatalf("rotate after dropping the trigger: n=%d err=%v", n, err)
	}
	if got, _ := s.GetServer(ctx, sv.ID); !got.NodeClientRotatedAt.Equal(t0) {
		t.Fatalf("mark %v", got.NodeClientRotatedAt)
	}
}
