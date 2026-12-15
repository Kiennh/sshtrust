package registry

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

func TestStoreGetServerForRecheckAndRevokeHostSerial(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sv := mustServer(t, s, 1, "db1", "node-db1")
			got, err := s.GetServerForRecheck(ctx, sv.ID)
			if err != nil || got.ID != sv.ID || got.Hostname != "db1" || got.NodeClient != "node-db1" {
				t.Fatalf("%+v %v", got, err)
			}
			if _, err := s.GetServerForRecheck(ctx, hexID(2)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown server: %v", err)
			}
			live := t0.Add(24 * time.Hour)
			mustHostCert(t, s, 10, "node-db1", live, "db1")
			mustHostCert(t, s, 11, "node-db1", live, "db1")
			if err := s.RevokeHostSerial(ctx, 10); err != nil {
				t.Fatal(err)
			}
			if err := s.RevokeHostSerial(ctx, 999); err != nil { // unknown: no-op
				t.Fatal(err)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{10}) {
				t.Fatalf("revoked %v, want [10]", got)
			}
		})
	}
}

// R3-02: PostgreSQL only. The re-check's server read waits for a transaction
// that holds the servers row (an UpdateServer, DeleteServer or
// RotateNodeClient in flight, each updates this row before its host cert
// sweep) and then sees its result; a plain read returns the old row at once.
func TestPostgresServerRecheckWaitsForMutation(t *testing.T) {
	if os.Getenv("SSHTRUST_TEST_PG_DSN") == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	for _, mode := range []string{"update", "delete", "rotate"} {
		t.Run(mode, func(t *testing.T) {
			s := stores(t)["postgres"].(*PostgresStore)
			ctx := context.Background()
			sv := mustServer(t, s, 1, "db1", "node-db1")
			tx, err := s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			switch mode {
			case "update":
				_, err = tx.Exec(ctx, `UPDATE servers SET hostname = 'db1-new' WHERE id = $1`, sv.ID)
			case "delete":
				_, err = tx.Exec(ctx, `DELETE FROM servers WHERE id = $1`, sv.ID)
			case "rotate":
				_, err = tx.Exec(ctx, `UPDATE servers SET node_client_rotated_at = $2 WHERE id = $1`, sv.ID, t0)
			}
			if err != nil {
				t.Fatal(err)
			}
			// A plain read does not wait and still sees the old row: the race.
			if got, err := s.GetServer(ctx, sv.ID); err != nil || got.Hostname != "db1" || !got.NodeClientRotatedAt.IsZero() {
				t.Fatalf("plain read: %+v %v", got, err)
			}
			type result struct {
				sv  *Server
				err error
			}
			done := make(chan result, 1)
			go func() {
				got, err := s.GetServerForRecheck(ctx, sv.ID)
				done <- result{got, err}
			}()
			select {
			case r := <-done:
				t.Fatalf("re-check read did not wait: %+v", r)
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			select {
			case r := <-done:
				switch mode {
				case "update":
					if r.err != nil || r.sv.Hostname != "db1-new" {
						t.Fatalf("after commit: %+v %v", r.sv, r.err)
					}
				case "delete":
					if !errors.Is(r.err, ErrNotFound) {
						t.Fatalf("after commit: %+v %v", r.sv, r.err)
					}
				case "rotate":
					if r.err != nil || !r.sv.NodeClientRotatedAt.Equal(t0) {
						t.Fatalf("after commit: %+v %v", r.sv, r.err)
					}
				}
			case <-time.After(5 * time.Second):
				t.Fatal("re-check read still blocked after commit")
			}
		})
	}
}

// M2: PostgreSQL only. A tag removal or account removal in flight holds the
// exclusive per-server advisory lock and deletes child rows (server_tags,
// server_accounts), not the servers row. The re-check must wait for it and
// then see the new tags/accounts; before the fix it returned the old ones at
// once, so a workload certificate issued on the old coverage was handed out.
func TestPostgresServerRecheckWaitsForTagAndAccountChange(t *testing.T) {
	for _, mode := range []string{"tag", "account"} {
		t.Run(mode, func(t *testing.T) {
			pg, ok := stores(t)["postgres"]
			if !ok {
				t.Skip("PostgreSQL store not available")
			}
			s := pg.(*PostgresStore)
			ctx := context.Background()
			sv := mustServer(t, s, 1, "db1", "node-db1")
			if _, err := s.SetServerTags(ctx, sv.ID, []string{"prod-web"}, true, t0); err != nil {
				t.Fatal(err)
			}
			tx, err := s.db.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(ctx)
			if mode == "tag" {
				err = lockTagsTx(ctx, tx)
			}
			if err == nil {
				err = lockServerTx(ctx, tx, sv.ID, false)
			}
			if err == nil {
				if mode == "tag" {
					_, err = tx.Exec(ctx, `DELETE FROM server_tags WHERE server_id=$1`, sv.ID)
				} else {
					_, err = tx.Exec(ctx, `DELETE FROM server_accounts WHERE server_id=$1`, sv.ID)
				}
			}
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan *Server, 1)
			errc := make(chan error, 1)
			go func() {
				got, err := s.GetServerForRecheck(ctx, sv.ID)
				errc <- err
				done <- got
			}()
			select {
			case <-errc:
				t.Fatal("re-check read did not wait for the change in flight")
			case <-time.After(300 * time.Millisecond):
			}
			if err := tx.Commit(ctx); err != nil {
				t.Fatal(err)
			}
			if err := <-errc; err != nil {
				t.Fatal(err)
			}
			got := <-done
			if (mode == "tag" && len(got.Tags) != 0) || (mode == "account" && len(got.Accounts) != 0) {
				t.Fatalf("re-check saw the old state: tags %v accounts %v", got.Tags, got.Accounts)
			}
		})
	}
}
