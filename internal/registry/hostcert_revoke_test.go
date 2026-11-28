package registry

import (
	"context"
	"slices"
	"testing"
	"time"
)

func mustHostCert(t *testing.T, s Store, serial uint64, client string, until time.Time, hostnames ...string) {
	t.Helper()
	if err := s.RecordHostCert(context.Background(), &HostCert{Serial: serial, KeyID: hostnames[0], Hostnames: hostnames,
		HostKeyFP: "SHA256:x", NodeClient: client, NodeSub: "sub-" + client, ValidAfter: t0.Add(-time.Hour), ValidUntil: until,
		CreatedAt: t0}); err != nil {
		t.Fatal(err)
	}
}

func hostSerials(t *testing.T, s Store, now time.Time) []uint64 {
	t.Helper()
	got, err := s.RevokedHostSerials(context.Background(), now)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(got)
	return got
}

// Security review M1: host certs can be revoked and are served as the Host
// CA's KRL input until they expire.
func TestStoreRevokeHostCerts(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			live := t0.Add(24 * time.Hour)
			mustHostCert(t, s, 1, "node-a", live, "a.dev.evg.internal")
			mustHostCert(t, s, 2, "node-a", live, "A.dev.evg.internal", "a-alias.dev.evg.internal")
			mustHostCert(t, s, 3, "node-b", live, "b.dev.evg.internal")
			mustHostCert(t, s, 4, "node-c", live, "c.dev.evg.internal", "a.dev.evg.internal")
			mustHostCert(t, s, 5, "node-a", t0.Add(-time.Minute), "a.dev.evg.internal") // expired

			if got := hostSerials(t, s, t0); len(got) != 0 {
				t.Fatalf("nothing revoked yet, got %v", got)
			}
			// By hostname, case-insensitive: certs 1, 2 and 4 name it; 5 is expired.
			n, err := s.RevokeHostCerts(ctx, []string{"a.DEV.evg.internal"}, "", t0)
			if err != nil || n != 3 {
				t.Fatalf("revoke by hostname: n=%d err=%v, want 3", n, err)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{1, 2, 4}) {
				t.Fatalf("revoked = %v", got)
			}
			// Idempotent.
			if n, err := s.RevokeHostCerts(ctx, []string{"a.dev.evg.internal"}, "", t0); err != nil || n != 0 {
				t.Fatalf("again: n=%d err=%v", n, err)
			}
			// By node client; empty client and empty names revoke nothing.
			if n, err := s.RevokeHostCerts(ctx, nil, "", t0); err != nil || n != 0 {
				t.Fatalf("nothing selected: n=%d err=%v", n, err)
			}
			if n, err := s.RevokeHostCerts(ctx, nil, "node-b", t0); err != nil || n != 1 {
				t.Fatalf("by client: n=%d err=%v", n, err)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{1, 2, 3, 4}) {
				t.Fatalf("revoked = %v", got)
			}
			// A revoked cert leaves the list once it has expired.
			if got := hostSerials(t, s, live.Add(time.Second)); len(got) != 0 {
				t.Fatalf("expired serials still listed: %v", got)
			}
			// Host revocation never touches user certs.
			if got, err := s.RevokedSerials(ctx, t0); err != nil || len(got) != 0 {
				t.Fatalf("user KRL: %v %v", got, err)
			}
		})
	}
}

// Deleting a server or changing its hostname / node_client revokes the host
// certs that named the old hostname or came from the old node client, in the
// same transaction; other edits revoke nothing.
func TestStoreServerMutationsRevokeHostCerts(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			live := t0.Add(24 * time.Hour)
			sv := mustServer(t, s, 1, "db1", "node-db1")
			other := mustServer(t, s, 2, "web", "node-web")
			mustHostCert(t, s, 10, "node-db1", live, "db1")
			mustHostCert(t, s, 11, "node-web", live, "web")
			mustHostCert(t, s, 12, "node-x", live, "db1.legacy")

			// Port/description edit: nothing.
			upd := *sv
			upd.Port, upd.UpdatedAt = 2222, t0.Add(time.Minute)
			res, err := s.UpdateServer(ctx, &upd, t0, nil)
			if err != nil || res.RevokedHostCerts != 0 || len(hostSerials(t, s, t0)) != 0 {
				t.Fatalf("port edit: %+v %v %v", res, err, hostSerials(t, s, t0))
			}
			// Hostname change: certs naming the old hostname (10), not the others.
			upd.Hostname = "db1-new"
			res, err = s.UpdateServer(ctx, &upd, t0, nil)
			if err != nil || res.RevokedHostCerts != 1 {
				t.Fatalf("hostname change: %+v %v", res, err)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{10}) {
				t.Fatalf("after hostname change: %v", got)
			}
			// node_client change: certs of the old client (db1's new cert 13 too).
			mustHostCert(t, s, 13, "node-db1", live, "db1-new")
			upd.NodeClient = "node-db1b"
			res, err = s.UpdateServer(ctx, &upd, t0, nil)
			if err != nil || res.RevokedHostCerts != 1 {
				t.Fatalf("node_client change: %+v %v", res, err)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{10, 13}) {
				t.Fatalf("after node_client change: %v", got)
			}
			// Adding a node to a server that had none revokes nothing by client.
			nn := mustServer(t, s, 3, "plain", "")
			mustHostCert(t, s, 14, "", live, "elsewhere")
			upd2 := *nn
			upd2.NodeClient, upd2.UpdatedAt = "node-plain", t0.Add(time.Minute)
			if res, err := s.UpdateServer(ctx, &upd2, t0, nil); err != nil || res.RevokedHostCerts != 0 {
				t.Fatalf("adding node_client: %+v %v", res, err)
			}
			// Delete: certs naming the hostname or from the node client.
			mustHostCert(t, s, 15, "node-web", live, "web")
			_, res, err = s.DeleteServer(ctx, other.ID, t0)
			if err != nil || res.RevokedHostCerts != 2 {
				t.Fatalf("delete: %+v %v", res, err)
			}
			if got := hostSerials(t, s, t0); !slices.Equal(got, []uint64{10, 11, 13, 15}) {
				t.Fatalf("after delete: %v", got)
			}
			// 12 (node-x, other hostname) and 14 are untouched.
		})
	}
}
