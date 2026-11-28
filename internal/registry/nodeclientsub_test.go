package registry

import (
	"context"
	"errors"
	"testing"
)

// The pinned service-account sub of a server's node_client: set only while
// the row still has that client, kept by updates that keep the client,
// cleared by any change of client, visible through every read path.
func TestPinNodeClientSub(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			sv := mustServer(t, s, 1, "db1", "node-db1")
			mustServer(t, s, 2, "web", "")

			if err := s.PinNodeClientSub(ctx, sv.ID, "node-other", "sub-x"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("other client: %v", err)
			}
			if err := s.PinNodeClientSub(ctx, hexID(2), "", "sub-x"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("empty client: %v", err)
			}
			if err := s.PinNodeClientSub(ctx, hexID(99), "node-db1", "sub-x"); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing server: %v", err)
			}
			if err := s.PinNodeClientSub(ctx, sv.ID, "node-db1", "sub-db1"); err != nil {
				t.Fatal(err)
			}
			sub := func() string {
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
					if o.ID == sv.ID && o.NodeClientSub != got.NodeClientSub {
						t.Fatalf("ListServers %q != GetServer %q", o.NodeClientSub, got.NodeClientSub)
					}
				}
				return got.NodeClientSub
			}
			if got := sub(); got != "sub-db1" {
				t.Fatalf("pinned sub %q", got)
			}

			// Update keeping node_client keeps the pin, whatever the caller
			// sends in NodeClientSub.
			upd := *sv
			upd.Hostname, upd.NodeClientSub, upd.UpdatedAt = "db1-new", "forged", t0.Add(1)
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if got := sub(); got != "sub-db1" {
				t.Fatalf("after update keeping client: %q", got)
			}
			// Changing node_client drops it (a pin belongs to one client),
			// and changing back does not bring it back.
			upd.NodeClient, upd.NodeClientSub = "node-db1-b", "sub-db1"
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if got := sub(); got != "" {
				t.Fatalf("after node_client change: %q", got)
			}
			upd.NodeClient = "node-db1"
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if got := sub(); got != "" {
				t.Fatalf("after changing back: %q", got)
			}
			// Clearing node_client clears the pin too.
			if err := s.PinNodeClientSub(ctx, sv.ID, "node-db1", "sub-db1"); err != nil {
				t.Fatal(err)
			}
			upd.NodeClient = ""
			if _, err := s.UpdateServer(ctx, &upd, t0, nil); err != nil {
				t.Fatal(err)
			}
			if got := sub(); got != "" {
				t.Fatalf("after clearing node_client: %q", got)
			}
		})
	}
}
