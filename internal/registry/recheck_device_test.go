package registry

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestStoreGetDeviceForRecheck(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			mustDevice(t, s, hexID(1), "u1", "kien")
			d, err := s.GetDeviceForRecheck(ctx, hexID(1))
			if err != nil || d.ID != hexID(1) || d.Status != StatusActive {
				t.Fatalf("%+v %v", d, err)
			}
			if _, err := s.GetDeviceForRecheck(ctx, hexID(2)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown device: %v", err)
			}
		})
	}
}

// R2-02: PostgreSQL only. The re-check's device read waits for a transaction
// that holds the device row (an admin unattest in flight) and then sees its
// result, where a plain read (GetDevice) returns the old row at once.
func TestPostgresDeviceRecheckWaitsForUnattest(t *testing.T) {
	if os.Getenv("SSHTRUST_TEST_PG_DSN") == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	s := stores(t)["postgres"].(*PostgresStore)
	ctx := context.Background()
	dev := hexID(0x901)
	mustDevice(t, s, dev, "u1", "kien")
	if _, err := s.AdminAttestDevice(ctx, dev, "admin-sub", "kiểm tra trực tiếp trên máy", t0); err != nil {
		t.Fatal(err)
	}
	// The unattest, as AdminUnattestDevice runs it, held open before COMMIT.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `UPDATE devices SET attested = FALSE, attestation_method = 'none', attested_by = '',
		attested_at = NULL, attestation_note = '' WHERE id = $1`, dev); err != nil {
		t.Fatal(err)
	}
	// A plain read does not wait and still sees the attestation: the race.
	if d, err := s.GetDevice(ctx, dev); err != nil || d.AttestationMethod != AttestAdmin {
		t.Fatalf("plain read: %+v %v", d, err)
	}
	type result struct {
		d   *Device
		err error
	}
	done := make(chan result, 1)
	go func() {
		d, err := s.GetDeviceForRecheck(ctx, dev)
		done <- result{d, err}
	}()
	select {
	case r := <-done:
		t.Fatalf("re-check read did not wait for the unattest: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.d.AttestationMethod != AttestNone {
			t.Fatalf("re-check after commit must see the unattest: %+v %v", r.d, r.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("re-check read still blocked after commit")
	}
}
