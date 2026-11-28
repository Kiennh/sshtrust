package server

import (
	"context"
	"net/http"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// unattestRaceStore reproduces the READ COMMITTED race of R2-02: the admin
// unattest commits right after the cert is recorded (its revocation sweep is
// emulated by a far-future "now", so it misses the new cert), while a plain
// GetDevice keeps returning the row as it was before. Only the locking read
// used by the re-check sees the new state.
type unattestRaceStore struct {
	registry.Store
	t      *testing.T
	devID  string
	stale  *registry.Device
	fired  bool
	staleN int
}

func (s *unattestRaceStore) GetDevice(ctx context.Context, id string) (*registry.Device, error) {
	d, err := s.Store.GetDevice(ctx, id)
	if err == nil && s.fired && id == s.devID && s.stale != nil {
		s.staleN++
		return s.stale, nil
	}
	return d, err
}

func (s *unattestRaceStore) RecordCert(ctx context.Context, c *registry.IssuedCert) error {
	if err := s.Store.RecordCert(ctx, c); err != nil {
		return err
	}
	if c.DeviceID == s.devID && !s.fired {
		before, _ := s.Store.GetDevice(ctx, s.devID)
		s.stale = before
		if _, _, err := s.Store.AdminUnattestDevice(ctx, s.devID, time.Now().AddDate(10, 0, 0)); err != nil {
			s.t.Fatal(err)
		}
		s.fired = true
	}
	return nil
}

func TestSignRecheckSeesConcurrentUnattest(t *testing.T) {
	f := newAttestFixture(t)
	db := f.createServer(t, api.ServerRequest{Name: "db1", Hostname: "db1.prod.evg.internal", Env: "prod", Accounts: []string{"app"}})
	f.createGrant(t, api.GrantRequest{ServerID: db.ID, Account: "app", SubjectType: "user", Subject: "kien"})
	device, devID := f.enrollActive(t, "kien", registry.KeySecureEnclave)
	if rec := f.attest(t, "admin", devID, goodNote); rec.Code != http.StatusOK {
		t.Fatalf("attest: %d %s", rec.Code, rec.Body)
	}
	race := &unattestRaceStore{Store: f.store, t: t, devID: devID}
	f.srv.Store = race
	f.h = f.srv.Handler()

	rec := f.signKey(t, "kien", device, devID, device.PublicKey(), []string{"db1:app"})
	if rec.Code != http.StatusConflict {
		t.Fatalf("sign racing an unattest: %d %s (cert with hardware-key privileges must not be handed out)", rec.Code, rec.Body)
	}
	if !race.fired {
		t.Fatal("race not simulated")
	}
	// The cert recorded for this request is on the KRL: the sweep of the
	// unattest missed it, the re-check revoked it.
	if got := f.revoked(t); len(got) != 1 {
		t.Fatalf("revoked serials %v, want the one just issued", got)
	}
}
