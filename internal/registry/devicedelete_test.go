package registry

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
	"time"
)

// delAudit is a DeviceDeleteAudit building a device.delete event by admin.
func delAudit(admin string, now time.Time) DeviceDeleteAudit {
	return func(res *DeviceDeletion) (*AuditEvent, error) {
		return &AuditEvent{At: now, Source: SourceCA, ActorSub: admin, Action: "device.delete", Result: ResultOK,
			TargetType: "device", TargetID: res.Device.ID, DeviceID: res.Device.ID,
			Detail: map[string]any{"revoked_certs": res.RevokedCerts, "deleted_grants": len(res.DeletedGrants)}}, nil
	}
}

func TestStoreDeleteDevice(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			now := t0.Add(time.Hour)
			dev, other, own := hexID(0x701), hexID(0x702), hexID(0x703)
			mustDevice(t, s, dev, "u1", "kien")
			mustDevice(t, s, other, "u1", "kien")
			mustDevice(t, s, own, "a1", "admin")
			mustCert(t, s, 1, "kien", "u1", dev, now.Add(time.Hour), t0, "web:deploy")    // live
			mustCert(t, s, 2, "kien", "u1", dev, now.Add(-time.Minute), t0, "web:deploy") // expired
			mustCert(t, s, 3, "kien", "u1", dev, now.Add(2*time.Hour), t0, "web:deploy")  // revoked before
			mustCert(t, s, 4, "kien", "u1", other, now.Add(time.Hour), t0, "web:deploy")  // other device
			if err := s.RevokeSerial(ctx, 3); err != nil {
				t.Fatal(err)
			}
			sv := &Server{ID: hexID(0x7a0), Name: "web", Hostname: "web", Port: 22, Env: EnvDev, Accounts: []string{"deploy", "app"},
				CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			grants := []*Grant{
				{ID: hexID(0x7b1), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectDevice, Subject: dev, CreatedBy: "a", CreatedAt: t0},
				{ID: hexID(0x7b2), ServerID: sv.ID, Account: "app", SubjectType: SubjectDevice, Subject: dev, CreatedBy: "a", CreatedAt: t0},
				{ID: hexID(0x7b3), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectDevice, Subject: other, CreatedBy: "a", CreatedAt: t0},
				{ID: hexID(0x7b4), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectUser, Subject: "kien", CreatedBy: "a", CreatedAt: t0},
			}
			for _, g := range grants {
				if err := s.CreateGrant(ctx, g); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.AppendAudit(ctx, &AuditEvent{At: t0, Source: SourceCA, Action: "device.enroll", Result: ResultOK,
				TargetType: "device", TargetID: dev, DeviceID: dev}); err != nil {
				t.Fatal(err)
			}

			// Refusals change nothing.
			if _, err := s.DeleteDevice(ctx, own, "a1", now, delAudit("a1", now)); !errors.Is(err, ErrSelfDelete) {
				t.Fatalf("self delete: %v", err)
			}
			if _, err := s.DeleteDevice(ctx, hexID(0x7ff), "a1", now, delAudit("a1", now)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown: %v", err)
			}
			for _, args := range [][2]string{{"", "a1"}, {dev, ""}} {
				if _, err := s.DeleteDevice(ctx, args[0], args[1], now, delAudit("a1", now)); !errors.Is(err, ErrInvalidDevice) {
					t.Fatalf("invalid args %q: %v", args, err)
				}
			}
			// No audit builder: refused (a delete is never unaudited).
			if _, err := s.DeleteDevice(ctx, dev, "a1", now, nil); !errors.Is(err, ErrInvalidDevice) {
				t.Fatalf("nil audit: %v", err)
			}
			if _, err := s.GetDevice(ctx, own); err != nil {
				t.Fatal(err)
			}
			if rs, _ := s.RevokedSerials(ctx, now); !slices.Equal(rs, []uint64{3}) {
				t.Fatalf("refusals revoked certs: %v", rs)
			}

			res, err := s.DeleteDevice(ctx, dev, "a1", now, delAudit("a1", now))
			if err != nil {
				t.Fatal(err)
			}
			if res.Device == nil || res.Device.ID != dev || res.Device.OwnerSub != "u1" || res.Device.Status != StatusActive ||
				res.RevokedCerts != 1 || !slices.Equal(res.DeletedGrants, []string{hexID(0x7b1), hexID(0x7b2)}) {
				t.Fatalf("result: %+v", res)
			}
			if _, err := s.GetDevice(ctx, dev); !errors.Is(err, ErrNotFound) {
				t.Fatalf("device still there: %v", err)
			}
			// KRL: the live cert and the earlier revoked one, rows kept.
			rs, _ := s.RevokedSerials(ctx, now)
			slices.Sort(rs)
			if !slices.Equal(rs, []uint64{1, 3}) {
				t.Fatalf("KRL %v", rs)
			}
			live, _ := s.LiveCertsForOwner(ctx, "u1", now)
			if len(live) != 3 {
				t.Fatalf("cert rows: %+v", live)
			}
			// Grants: only the deleted device's.
			gs, _ := s.ListGrants(ctx, GrantFilter{})
			var ids []string
			for _, g := range gs {
				ids = append(ids, g.ID)
			}
			slices.Sort(ids)
			if !slices.Equal(ids, []string{hexID(0x7b3), hexID(0x7b4)}) {
				t.Fatalf("grants left %v", ids)
			}
			// Earlier audit kept; the device.delete event was stored with the delete.
			p, err := s.QueryAudit(ctx, AuditFilter{DeviceID: dev, Limit: 10})
			if err != nil || len(p) != 2 {
				t.Fatalf("audit: %v %v", p, err)
			}
			var actions []string
			for _, e := range p {
				actions = append(actions, e.Action)
			}
			slices.Sort(actions)
			if !slices.Equal(actions, []string{"device.delete", "device.enroll"}) {
				t.Fatalf("audit actions %v", actions)
			}
			// The key is retired: both creation paths refuse it.
			nd := &Device{ID: dev, OwnerSub: "u1", OwnerUsername: "kien", Name: "again", Platform: Linux, PublicKey: "k",
				KeyProtection: KeySoftware, Status: StatusPending, CreatedAt: now, LastSeenAt: now}
			if err := s.CreateDevice(ctx, nd); !errors.Is(err, ErrDeviceDeleted) {
				t.Fatalf("CreateDevice: %v", err)
			}
			if err := s.CreateDeviceLimited(ctx, nd, 5); !errors.Is(err, ErrDeviceDeleted) {
				t.Fatalf("CreateDeviceLimited: %v", err)
			}
			// Idempotent: nothing left to delete.
			if _, err := s.DeleteDevice(ctx, dev, "a1", now, delAudit("a1", now)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second delete: %v", err)
			}
			// Status changes on the deleted device find nothing.
			if err := s.TransitionDeviceStatus(ctx, dev, StatusPending, StatusActive); !errors.Is(err, ErrNotFound) {
				t.Fatalf("approve deleted: %v", err)
			}
			// A cert recorded for the deleted ID (racing /v1/ssh/sign) is
			// accepted (no foreign key) and swept by RevokeCertsForDevice
			// (Postgres compares with the database clock: valid in real time).
			mustCert(t, s, 5, "kien", "u1", dev, time.Now().Add(time.Hour), now, "web:deploy")
			if err := s.RevokeCertsForDevice(ctx, dev); err != nil {
				t.Fatal(err)
			}
			if rs, _ := s.RevokedSerials(ctx, now); !slices.Contains(rs, 5) {
				t.Fatalf("swept cert not on KRL: %v", rs)
			}
			// A new key of the same owner is a new device.
			if err := s.CreateDevice(ctx, &Device{ID: hexID(0x704), OwnerSub: "u1", OwnerUsername: "kien", Name: "new", Platform: Linux,
				PublicKey: "k2", KeyProtection: KeySoftware, Status: StatusPending, CreatedAt: now, LastSeenAt: now}); err != nil {
				t.Fatal(err)
			}
			// Other admins' devices: the self rule is per admin.
			if _, err := s.DeleteDevice(ctx, own, "a2", now, delAudit("a2", now)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A failing audit step rolls the whole delete back (security review L2).
func TestStoreDeleteDeviceAuditFailureRollsBack(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			now := t0.Add(time.Hour)
			dev := hexID(0x901)
			mustDevice(t, s, dev, "u1", "kien")
			mustCert(t, s, 11, "kien", "u1", dev, now.Add(time.Hour), t0, "web:deploy")
			sv := &Server{ID: hexID(0x9a0), Name: "web", Hostname: "web", Port: 22, Env: EnvDev, Accounts: []string{"deploy"},
				CreatedAt: t0, UpdatedAt: t0}
			if err := s.CreateServer(ctx, sv); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateGrant(ctx, &Grant{ID: hexID(0x9b1), ServerID: sv.ID, Account: "deploy", SubjectType: SubjectDevice,
				Subject: dev, CreatedBy: "a", CreatedAt: t0}); err != nil {
				t.Fatal(err)
			}
			boom := errors.New("audit down")
			failing := map[string]DeviceDeleteAudit{
				"builder error": func(*DeviceDeletion) (*AuditEvent, error) { return nil, boom },
				"nil event":     func(*DeviceDeletion) (*AuditEvent, error) { return nil, nil },
			}
			// Duplicate idempotency key: the store refuses the event.
			if _, err := s.AppendAudit(ctx, &AuditEvent{At: t0, Source: SourceCA, Action: "x", Result: ResultOK, IdemKey: "dup"}); err != nil {
				t.Fatal(err)
			}
			failing["event not stored"] = func(res *DeviceDeletion) (*AuditEvent, error) {
				e, _ := delAudit("a1", now)(res)
				e.IdemKey = "dup"
				return e, nil
			}
			if name == "postgres" {
				// The event cannot be written (detail does not encode):
				// error inside the transaction.
				failing["write error"] = func(res *DeviceDeletion) (*AuditEvent, error) {
					e, _ := delAudit("a1", now)(res)
					e.Detail = map[string]any{"bad": func() {}}
					return e, nil
				}
			}
			for what, audit := range failing {
				if _, err := s.DeleteDevice(ctx, dev, "a1", now, audit); err == nil {
					t.Fatalf("%s: delete succeeded", what)
				}
				if _, err := s.GetDevice(ctx, dev); err != nil {
					t.Fatalf("%s: device gone: %v", what, err)
				}
				if rs, _ := s.RevokedSerials(ctx, now); len(rs) != 0 {
					t.Fatalf("%s: certs revoked: %v", what, rs)
				}
				if gs, _ := s.ListGrants(ctx, GrantFilter{SubjectType: SubjectDevice, Subject: dev}); len(gs) != 1 {
					t.Fatalf("%s: grants: %+v", what, gs)
				}
				if p, _ := s.QueryAudit(ctx, AuditFilter{DeviceID: dev, Limit: 10}); len(p) != 0 {
					t.Fatalf("%s: audit stored: %+v", what, p)
				}
				d := &Device{ID: dev, OwnerSub: "u1", OwnerUsername: "kien", Name: "x", Platform: Linux, PublicKey: "k",
					KeyProtection: KeySoftware, Status: StatusPending, CreatedAt: now, LastSeenAt: now}
				if err := s.CreateDevice(ctx, d); !errors.Is(err, ErrExists) {
					t.Fatalf("%s: tombstone left behind: %v", what, err)
				}
			}
			if _, err := s.DeleteDevice(ctx, dev, "a1", now, delAudit("a1", now)); err != nil {
				t.Fatal(err)
			}
		})
	}
}

// A cert of a deleted device whose revoked flag is not set (recorded by a
// /v1/ssh/sign racing with the delete, before any sweep) counts as revoked
// everywhere revocation is reported (security review L1).
func TestStoreDeletedDeviceCertsCountAsRevoked(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			now := t0.Add(time.Hour)
			dev, other := hexID(0xa01), hexID(0xa02)
			mustDevice(t, s, dev, "u1", "kien")
			mustDevice(t, s, other, "u1", "kien")
			if _, err := s.DeleteDevice(ctx, dev, "a1", now, delAudit("a1", now)); err != nil {
				t.Fatal(err)
			}
			// Racing cert: recorded after the delete committed, flag false.
			mustCert(t, s, 21, "kien", "u1", dev, now.Add(time.Hour), now.Add(-time.Minute), "web:deploy")
			mustCert(t, s, 22, "kien", "u1", other, now.Add(time.Hour), now.Add(-time.Minute), "web:deploy")

			if rs, _ := s.RevokedSerials(ctx, now); !slices.Equal(rs, []uint64{21}) {
				t.Fatalf("KRL %v, want [21]", rs)
			}
			if c, err := s.GetCert(ctx, 21); err != nil || !c.Revoked {
				t.Fatalf("GetCert: %+v %v", c, err)
			}
			if c, err := s.GetCert(ctx, 22); err != nil || c.Revoked {
				t.Fatalf("GetCert other: %+v %v", c, err)
			}
			live, _ := s.LiveCertsForOwner(ctx, "u1", now)
			for _, c := range live {
				if c.Revoked != (c.Serial == 21) {
					t.Fatalf("LiveCertsForOwner: %+v", c)
				}
			}
			cs, _ := s.ListCerts(ctx, CertFilter{Limit: 10})
			for _, c := range cs {
				if c.Revoked != (c.Serial == 21) {
					t.Fatalf("ListCerts: %+v", c)
				}
			}
			act, _ := s.ListCerts(ctx, CertFilter{ActiveAt: now, Limit: 10})
			if len(act) != 1 || act[0].Serial != 22 {
				t.Fatalf("ListCerts active: %+v", act)
			}
			// Not "newly revoked" by a principal revocation: only the other device's.
			if n, err := s.RevokeCertsWithPrincipal(ctx, "web:deploy", "", now); err != nil || n != 1 {
				t.Fatalf("newly revoked %d %v, want 1", n, err)
			}
			rs, _ := s.RevokedSerials(ctx, now)
			slices.Sort(rs)
			if !slices.Equal(rs, []uint64{21, 22}) {
				t.Fatalf("KRL %v", rs)
			}
			// Expiry still removes it from the KRL.
			if rs, _ := s.RevokedSerials(ctx, now.Add(2*time.Hour)); len(rs) != 0 {
				t.Fatalf("expired on KRL: %v", rs)
			}
		})
	}
}

// An enrollment of the key being deleted waits for the delete and then finds
// the tombstone (never re-inserts the row once the delete commits).
func TestEnrollWaitsForDeviceDelete(t *testing.T) {
	if os.Getenv("SSHTRUST_TEST_PG_DSN") == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	s := stores(t)["postgres"].(*PostgresStore)
	ctx := context.Background()
	dev := hexID(0x801)
	mustDevice(t, s, dev, "u1", "kien")
	// A delete in progress: lock held, row deleted and tombstone written, not committed.
	tx, err := s.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err := lockDeviceIDTx(ctx, tx, dev); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE id=$1`, dev); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO deleted_devices (id, owner_sub, owner_username, deleted_by) VALUES ($1,'u1','kien','a1')`, dev); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 2)
	for _, limited := range []bool{false, true} {
		go func() {
			d := &Device{ID: dev, OwnerSub: "u1", OwnerUsername: "kien", Name: "again", Platform: Linux, PublicKey: "k",
				KeyProtection: KeySoftware, Status: StatusPending, CreatedAt: t0, LastSeenAt: t0}
			if limited {
				done <- s.CreateDeviceLimited(ctx, d, 5)
			} else {
				done <- s.CreateDevice(ctx, d)
			}
		}()
	}
	select {
	case err := <-done:
		t.Fatalf("enrollment did not wait for the delete: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		select {
		case err := <-done:
			if !errors.Is(err, ErrDeviceDeleted) {
				t.Fatalf("enrollment after delete: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("enrollment still blocked after commit")
		}
	}
	if _, err := s.GetDevice(ctx, dev); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted device re-created: %v", err)
	}
}
