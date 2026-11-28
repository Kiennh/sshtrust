package registry

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

const testNote = "xem trực tiếp máy, đối chiếu MDM"

func newDev(id, sub string, prot KeyProtection, st DeviceStatus, attested bool) *Device {
	return &Device{ID: id, OwnerSub: sub, OwnerUsername: "user-" + sub, Name: "d", Platform: MacOS,
		PublicKey: "k" + id, KeyProtection: prot, Attested: attested, Status: st, CreatedAt: t0, LastSeenAt: t0}
}

// Admin attestation and its refusals, on every store (memory, and Postgres
// when SSHTRUST_TEST_PG_DSN is set; skipped otherwise).
func TestAdminAttestDevice(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			active := newDev(hexID(1), "u1", KeySecureEnclave, StatusActive, false)
			pending := newDev(hexID(2), "u1", KeyTPM, StatusPending, false)
			revoked := newDev(hexID(3), "u1", KeyTPM, StatusRevoked, false)
			soft := newDev(hexID(4), "u1", KeySoftware, StatusActive, false)
			platform := newDev(hexID(5), "u1", KeyTPM, StatusActive, true)
			own := newDev(hexID(6), "a1", KeyTPM, StatusActive, false)
			for _, d := range []*Device{active, pending, revoked, soft, platform, own} {
				if err := s.CreateDevice(ctx, d); err != nil {
					t.Fatal(err)
				}
			}
			// CreateDevice derives the method from attested.
			if got, _ := s.GetDevice(ctx, platform.ID); got.AttestationMethod != AttestPlatform || !got.Attested {
				t.Fatalf("platform device: %+v", got)
			}
			if got, _ := s.GetDevice(ctx, active.ID); got.AttestationMethod != AttestNone || got.Attested {
				t.Fatalf("plain device: %+v", got)
			}

			at := t0.Add(time.Hour)
			d, err := s.AdminAttestDevice(ctx, active.ID, "a1", testNote, at)
			if err != nil {
				t.Fatal(err)
			}
			check := func(d *Device) {
				t.Helper()
				// Attested means platform attestation only (review M1): never set
				// by an admin attestation.
				if d.Attested || d.AttestationMethod != AttestAdmin || d.AttestedBy != "a1" ||
					!d.AttestedAt.Equal(at) || d.AttestationNote != testNote || d.Status != StatusActive {
					t.Fatalf("attested device: %+v", d)
				}
			}
			check(d)
			got, _ := s.GetDevice(ctx, active.ID)
			check(got)
			if ds, _ := s.ListDevicesFiltered(ctx, DeviceFilter{Owner: "u1", Status: StatusActive}); len(ds) == 0 {
				t.Fatal("list")
			} else {
				for _, x := range ds {
					if x.ID == active.ID {
						check(x)
					}
				}
			}

			// A second admin replaces the admin attestation.
			if d, err := s.AdminAttestDevice(ctx, active.ID, "a2", "đã kiểm lại qua MDM", at.Add(time.Minute)); err != nil ||
				d.AttestedBy != "a2" || d.AttestationNote != "đã kiểm lại qua MDM" {
				t.Fatalf("re-attest: %+v %v", d, err)
			}

			for _, c := range []struct {
				id, admin string
				want      error
			}{
				{hexID(99), "a1", ErrNotFound},
				{pending.ID, "a1", ErrWrongStatus},
				{revoked.ID, "a1", ErrWrongStatus},
				{soft.ID, "a1", ErrSoftwareKey},
				{platform.ID, "a1", ErrPlatformAttested},
				{own.ID, "a1", ErrSelfAttest},
				// Self-attestation is refused whatever else is wrong.
				{pending.ID, "u1", ErrSelfAttest},
			} {
				before, _ := s.GetDevice(ctx, c.id)
				if _, err := s.AdminAttestDevice(ctx, c.id, c.admin, testNote, at); !errors.Is(err, c.want) {
					t.Errorf("%s by %s: want %v, got %v", c.id, c.admin, c.want, err)
				}
				if after, _ := s.GetDevice(ctx, c.id); before != nil && *after != *before {
					t.Errorf("%s changed on refusal: %+v -> %+v", c.id, before, after)
				}
			}
			// Bad arguments never reach the database.
			for _, c := range []struct{ admin, note string }{
				{"", testNote}, {"a1", "short"}, {"a1", " " + testNote}, {"a1", strings.Repeat("ữ", MaxAttestationNote+1)},
				{"a1", "\xff\xfe invalid utf8"},
				// Review L2: blank-looking notes.
				{"a1", strings.Repeat("\u3164", 12)}, {"a1", strings.Repeat("\u2800", 12)},
				{"a1", strings.Repeat("\uFFA0", 12)}, {"a1", "\u115F\u1160" + strings.Repeat("\u3164", 10)},
				{"a1", "a" + strings.Repeat("\u0301", 20)}, {"a1", "abc" + strings.Repeat(" .-", 5)},
				{"a1", "abcdefghi" + strings.Repeat("\u3164", 5)},
			} {
				if _, err := s.AdminAttestDevice(ctx, active.ID, c.admin, c.note, at); !errors.Is(err, ErrInvalidDevice) {
					t.Errorf("args %q/%q: want ErrInvalidDevice, got %v", c.admin, c.note, err)
				}
			}
			if _, err := s.AdminAttestDevice(ctx, own.ID, "a2", strings.Repeat("ữ", MaxAttestationNote), at); err != nil {
				t.Errorf("max-length note: %v", err)
			}
		})
	}
}

func TestAdminUnattestDevice(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			d := newDev(hexID(10), "u1", KeyTPM, StatusActive, false)
			other := newDev(hexID(11), "u1", KeyTPM, StatusActive, false)
			platform := newDev(hexID(12), "u1", KeyTPM, StatusActive, true)
			for _, x := range []*Device{d, other, platform} {
				if err := s.CreateDevice(ctx, x); err != nil {
					t.Fatal(err)
				}
			}
			now := t0.Add(time.Hour)
			mustCert(t, s, 1, "user-u1", "u1", d.ID, now.Add(time.Hour), t0, "db1:app")
			mustCert(t, s, 2, "user-u1", "u1", d.ID, now.Add(-time.Minute), t0, "db1:app") // expired
			mustCert(t, s, 3, "user-u1", "u1", other.ID, now.Add(time.Hour), t0, "db1:app")
			for _, x := range []*Device{d, platform, other} {
				if _, _, err := s.AdminUnattestDevice(ctx, x.ID, now); !errors.Is(err, ErrNotAdminAttested) {
					t.Fatalf("%s not admin-attested: %v", x.ID, err)
				}
			}
			if _, _, err := s.AdminUnattestDevice(ctx, hexID(98), now); !errors.Is(err, ErrNotFound) {
				t.Fatalf("missing: %v", err)
			}
			if rs, _ := s.RevokedSerials(ctx, now); len(rs) != 0 {
				t.Fatalf("refusal revoked certs: %v", rs)
			}
			if _, err := s.AdminAttestDevice(ctx, d.ID, "a1", testNote, t0); err != nil {
				t.Fatal(err)
			}
			got, n, err := s.AdminUnattestDevice(ctx, d.ID, now)
			if err != nil || n != 1 {
				t.Fatalf("unattest: %d %v", n, err)
			}
			for _, x := range []*Device{got, mustGet(t, s, d.ID)} {
				if x.Attested || x.AttestationMethod != AttestNone || x.AttestedBy != "" || !x.AttestedAt.IsZero() ||
					x.AttestationNote != "" || x.Status != StatusActive {
					t.Fatalf("after unattest: %+v", x)
				}
			}
			// Only the live cert of that device is revoked.
			if rs, _ := s.RevokedSerials(ctx, now); len(rs) != 1 || rs[0] != 1 {
				t.Fatalf("revoked serials: %v", rs)
			}
			if _, _, err := s.AdminUnattestDevice(ctx, d.ID, now); !errors.Is(err, ErrNotAdminAttested) {
				t.Fatalf("twice: %v", err)
			}
			// Can be attested again afterwards.
			if _, err := s.AdminAttestDevice(ctx, d.ID, "a2", testNote, now); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func mustGet(t *testing.T, s Store, id string) *Device {
	t.Helper()
	d, err := s.GetDevice(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// CreateDevice never creates an admin-attested device nor inconsistent
// attestation fields; only AdminAttestDevice sets them.
func TestCreateDeviceRejectsAttestationFields(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			for i, mut := range []func(d *Device){
				func(d *Device) { d.Attested, d.AttestationMethod = true, AttestAdmin },
				func(d *Device) { d.AttestationMethod = AttestAdmin },
				func(d *Device) { d.Attested, d.AttestationMethod = true, AttestNone },
				func(d *Device) { d.AttestationMethod = AttestPlatform },
				func(d *Device) { d.AttestationMethod = "magic" },
				func(d *Device) { d.AttestedBy = "a1" },
				func(d *Device) { d.AttestedAt = t0 },
				func(d *Device) { d.AttestationNote = testNote },
			} {
				d := newDev(hexID(200+i), "u1", KeyTPM, StatusActive, false)
				mut(d)
				if err := s.CreateDevice(ctx, d); !errors.Is(err, ErrInvalidDevice) {
					t.Errorf("case %d: CreateDevice want ErrInvalidDevice, got %v", i, err)
				}
				if err := s.CreateDeviceLimited(ctx, d, 5); !errors.Is(err, ErrInvalidDevice) {
					t.Errorf("case %d: CreateDeviceLimited want ErrInvalidDevice, got %v", i, err)
				}
			}
			// Re-enrolling an attested device's ID is refused: an attestation
			// can never be carried to another declaration.
			d := newDev(hexID(250), "u1", KeyTPM, StatusActive, false)
			if err := s.CreateDevice(ctx, d); err != nil {
				t.Fatal(err)
			}
			if _, err := s.AdminAttestDevice(ctx, d.ID, "a1", testNote, t0); err != nil {
				t.Fatal(err)
			}
			again := newDev(d.ID, "u1", KeySecureEnclave, StatusPending, false)
			if err := s.CreateDeviceLimited(ctx, again, 5); !errors.Is(err, ErrExists) {
				t.Fatalf("re-enroll: %v", err)
			}
			if got := mustGet(t, s, d.ID); got.KeyProtection != KeyTPM || got.AttestationMethod != AttestAdmin {
				t.Fatalf("re-enroll changed the device: %+v", got)
			}
		})
	}
}

// Concurrent admins: every write is atomic, so the final row is exactly one
// request's attestation (attested_by and note from the same request), and
// attest racing unattest never leaves a torn row.
func TestAdminAttestConcurrent(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			d := newDev(hexID(300), "u1", KeyTPM, StatusActive, false)
			if err := s.CreateDevice(ctx, d); err != nil {
				t.Fatal(err)
			}
			const n = 8
			var wg sync.WaitGroup
			errs := make(chan error, 2*n)
			for i := 0; i < n; i++ {
				admin := fmt.Sprintf("admin-%d", i)
				wg.Add(2)
				go func() {
					defer wg.Done()
					if _, err := s.AdminAttestDevice(ctx, d.ID, admin, "ghi chú của "+admin, t0); err != nil {
						errs <- err
					}
				}()
				go func() {
					defer wg.Done()
					if _, _, err := s.AdminUnattestDevice(ctx, d.ID, t0); err != nil && !errors.Is(err, ErrNotAdminAttested) {
						errs <- err
					}
				}()
			}
			wg.Wait()
			close(errs)
			for err := range errs {
				t.Fatal(err)
			}
			got := mustGet(t, s, d.ID)
			switch got.AttestationMethod {
			case AttestAdmin:
				if got.Attested || got.AttestationNote != "ghi chú của "+got.AttestedBy {
					t.Fatalf("torn attestation: %+v", got)
				}
			case AttestNone:
				if got.Attested || got.AttestedBy != "" || got.AttestationNote != "" || !got.AttestedAt.IsZero() {
					t.Fatalf("torn withdrawal: %+v", got)
				}
			default:
				t.Fatalf("method %q", got.AttestationMethod)
			}

			// The owner racing other admins never gets their own device attested.
			own := newDev(hexID(301), "boss", KeyTPM, StatusActive, false)
			if err := s.CreateDevice(ctx, own); err != nil {
				t.Fatal(err)
			}
			var selfOK, otherOK int
			var mu sync.Mutex
			for i := 0; i < n; i++ {
				admin := "boss"
				if i%2 == 1 {
					admin = fmt.Sprintf("other-%d", i)
				}
				wg.Add(1)
				go func() {
					defer wg.Done()
					_, err := s.AdminAttestDevice(ctx, own.ID, admin, "ghi chú của "+admin, t0)
					mu.Lock()
					defer mu.Unlock()
					switch {
					case err == nil && admin == "boss":
						selfOK++
					case err == nil:
						otherOK++
					case admin == "boss" && errors.Is(err, ErrSelfAttest):
					default:
						t.Errorf("%s: %v", admin, err)
					}
				}()
			}
			wg.Wait()
			if selfOK != 0 || otherOK != n/2 || mustGet(t, s, own.ID).AttestedBy == "boss" {
				t.Fatalf("self %d other %d", selfOK, otherOK)
			}
		})
	}
}

// Migration 0010 maps legacy rows: attested=true -> platform, else none,
// and its CHECKs refuse inconsistent admin rows. Postgres only.
func TestMigration0010AttestationMethod(t *testing.T) {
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
	var m10 string
	for _, f := range files {
		if strings.HasPrefix(filepath.Base(f), "0010") {
			m10 = f
			continue
		}
		if filepath.Base(f) > "0010" {
			continue
		}
		b, _ := os.ReadFile(f)
		if _, err := pool.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
	}
	if m10 == "" {
		t.Fatal("migration 0010 not found")
	}
	if _, err := pool.Exec(ctx, `INSERT INTO devices (id, owner_sub, owner_username, name, platform, public_key, key_protection, attested, status)
		VALUES ($1,'u1','kien','a','linux','k1','tpm',TRUE,'active'), ($2,'u1','kien','b','linux','k2','tpm',FALSE,'active')`,
		hexID(1), hexID(2)); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(m10)
	if _, err := pool.Exec(ctx, string(b)); err != nil {
		t.Fatalf("0010: %v", err)
	}
	for id, want := range map[string]string{hexID(1): "platform", hexID(2): "none"} {
		var m string
		if err := pool.QueryRow(ctx, `SELECT attestation_method FROM devices WHERE id=$1`, id).Scan(&m); err != nil || m != want {
			t.Fatalf("%s: %q %v (want %q)", id, m, err, want)
		}
	}
	// The CHECKs: admin rows need attested_by <> owner, a note, a hardware key.
	for i, q := range []string{
		`UPDATE devices SET attestation_method='admin' WHERE id='` + hexID(2) + `'`, // no attested_by/at/note
		`UPDATE devices SET attestation_method='admin', attested_by='u1', attested_at=now(), attestation_note='đủ mười ký tự rồi' WHERE id='` + hexID(2) + `'`,
		`UPDATE devices SET attestation_method='admin', attested_by='a1', attested_at=now(), attestation_note='ngắn' WHERE id='` + hexID(2) + `'`,
		`UPDATE devices SET attestation_method='admin', attested_by='a1', attestation_note='đủ mười ký tự rồi' WHERE id='` + hexID(2) + `'`,
		`UPDATE devices SET key_protection='software', attestation_method='admin', attested_by='a1', attested_at=now(), attestation_note='đủ mười ký tự rồi' WHERE id='` + hexID(2) + `'`,
		`UPDATE devices SET attested=TRUE, attestation_method='admin', attested_by='a1', attested_at=now(), attestation_note='đủ mười ký tự rồi' WHERE id='` + hexID(2) + `'`,
		`UPDATE devices SET attested_by='a1' WHERE id='` + hexID(1) + `'`, // platform row with admin fields
		`UPDATE devices SET attestation_method='magic' WHERE id='` + hexID(1) + `'`,
	} {
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "check") {
			t.Errorf("CHECK %d not enforced: %v", i, err)
		}
	}
	if _, err := pool.Exec(ctx, `UPDATE devices SET attestation_method='admin', attested_by='a1', attested_at=now(),
		attestation_note='đủ mười ký tự rồi' WHERE id=$1`, hexID(2)); err != nil {
		t.Fatalf("valid admin row: %v", err)
	}
	// Review M1: an admin row with attested=true is refused, and a platform
	// row cannot drop attested.
	for i, q := range []string{
		`UPDATE devices SET attested=TRUE WHERE id='` + hexID(2) + `'`,
		`UPDATE devices SET attested=FALSE WHERE id='` + hexID(1) + `'`,
	} {
		if _, err := pool.Exec(ctx, q); err == nil || !strings.Contains(err.Error(), "check") {
			t.Errorf("M1 CHECK %d not enforced: %v", i, err)
		}
	}
}

// Review L1: with policy.admin_attestation off, the CA revokes at startup
// every live cert of admin-attested devices, idempotently.
func TestRevokeCertsOfAdminAttested(t *testing.T) {
	ctx := context.Background()
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			a := newDev(hexID(400), "u1", KeyTPM, StatusActive, false)
			b := newDev(hexID(401), "u2", KeySecureEnclave, StatusActive, false)
			plain := newDev(hexID(402), "u1", KeyTPM, StatusActive, false)
			platform := newDev(hexID(403), "u1", KeyTPM, StatusActive, true)
			for _, d := range []*Device{a, b, plain, platform} {
				if err := s.CreateDevice(ctx, d); err != nil {
					t.Fatal(err)
				}
			}
			for _, d := range []*Device{a, b} {
				if _, err := s.AdminAttestDevice(ctx, d.ID, "a9", testNote, t0); err != nil {
					t.Fatal(err)
				}
			}
			now := t0.Add(time.Hour)
			if devs, n, err := s.RevokeCertsOfAdminAttested(ctx, now); err != nil || devs != 0 || n != 0 {
				t.Fatalf("no certs: %d %d %v", devs, n, err)
			}
			mustCert(t, s, 1, "user-u1", "u1", a.ID, now.Add(time.Hour), t0, "db1:app")
			mustCert(t, s, 2, "user-u1", "u1", a.ID, now.Add(2*time.Hour), t0, "sshd-1:dev")
			mustCert(t, s, 3, "user-u2", "u2", b.ID, now.Add(time.Hour), t0, "db1:app")
			mustCert(t, s, 4, "user-u1", "u1", a.ID, now.Add(-time.Minute), t0, "db1:app") // expired
			mustCert(t, s, 5, "user-u1", "u1", plain.ID, now.Add(time.Hour), t0, "x")
			mustCert(t, s, 6, "user-u1", "u1", platform.ID, now.Add(time.Hour), t0, "db1:app")
			if err := s.RevokeSerial(ctx, 3); err != nil { // already revoked: not counted
				t.Fatal(err)
			}
			devs, n, err := s.RevokeCertsOfAdminAttested(ctx, now)
			if err != nil || devs != 1 || n != 2 {
				t.Fatalf("revoke: devices %d certs %d %v", devs, n, err)
			}
			rs, _ := s.RevokedSerials(ctx, now)
			sort.Slice(rs, func(i, j int) bool { return rs[i] < rs[j] })
			if fmt.Sprint(rs) != "[1 2 3]" {
				t.Fatalf("revoked serials: %v", rs)
			}
			if devs, n, err := s.RevokeCertsOfAdminAttested(ctx, now); err != nil || devs != 0 || n != 0 {
				t.Fatalf("second run must be a no-op: %d %d %v", devs, n, err)
			}
			// The attestations themselves are kept.
			if got := mustGet(t, s, a.ID); got.AttestationMethod != AttestAdmin {
				t.Fatalf("attestation dropped: %+v", got)
			}
		})
	}
}
