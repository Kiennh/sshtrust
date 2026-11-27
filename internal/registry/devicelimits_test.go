package registry

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

func pendingDevice(id, sub, user string, created time.Time) *Device {
	return &Device{ID: id, OwnerSub: sub, OwnerUsername: user, Name: "d", Platform: Linux,
		PublicKey: "k" + id, KeyProtection: KeySoftware, Status: StatusPending, CreatedAt: created, LastSeenAt: created}
}

// Security review M3(c): CreateDeviceLimited caps pending devices per owner,
// atomically (concurrent enrollments cannot overshoot).
func TestStoreCreateDeviceLimited(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			for i := range 3 {
				if err := s.CreateDeviceLimited(ctx, pendingDevice(hexID(100+i), "u1", "kien", t0), 3); err != nil {
					t.Fatalf("pending %d: %v", i, err)
				}
			}
			if err := s.CreateDeviceLimited(ctx, pendingDevice(hexID(110), "u1", "kien", t0), 3); !errors.Is(err, ErrTooManyPending) {
				t.Fatalf("4th pending: %v", err)
			}
			// Active devices are not capped and do not count.
			act := pendingDevice(hexID(111), "u1", "kien", t0)
			act.Status = StatusActive
			if err := s.CreateDeviceLimited(ctx, act, 3); err != nil {
				t.Fatalf("active: %v", err)
			}
			// Other owners have their own count; duplicates stay ErrExists.
			if err := s.CreateDeviceLimited(ctx, pendingDevice(hexID(120), "u2", "lan", t0), 3); err != nil {
				t.Fatalf("u2: %v", err)
			}
			if err := s.CreateDeviceLimited(ctx, pendingDevice(hexID(120), "u2", "lan", t0), 3); !errors.Is(err, ErrExists) {
				t.Fatalf("dup: %v", err)
			}
			bad := pendingDevice(hexID(121), "u2", "lan", t0)
			bad.KeyProtection = "hsm"
			if err := s.CreateDeviceLimited(ctx, bad, 3); !errors.Is(err, ErrInvalidDevice) {
				t.Fatalf("invalid: %v", err)
			}
			// Leaving pending frees a slot.
			if err := s.SetDeviceStatus(ctx, hexID(100), StatusRevoked); err != nil {
				t.Fatal(err)
			}
			if err := s.CreateDeviceLimited(ctx, pendingDevice(hexID(112), "u1", "kien", t0), 3); err != nil {
				t.Fatalf("after revoke: %v", err)
			}

			// Concurrent enrollments of one owner: exactly the cap succeeds.
			var wg sync.WaitGroup
			var mu sync.Mutex
			okN := 0
			for i := range 10 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if s.CreateDeviceLimited(ctx, pendingDevice(hexID(200+i), "u3", "minh", t0), 4) == nil {
						mu.Lock()
						okN++
						mu.Unlock()
					}
				}()
			}
			wg.Wait()
			if okN != 4 {
				t.Fatalf("concurrent: %d created, want 4", okN)
			}
		})
	}
}

func TestStoreListDevicesFilteredAndOwners(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			mk := func(n int, sub, user string, st DeviceStatus, created time.Time) {
				d := pendingDevice(hexID(n), sub, user, created)
				d.Status = st
				if err := s.CreateDevice(ctx, d); err != nil {
					t.Fatal(err)
				}
			}
			mk(1, "u1", "kien", StatusActive, t0)
			mk(2, "u1", "kien", StatusPending, t0.Add(time.Minute))
			mk(3, "u2", "lan", StatusActive, t0.Add(2*time.Minute))
			mk(4, "u2", "lan", StatusRevoked, t0.Add(3*time.Minute))
			mk(5, "u3", "Zed", StatusPending, t0.Add(4*time.Minute))

			ids := func(ds []*Device) []string {
				var out []string
				for _, d := range ds {
					out = append(out, d.ID)
				}
				return out
			}
			eq := func(got []string, want ...int) bool {
				if len(got) != len(want) {
					return false
				}
				for i, w := range want {
					if got[i] != hexID(w) {
						return false
					}
				}
				return true
			}
			// Postgres only sets created_at from its own clock; compare
			// orders only on the memory store, sets everywhere.
			ordered := name == "memory"
			for _, tc := range []struct {
				f    DeviceFilter
				want []int
			}{
				{DeviceFilter{}, []int{5, 4, 3, 2, 1}},
				{DeviceFilter{Limit: 2}, []int{5, 4}},
				{DeviceFilter{Status: StatusPending}, []int{5, 2}},
				{DeviceFilter{Owner: "kien"}, []int{2, 1}},
				{DeviceFilter{Owner: "u2"}, []int{4, 3}},
				{DeviceFilter{Owner: "u2", Status: StatusActive}, []int{3}},
				{DeviceFilter{Owner: "nobody"}, nil},
			} {
				ds, err := s.ListDevicesFiltered(ctx, tc.f)
				if err != nil {
					t.Fatal(err)
				}
				if len(ds) != len(tc.want) || (ordered && !eq(ids(ds), tc.want...)) {
					t.Errorf("%+v: got %v, want %v", tc.f, ids(ds), tc.want)
				}
			}

			os, err := s.ListDeviceOwners(ctx, 0)
			if err != nil {
				t.Fatal(err)
			}
			// Byte order: "Zed" < "kien" < "lan".
			if len(os) != 3 || os[0].Username != "Zed" || os[1].Sub != "u1" || os[1].Devices != 2 || os[1].ActiveDevices != 1 ||
				os[2].Sub != "u2" || os[2].Devices != 2 || os[2].ActiveDevices != 1 {
				t.Fatalf("owners: %+v", os)
			}
			if os, _ := s.ListDeviceOwners(ctx, 2); len(os) != 2 || os[1].Username != "kien" {
				t.Fatalf("owners limit: %+v", os)
			}
		})
	}
}
