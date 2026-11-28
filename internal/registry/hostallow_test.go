package registry

import (
	"context"
	"errors"
	"strconv"
	"sync"
	"testing"
)

func hostAllowAudit(action string) HostAllowAudit {
	return func(e *HostAllowEntry) (*AuditEvent, error) {
		return &AuditEvent{At: t0, Source: SourceCA, Action: action, Result: ResultOK, TargetType: "host_allow",
			TargetID: e.Pattern, ActorSub: e.CreatedBy, Detail: map[string]any{"pattern": e.Pattern}}, nil
	}
}

func hostAllowEvents(t *testing.T, s Store, action string) []*AuditEvent {
	t.Helper()
	evs, err := s.QueryAudit(context.Background(), AuditFilter{Actions: []string{action}, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	return evs
}

func TestStoreHostAllow(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			add := func(p string, max int) error {
				return s.AddHostAllow(ctx, &HostAllowEntry{Pattern: p, CreatedBy: "a1", CreatedByUsername: "admin", CreatedAt: t0},
					max, hostAllowAudit("host_allow.add"))
			}
			if l, err := s.ListHostAllow(ctx); err != nil || len(l) != 0 {
				t.Fatalf("empty: %v %v", l, err)
			}
			for _, p := range []string{"*.prod.evg.internal", "ads3", "10.0.0.5"} {
				if err := add(p, 3); err != nil {
					t.Fatalf("%s: %v", p, err)
				}
			}
			if err := add("ads3", 0); !errors.Is(err, ErrExists) {
				t.Fatalf("duplicate: %v", err)
			}
			if err := add("x.evg.internal", 3); !errors.Is(err, ErrHostAllowLimit) {
				t.Fatalf("limit: %v", err)
			}
			for _, bad := range []*HostAllowEntry{
				{Pattern: "", CreatedBy: "a1"}, {Pattern: "ADS4", CreatedBy: "a1"}, {Pattern: "a b", CreatedBy: "a1"},
				{Pattern: "a/b", CreatedBy: "a1"}, {Pattern: `a\b`, CreatedBy: "a1"}, {Pattern: "x.evg.internal"},
				{Pattern: string(make([]byte, 254)), CreatedBy: "a1"}, nil,
			} {
				if err := s.AddHostAllow(ctx, bad, 0, hostAllowAudit("host_allow.add")); !errors.Is(err, ErrInvalidHostAllow) {
					t.Errorf("%+v: %v", bad, err)
				}
			}
			if err := s.AddHostAllow(ctx, &HostAllowEntry{Pattern: "y.evg.internal", CreatedBy: "a1"}, 0, nil); !errors.Is(err, ErrInvalidHostAllow) {
				t.Errorf("nil audit: %v", err)
			}
			l, err := s.ListHostAllow(ctx)
			if err != nil || len(l) != 3 || l[0].Pattern != "*.prod.evg.internal" || l[1].Pattern != "10.0.0.5" || l[2].Pattern != "ads3" ||
				l[2].CreatedBy != "a1" || l[2].CreatedByUsername != "admin" || !l[2].CreatedAt.Equal(t0) {
				t.Fatalf("list %+v %v", l, err)
			}
			if evs := hostAllowEvents(t, s, "host_allow.add"); len(evs) != 3 {
				t.Fatalf("add events %d", len(evs))
			}

			// Audit failures roll the change back.
			boom := errors.New("boom")
			failing := func(*HostAllowEntry) (*AuditEvent, error) { return nil, boom }
			if err := s.AddHostAllow(ctx, &HostAllowEntry{Pattern: "z.evg.internal", CreatedBy: "a1", CreatedAt: t0}, 0, failing); !errors.Is(err, boom) {
				t.Fatalf("add audit error: %v", err)
			}
			nilEvent := func(*HostAllowEntry) (*AuditEvent, error) { return nil, nil }
			if err := s.AddHostAllow(ctx, &HostAllowEntry{Pattern: "z.evg.internal", CreatedBy: "a1", CreatedAt: t0}, 0, nilEvent); err == nil {
				t.Fatal("add without event")
			}
			if _, err := s.DeleteHostAllow(ctx, "ads3", failing); !errors.Is(err, boom) {
				t.Fatalf("delete audit error: %v", err)
			}
			if l, _ := s.ListHostAllow(ctx); len(l) != 3 {
				t.Fatalf("rolled-back changes visible: %d", len(l))
			}

			e, err := s.DeleteHostAllow(ctx, "ads3", hostAllowAudit("host_allow.remove"))
			if err != nil || e.Pattern != "ads3" || e.CreatedBy != "a1" {
				t.Fatalf("delete: %+v %v", e, err)
			}
			for _, p := range []string{"ads3", "ADS3", "", "nope"} {
				if _, err := s.DeleteHostAllow(ctx, p, hostAllowAudit("host_allow.remove")); !errors.Is(err, ErrNotFound) {
					t.Errorf("delete %q again: %v", p, err)
				}
			}
			if _, err := s.DeleteHostAllow(ctx, "10.0.0.5", nil); !errors.Is(err, ErrInvalidHostAllow) {
				t.Errorf("nil audit: %v", err)
			}
			if evs := hostAllowEvents(t, s, "host_allow.remove"); len(evs) != 1 || evs[0].TargetID != "ads3" {
				t.Fatalf("remove events %+v", evs)
			}
			if err := add("ads3", 3); err != nil {
				t.Fatalf("re-add after delete: %v", err)
			}
		})
	}
}

// Concurrent adds of one pattern: exactly one succeeds, the others get
// ErrExists (never a unique violation); concurrent adds of distinct patterns
// never exceed the cap.
func TestStoreHostAllowConcurrent(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			const n = 12
			errs := make([]error, n)
			var wg sync.WaitGroup
			for i := range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs[i] = s.AddHostAllow(ctx, &HostAllowEntry{Pattern: "same.evg.internal", CreatedBy: "a" + strconv.Itoa(i), CreatedAt: t0},
						100, hostAllowAudit("host_allow.add"))
				}()
			}
			wg.Wait()
			ok, exists := 0, 0
			for _, err := range errs {
				switch {
				case err == nil:
					ok++
				case errors.Is(err, ErrExists):
					exists++
				default:
					t.Errorf("unexpected: %v", err)
				}
			}
			if ok != 1 || exists != n-1 {
				t.Fatalf("ok %d exists %d", ok, exists)
			}
			for i := range n {
				wg.Add(1)
				go func() {
					defer wg.Done()
					errs[i] = s.AddHostAllow(ctx, &HostAllowEntry{Pattern: "h" + strconv.Itoa(i) + ".evg.internal", CreatedBy: "a1", CreatedAt: t0},
						5, hostAllowAudit("host_allow.add"))
				}()
			}
			wg.Wait()
			if l, _ := s.ListHostAllow(ctx); len(l) != 5 {
				t.Fatalf("cap exceeded: %d", len(l))
			}
			for _, err := range errs {
				if err != nil && !errors.Is(err, ErrHostAllowLimit) {
					t.Errorf("unexpected: %v", err)
				}
			}
			if evs := hostAllowEvents(t, s, "host_allow.add"); len(evs) != 5 {
				t.Fatalf("events %d", len(evs))
			}
		})
	}
}
