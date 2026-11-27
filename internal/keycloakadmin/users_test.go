package keycloakadmin_test

import (
	"bytes"
	"errors"
	"net/url"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin/kctest"
)

func seedUsers(kc *kctest.Fake) {
	kc.AddUser(kctest.User{Username: "kien", FirstName: "Kien", LastName: "Nguyen", Email: "kien@evgcorp.net", Enabled: true})
	kc.AddUser(kctest.User{Username: "kienle", FirstName: "Kien", LastName: "Le", Enabled: false})
	kc.AddUser(kctest.User{Username: "lan", FirstName: "Lan", LastName: "Tran", Email: "lan@evgcorp.net", Enabled: true})
	kc.AddUser(kctest.User{Username: "service-account-sshtrust-node-db1", Enabled: true})
	kc.AddUser(kctest.User{Username: "", FirstName: "Kien", Enabled: true})
}

func TestSearchUsers(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	seedUsers(kc)
	c := newClient(t, kc, nil)
	got, err := c.SearchUsers(adminCtx(), "kie", 10)
	if err != nil {
		t.Fatal(err)
	}
	// Disabled users are returned (callers decide); no username = dropped.
	if len(got) != 2 || got[0].Username != "kien" || got[1].Username != "kienle" {
		t.Fatalf("users = %+v", got)
	}
	if got[0].DisplayName != "Kien Nguyen" || got[0].Email != "kien@evgcorp.net" || !got[0].Enabled || got[1].Enabled {
		t.Errorf("fields = %+v", got)
	}
	// Service accounts are never offered.
	if got, err := c.SearchUsers(adminCtx(), "service-account", 10); err != nil || len(got) != 0 {
		t.Errorf("service accounts: %+v, %v", got, err)
	}
	// The query is escaped and bounded: max and briefRepresentation sent.
	q, _ := url.ParseQuery(kc.UserQueries[0])
	if q.Get("search") != "kie" || q.Get("max") != "10" || q.Get("briefRepresentation") != "true" {
		t.Errorf("query = %v", q)
	}
	if _, err := c.SearchUsers(adminCtx(), "a&max=1000&x=y", 5); err != nil {
		t.Fatal(err)
	}
	q, _ = url.ParseQuery(kc.UserQueries[len(kc.UserQueries)-1])
	if q.Get("search") != "a&max=1000&x=y" || q.Get("max") != "5" || q.Has("x") {
		t.Errorf("query not escaped: %v", q)
	}
	// Never more than limit, even if Keycloak ignores max.
	kc.Set(func(f *kctest.Fake) {
		f.UsersBody = `[{"username":"a1","enabled":true},{"username":"a2","enabled":true},{"username":"a3","enabled":true}]`
	})
	if got, err := c.SearchUsers(adminCtx(), "a", 2); err != nil || len(got) != 2 {
		t.Errorf("limit: %+v, %v", got, err)
	}
}

func TestSearchUsersRejectsBadInput(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	c := newClient(t, kc, nil)
	for _, q := range []string{"", strings.Repeat("a", keycloakadmin.MaxSearchLen+1), "*", "a*", "\"kien\"", "a\nb", "a\x00", "\xff\xfe",
		// L-1: LIKE metacharacters and invisible format characters (Cf).
		"%", "a%", "__", "k_en", "a\\", "\\%", "ki\u200ben", "\u202ekien", "kien\ufeff", "\u2066ab"} {
		if _, err := c.SearchUsers(adminCtx(), q, 10); !errors.Is(err, keycloakadmin.ErrInvalidSearch) {
			t.Errorf("q %q: err = %v, want ErrInvalidSearch", q, err)
		}
	}
	for _, n := range []int{0, -1, keycloakadmin.MaxSearchResults + 1} {
		if _, err := c.SearchUsers(adminCtx(), "kien", n); err == nil {
			t.Errorf("limit %d accepted", n)
		}
	}
	if len(kc.UserQueries) != 0 {
		t.Errorf("invalid input reached Keycloak: %v", kc.UserQueries)
	}
}

func TestLookupUserExact(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	seedUsers(kc)
	c := newClient(t, kc, nil)
	ctx := adminCtx()
	u, found, err := c.LookupUser(ctx, "kien")
	if err != nil || !found || u.Username != "kien" || !u.Enabled || u.DisplayName != "Kien Nguyen" {
		t.Fatalf("kien: %+v %v %v", u, found, err)
	}
	q, _ := url.ParseQuery(kc.UserQueries[0])
	if q.Get("username") != "kien" || q.Get("exact") != "true" {
		t.Errorf("query = %v", q)
	}
	if u, found, err := c.LookupUser(ctx, "kienle"); err != nil || !found || u.Enabled {
		t.Errorf("disabled user: %+v %v %v", u, found, err)
	}
	for _, name := range []string{"kie", "nobody", "service-account-sshtrust-node-db1", "KIEN"} {
		if _, found, err := c.LookupUser(ctx, name); err != nil || found {
			t.Errorf("%s: found=%v err=%v, want not found", name, found, err)
		}
	}
	// A Keycloak without exact=true answers a substring match: only the
	// exact username counts.
	kc.Set(func(f *kctest.Fake) {
		f.UsersBody = `[{"username":"kienle","enabled":true},{"username":"xkien","enabled":true}]`
	})
	if _, found, err := c.LookupUser(ctx, "kien"); err != nil || found {
		t.Errorf("substring answer: found=%v err=%v", found, err)
	}
	if _, _, err := c.LookupUser(ctx, ""); err == nil {
		t.Error("empty username accepted")
	}
}

func TestDirectoryErrorsNeverLeak(t *testing.T) {
	kc := kctest.New()
	defer kc.Close()
	seedUsers(kc)
	var logs bytes.Buffer
	ctx := adminCtx()
	c := newClient(t, kc, &logs)

	// Keycloak 5xx / 401 / 403 / garbage: status (or sentinel) only.
	for name, set := range map[string]func(f *kctest.Fake){
		"500":     func(f *kctest.Fake) { f.FailUsers = true },
		"403":     func(f *kctest.Fake) { f.FailUsers, f.UsersStatus = false, 403 },
		"401":     func(f *kctest.Fake) { f.UsersStatus = 401 },
		"garbage": func(f *kctest.Fake) { f.UsersStatus, f.UsersBody = 0, `{"error":"leaky-detail"` },
	} {
		kc.Set(set)
		_, err := c.SearchUsers(ctx, "kien", 5)
		_, _, lerr := c.LookupUser(ctx, "kien")
		for _, e := range []error{err, lerr} {
			if e == nil || strings.Contains(e.Error(), "leaky-detail") || strings.Contains(e.Error(), adminTok) {
				t.Errorf("%s: err = %v", name, e)
			}
		}
		switch name {
		case "403":
			if !errors.Is(err, keycloakadmin.ErrForbidden) || !errors.Is(lerr, keycloakadmin.ErrForbidden) {
				t.Errorf("403: %v / %v", err, lerr)
			}
		case "401":
			if !errors.Is(err, keycloakadmin.ErrUnauthorized) || !errors.Is(lerr, keycloakadmin.ErrUnauthorized) {
				t.Errorf("401: %v / %v", err, lerr)
			}
		}
	}
	if strings.Contains(logs.String(), adminTok) {
		t.Errorf("log leaks the token: %s", logs.String())
	}
}
