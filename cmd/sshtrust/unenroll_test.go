package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/registry"
)

func (e *testEnv) keyExists() bool {
	_, err := os.Stat(filepath.Join(e.a.dir, "device_ecdsa"))
	return err == nil
}

// fakeCA points the app at a CA that answers every revoke with status.
func (e *testEnv) fakeCA(status int) *int {
	calls := new(int)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if status != http.StatusNoContent {
			w.Write([]byte(`{"error":"x"}`))
		}
	}))
	e.t.Cleanup(ts.Close)
	e.a.ca = &agent.CAClient{BaseURL: ts.URL}
	return calls
}

func (e *testEnv) enrolledWithConfig() string {
	e.t.Helper()
	e.enrollApproved()
	e.a.cfg.KeyProtection = "software"
	if err := saveConfig(e.a.dir, e.a.cfg); err != nil {
		e.t.Fatal(err)
	}
	if !e.keyExists() {
		e.t.Fatal("device key missing after enroll")
	}
	return e.a.cfg.DeviceID
}

func TestUnenrollSuccessRevokesThenForgets(t *testing.T) {
	e := newTestEnv(t)
	id := e.enrolledWithConfig()
	if code := e.exec("unenroll", "--yes"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	d, err := e.store.GetDevice(context.Background(), id)
	if err != nil || d.Status != registry.StatusRevoked {
		t.Fatalf("device not revoked at CA: %+v %v", d, err)
	}
	if e.keyExists() {
		t.Error("key survived")
	}
	if c := savedConfig(t, e.a.dir); c.DeviceID != "" || c.KeyProtection != "" {
		t.Errorf("config keeps device: %+v", c)
	}
	if !strings.Contains(e.out.String(), "sshtrust enroll") || !strings.Contains(e.out.String(), "thu hồi") {
		t.Errorf("message:\n%s", e.out)
	}
	// Enrolling again works and gives a new device (new key).
	e.reset()
	if code := e.exec("enroll"); code != 0 {
		t.Fatalf("re-enroll: %d %s", code, e.errw)
	}
	if e.a.cfg.DeviceID == "" || e.a.cfg.DeviceID == id {
		t.Fatalf("expected a new device id, got %q (old %q)", e.a.cfg.DeviceID, id)
	}
}

func TestUnenrollCAErrorKeepsKey(t *testing.T) {
	e := newTestEnv(t)
	id := e.enrolledWithConfig()
	calls := e.fakeCA(http.StatusInternalServerError)
	if code := e.exec("unenroll", "--yes"); code != 1 {
		t.Fatalf("code %d %s", code, e.errw)
	}
	if *calls != 1 || !e.keyExists() || e.a.cfg.DeviceID != id {
		t.Fatalf("local identity must stay: calls=%d key=%v id=%q", *calls, e.keyExists(), e.a.cfg.DeviceID)
	}
	if !strings.Contains(e.errw.String(), "--local") {
		t.Errorf("should hint --local:\n%s", e.errw)
	}
}

func TestUnenrollNeedsLogin(t *testing.T) {
	e := newTestEnv(t)
	e.enrolledWithConfig()
	e.a.token = func(context.Context) (string, error) { return "", agent.ErrLoginRequired }
	if code := e.exec("unenroll", "--yes"); code != 1 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(e.errw.String(), "sshtrust login") || !e.keyExists() {
		t.Errorf("%s key=%v", e.errw, e.keyExists())
	}
}

func TestUnenroll404StillForgets(t *testing.T) {
	e := newTestEnv(t)
	e.enrolledWithConfig()
	e.fakeCA(http.StatusNotFound)
	if code := e.exec("unenroll", "--yes"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if e.keyExists() || e.a.cfg.DeviceID != "" {
		t.Error("local identity should be wiped")
	}
}

func TestUnenrollLocalSkipsCA(t *testing.T) {
	e := newTestEnv(t)
	id := e.enrolledWithConfig()
	calls := e.fakeCA(http.StatusInternalServerError)
	e.tok = "" // no login needed either
	e.a.token = func(context.Context) (string, error) { return "", agent.ErrLoginRequired }
	if code := e.exec("unenroll", "--yes", "--local"); code != 0 {
		t.Fatalf("%d %s", code, e.errw)
	}
	if *calls != 0 || e.keyExists() {
		t.Fatalf("calls=%d key=%v", *calls, e.keyExists())
	}
	if !strings.Contains(e.out.String(), id) {
		t.Errorf("should name the device left on the CA:\n%s", e.out)
	}
}

func TestUnenrollNotEnrolled(t *testing.T) {
	e := newTestEnv(t)
	if code := e.exec("unenroll"); code != 0 || !strings.Contains(e.out.String(), "chưa đăng ký") {
		t.Fatalf("%d\n%s\n%s", code, e.out, e.errw)
	}
}

func TestUnenrollNoTTYNeedsYes(t *testing.T) {
	e := newTestEnv(t)
	id := e.enrolledWithConfig()
	if code := e.exec("unenroll"); code != 2 {
		t.Fatalf("code %d %s", code, e.errw)
	}
	if !strings.Contains(e.errw.String(), "--yes") || !e.keyExists() {
		t.Errorf("%s key=%v", e.errw, e.keyExists())
	}
	if d, _ := e.store.GetDevice(context.Background(), id); d.Status == registry.StatusRevoked {
		t.Error("must not revoke")
	}
}

func TestUnenrollPrompt(t *testing.T) {
	e := newTestEnv(t)
	id := e.enrolledWithConfig()
	e.a.interactive = func() bool { return true }
	e.setInput("n\n")
	if code := e.exec("unenroll"); code != 130 || !e.keyExists() {
		t.Fatalf("decline: code %d key=%v", code, e.keyExists())
	}
	e.reset()
	e.setInput("y\n")
	if code := e.exec("unenroll"); code != 0 || e.keyExists() {
		t.Fatalf("accept: code %d %s key=%v", code, e.errw, e.keyExists())
	}
	if d, _ := e.store.GetDevice(context.Background(), id); d.Status != registry.StatusRevoked {
		t.Error("not revoked")
	}
}
