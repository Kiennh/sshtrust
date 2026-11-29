package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// hasControl reports a control character in s other than newline and tab (the
// layout characters the CLI itself prints).
func hasControl(s string) bool {
	for _, r := range s {
		if r != '\n' && r != '\t' && unicode.IsControl(r) {
			return true
		}
	}
	return false
}

// fakeDevicesCA serves a device whose name, platform, status and key_protection
// carry terminal sequences (OSC 52 clipboard write, screen clear, OSC title),
// and answers every request with failure when fail is set, with a CA message
// carrying a bell and an escape sequence (R4-05).
func fakeDevicesCA(t *testing.T, fail bool) *httptest.Server {
	t.Helper()
	dev := map[string]any{
		"id": "dev-1", "name": "laptop\x1b]52;c;ZXZpbA==\x07", "platform": "linux\x1b[2J",
		"key_protection": "software", "status": "active\x1b]0;pwned\x07", "created_at": time.Now(),
	}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if fail {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "bị từ chối\x07\x1b]52;c;ZXZpbA==\x07"})
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/v1/devices":
			_ = json.NewEncoder(w).Encode(dev)
		case r.Method == http.MethodGet && r.URL.Path == "/v1/devices":
			_ = json.NewEncoder(w).Encode([]any{dev})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(ts.Close)
	return ts
}

// A device name from the CA is printed by enroll and status only after
// agent.Clean: no control sequence reaches the terminal (R4-05).
func TestDeviceFieldsFromCAAreCleanedOnOutput(t *testing.T) {
	e := newTestEnv(t)
	ts := fakeDevicesCA(t, false)
	e.a.ca = &agent.CAClient{BaseURL: ts.URL}

	if code := e.exec("enroll", "--name", "laptop"); code != 0 {
		t.Fatalf("enroll: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	if got := e.out.String() + e.errw.String(); hasControl(got) || !strings.Contains(got, "laptop") {
		t.Fatalf("enroll output unsafe or wrong: %q", got)
	}

	e.reset()
	e.a.cfg.DeviceID = "dev-1"
	if code := e.exec("status"); code != 0 {
		t.Fatalf("status: exit %d\nout: %s\nerr: %s", code, e.out, e.errw)
	}
	got := e.out.String() + e.errw.String()
	if hasControl(got) {
		t.Fatalf("status printed control characters from the CA: %q", got)
	}
	if !strings.Contains(got, "dev-1") {
		t.Fatalf("device line missing: %q", got)
	}
}

// The CA's error message is printed cleaned as well.
func TestCAErrorMessageIsCleanedOnOutput(t *testing.T) {
	e := newTestEnv(t)
	ts := fakeDevicesCA(t, true)
	e.a.ca = &agent.CAClient{BaseURL: ts.URL}
	e.a.cfg.DeviceID = "dev-1"
	_ = e.exec("status")
	got := e.out.String() + e.errw.String()
	if hasControl(got) {
		t.Fatalf("CA error printed control characters: %q", got)
	}
	if !strings.Contains(got, "bị từ chối") {
		t.Fatalf("CA message not shown: %q", got)
	}
}
