package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/registry"
)

// rejectingTokens always fails with a fixed, recognisable error.
type rejectingTokens struct{ err error }

func (r rejectingTokens) Verify(context.Context, string) (*authn.Identity, error) {
	return nil, r.err
}

func newLogServer(t *testing.T, tv TokenVerifier, level slog.Level) (http.Handler, *bytes.Buffer) {
	t.Helper()
	var buf bytes.Buffer
	srv := &Server{
		Tokens: tv,
		Store:  registry.NewMemoryStore(),
		Log:    slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: level})),
	}
	return srv.Handler(), &buf
}

func assert401(t *testing.T, code int, body []byte, want string) {
	t.Helper()
	if code != http.StatusUnauthorized {
		t.Fatalf("want 401, got %d %s", code, body)
	}
	var e api.ErrorResponse
	if err := json.Unmarshal(body, &e); err != nil {
		t.Fatalf("decode error body: %v", err)
	}
	if e.Error != want {
		t.Fatalf("client message = %q, want %q", e.Error, want)
	}
}

func TestAuthLogsRejectionReason(t *testing.T) {
	const reason = `oidc: expected audience "sshtrust-ca" got ["account"]`
	const token = "eyJhbGciOiJFUzI1NiJ9.SECRET-PAYLOAD-xyz.SECRET-SIG-abc"
	h, logs := newLogServer(t, rejectingTokens{errors.New(reason)}, slog.LevelInfo)

	rec := do(t, h, "GET", "/v1/devices", token, nil)
	assert401(t, rec.Code, rec.Body.Bytes(), "token không hợp lệ")
	if strings.Contains(rec.Body.String(), "audience") {
		t.Fatalf("rejection reason leaked to client: %s", rec.Body)
	}

	out := logs.String()
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 1 {
		t.Fatalf("want exactly one log line, got %d: %s", len(lines), out)
	}
	var entry map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("decode log: %v", err)
	}
	if entry["level"] != "WARN" || entry["msg"] != "token rejected" {
		t.Fatalf("unexpected log entry: %v", entry)
	}
	if entry["err"] != reason {
		t.Fatalf("err = %v, want %q", entry["err"], reason)
	}
	if entry["path"] != "/v1/devices" || entry["method"] != "GET" || entry["remote"] == "" {
		t.Fatalf("missing request context: %v", entry)
	}
	for _, s := range []string{token, "SECRET-PAYLOAD", "SECRET-SIG", "Bearer", "Authorization"} {
		if strings.Contains(out, s) {
			t.Fatalf("log contains %q: %s", s, out)
		}
	}
}

// A verifier that echoes the token in its error must still not leak it.
func TestAuthLogRedactsTokenInError(t *testing.T) {
	const token = "eyJ.LEAKY-TOKEN-123.sig"
	h, logs := newLogServer(t, rejectingTokens{errors.New("bad jwt " + token)}, slog.LevelInfo)

	rec := do(t, h, "GET", "/v1/devices", token, nil)
	assert401(t, rec.Code, rec.Body.Bytes(), "token không hợp lệ")
	if out := logs.String(); strings.Contains(out, "LEAKY-TOKEN") || !strings.Contains(out, "[redacted-token]") {
		t.Fatalf("token not redacted: %s", out)
	}
}

func TestAuthLogTruncatesLongError(t *testing.T) {
	h, logs := newLogServer(t, rejectingTokens{errors.New(strings.Repeat("A", 10000))}, slog.LevelInfo)
	do(t, h, "GET", "/v1/devices", "tok", nil)
	if n := logs.Len(); n > 2000 {
		t.Fatalf("log line too long: %d bytes", n)
	}
	if !strings.Contains(logs.String(), "(truncated)") {
		t.Fatalf("expected truncation marker: %s", logs)
	}
}

func TestAuthMissingHeaderNotWarned(t *testing.T) {
	h, logs := newLogServer(t, rejectingTokens{errors.New("unused")}, slog.LevelInfo)
	rec := do(t, h, "GET", "/v1/devices", "", nil)
	assert401(t, rec.Code, rec.Body.Bytes(), "thiếu bearer token")
	if logs.Len() != 0 {
		t.Fatalf("missing header must not log at INFO+: %s", logs)
	}
}
