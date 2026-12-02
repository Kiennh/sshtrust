package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

// L3: a login-required failure exits with exitLoginRequired, and with --json it
// also writes error_code "login_required" to stdout. Other exit statuses do not
// change.
func TestReportExitStatuses(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want int
	}{
		{"nil", nil, 0},
		{"login required", agent.ErrLoginRequired, exitLoginRequired},
		{"401 token_missing", &agent.HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeTokenMissing}, exitLoginRequired},
		{"401 reauth_required keeps 1", &agent.HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeReauthRequired}, 1},
		{"403 keeps 1", &agent.HTTPError{Status: http.StatusForbidden, Code: api.ErrCodeForbidden}, 1},
		{"usage keeps 2", errUsage{"bad flag"}, 2},
		{"ssh exit keeps its own", errExit(5), 5},
		{"plain keeps 1", errors.New("boom"), 1},
	} {
		var errw bytes.Buffer
		if got := report(&errw, tc.err); got != tc.want {
			t.Errorf("%s: exit %d, want %d (stderr %q)", tc.name, got, tc.want, errw.String())
		}
	}
}

func TestReportCommandWritesLoginRequiredJSONOnlyWithJSONFlag(t *testing.T) {
	withJSON := &agent.Parsed{Flags: map[string][]string{"json": {"true"}}}
	noJSON := &agent.Parsed{Flags: map[string][]string{}}
	cases := []struct {
		name     string
		p        *agent.Parsed
		err      error
		wantCode int
		wantJSON bool
	}{
		{"json login required", withJSON, agent.ErrLoginRequired, exitLoginRequired, true},
		{"text login required", noJSON, agent.ErrLoginRequired, exitLoginRequired, false},
		{"json other error", withJSON, fmt.Errorf("boom"), 1, false},
		{"json reauth", withJSON, &agent.HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeReauthRequired}, 1, false},
	}
	for _, tc := range cases {
		var out, errw bytes.Buffer
		code := reportCommand(&out, &errw, tc.p, tc.err)
		if code != tc.wantCode {
			t.Errorf("%s: exit %d, want %d", tc.name, code, tc.wantCode)
		}
		if errw.Len() == 0 {
			t.Errorf("%s: no message on stderr", tc.name)
		}
		if !tc.wantJSON {
			if out.Len() != 0 {
				t.Errorf("%s: unexpected stdout %q", tc.name, out.String())
			}
			continue
		}
		var got loginRequiredJSON
		if err := json.Unmarshal(bytes.TrimSpace(out.Bytes()), &got); err != nil {
			t.Fatalf("%s: stdout is not one JSON object: %v (%q)", tc.name, err, out.String())
		}
		if got.ErrorCode != "login_required" || got.Error == "" {
			t.Errorf("%s: got %+v", tc.name, got)
		}
		if strings.Count(out.String(), "\n") != 1 {
			t.Errorf("%s: want one line, got %q", tc.name, out.String())
		}
	}
}

// End to end through the dispatcher: `log --json` with no token exits 77.
func TestLogWithoutLoginExitsLoginRequired(t *testing.T) {
	e := newTestEnv(t)
	e.a.token = func(context.Context) (string, error) { return "", agent.ErrLoginRequired }
	if code := e.exec("log", "--json"); code != exitLoginRequired {
		t.Fatalf("exit %d, want %d (stderr %q)", code, exitLoginRequired, e.errw.String())
	}
	if !strings.Contains(e.out.String(), `"error_code":"login_required"`) {
		t.Fatalf("no login_required error on stdout: %q", e.out.String())
	}
}
