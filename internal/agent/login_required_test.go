package agent

import (
	"errors"
	"fmt"
	"net/http"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
)

// L3: LoginRequired is the machine-level test behind the login-required exit
// status of the CLI. It must hold for every login error and for nothing else,
// in particular not for reauth_required, which is also a 401.
func TestLoginRequiredClassification(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"sentinel", ErrLoginRequired, true},
		{"login-required wrapper", &loginRequiredError{msg: "x", err: ErrLoginRequired}, true},
		{"401 token_missing", &HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeTokenMissing}, true},
		{"401 token_invalid, wrapped", fmt.Errorf("servers: %w", &HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeTokenInvalid}), true},
		{"401 without code", &HTTPError{Status: http.StatusUnauthorized}, true},
		{"401 reauth_required", &HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeReauthRequired}, false},
		{"403 forbidden", &HTTPError{Status: http.StatusForbidden, Code: api.ErrCodeForbidden}, false},
		{"network", &NetworkError{URL: "https://ca.test", Err: errors.New("refused")}, false},
		{"plain", errors.New("boom"), false},
		{"nil", nil, false},
	} {
		if got := LoginRequired(tc.err); got != tc.want {
			t.Errorf("%s: LoginRequired = %v, want %v", tc.name, got, tc.want)
		}
	}
}
