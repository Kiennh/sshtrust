package agent

import (
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/evgcorp/sshtrust/internal/i18n"
)

// localizedSentinel preserves errors.Is identity while resolving its display text
// using the active client language at the time Error is called.
type localizedSentinel struct{ key string }

func (e localizedSentinel) Error() string { return i18n.T(e.key) }

// ErrLoginRequired means the user must run `sshtrust login` (no token, session
// expired, or the CA rejected the token with 401).
var ErrLoginRequired error = localizedSentinel{key: "error.login_required"}

// loginRequiredError keeps the user-facing message while matching
// errors.Is(err, ErrLoginRequired).
type loginRequiredError struct {
	msg string
	err error
}

func (e *loginRequiredError) Error() string { return e.msg }
func (e *loginRequiredError) Unwrap() error { return e.err }
func (e *loginRequiredError) Is(t error) bool {
	return t == ErrLoginRequired
}

// HTTPError is a non-2xx answer from the CA.
type HTTPError struct {
	Method, Path string
	Status       int
	StatusText   string // "403 Forbidden"
	Message      string // CA's {"error": ...}
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s: %s (%s)", e.Method, e.Path, e.StatusText, e.Message)
}

// Is makes a 401 from the CA count as "login required".
func (e *HTTPError) Is(t error) bool {
	return t == ErrLoginRequired && e.Status == http.StatusUnauthorized
}

// NetworkError means the CA could not be reached at all.
type NetworkError struct {
	URL string
	Err error
}

// Error cleans the text it carries. The cause comes from the network stack and
// can contain names from the peer's certificate (a x509 hostname mismatch lists
// the certificate's DNS names, which may hold ESC; R6-01), so every caller that
// prints it is covered, not only those that remember to call Clean.
func (e *NetworkError) Error() string {
	if e == nil {
		return ""
	}
	return CleanLines(i18n.T("error.network", Clean(e.URL), Clean(errorText(e.Err))))
}
func (e *NetworkError) Unwrap() error { return e.Err }

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

// Explain turns an error into a localized message with a suggested next step.
// Errors it does not recognise are returned unchanged. The CA's own message is
// always kept in parentheses so nothing is hidden from the user. Translation
// and parameter insertion happen before the final CleanLines pass.
func Explain(err error) string {
	return CleanLines(explain(err))
}

func explain(err error) string {
	if err == nil {
		return ""
	}
	var he *HTTPError
	if !errors.As(err, &he) {
		var ne *NetworkError
		if errors.As(err, &ne) {
			return ne.Error() + "\n  " + i18n.T("error.network_hint")
		}
		return err.Error()
	}
	detail := ""
	if he.Message != "" {
		detail = " (CA: " + Clean(he.Message) + ")"
	}
	switch he.Status {
	case http.StatusUnauthorized:
		return i18n.T("error.unauthorized") + detail + "\n  " + i18n.T("error.unauthorized_next")
	case http.StatusForbidden:
		return explainForbidden(he, detail)
	case http.StatusConflict:
		if strings.HasPrefix(he.Path, "/v1/ssh/sign") {
			return i18n.T("error.conflict.sign") + detail + "\n  " + i18n.T("error.conflict.sign_next")
		}
		return i18n.T("error.conflict.generic") + detail
	case http.StatusNotFound:
		return i18n.T("error.not_found") + detail
	case http.StatusBadRequest:
		return i18n.T("error.bad_request") + detail
	}
	if he.Status >= 500 {
		return i18n.T("error.server", Clean(he.StatusText)) + detail + "\n  " + i18n.T("error.server_next")
	}
	return he.Error()
}

func explainForbidden(he *HTTPError, detail string) string {
	m := strings.ToLower(he.Message)
	switch {
	case strings.Contains(m, "device is not active"):
		return i18n.T("error.forbidden.device_inactive") + detail + "\n  " + i18n.T("error.forbidden.device_inactive_next")
	case strings.Contains(m, "unknown device"):
		return i18n.T("error.forbidden.unknown_device") + detail + "\n  " + i18n.T("error.forbidden.unknown_device_next")
	case strings.Contains(m, "step-up"):
		return i18n.T("error.forbidden.step_up") + detail + "\n  " + i18n.T("error.forbidden.step_up_next")
	case strings.Contains(m, "attestation"):
		return i18n.T("error.forbidden.attestation") + detail
	case strings.Contains(m, "another user"):
		return i18n.T("error.forbidden.another_user") + detail
	case strings.Contains(m, "no ssh principals"), strings.Contains(m, "no principals"):
		return i18n.T("error.forbidden.no_principals") + detail + "\n  " + i18n.T("error.forbidden.no_principals_reason") + "\n  " + i18n.T("error.forbidden.no_principals_next")
	case strings.Contains(m, "proof"):
		return i18n.T("error.forbidden.proof") + detail + "\n  " + i18n.T("error.forbidden.proof_hint")
	}
	return i18n.T("error.forbidden.generic") + detail + "\n  " + i18n.T("error.forbidden.generic_next")
}

// ErrLoginRequiredForTest builds a localized login-required error; tests in
// other packages use it to simulate an expired session.
func ErrLoginRequiredForTest() error {
	return &loginRequiredError{msg: i18n.T("error.login_expired"), err: ErrLoginRequired}
}

// IsNotFound reports whether err is a 404 answer from the CA.
func IsNotFound(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && he.Status == http.StatusNotFound
}
