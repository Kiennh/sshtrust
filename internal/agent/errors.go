package agent

import (
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// localizedSentinel preserves errors.Is identity while resolving its display text
// using the active client language at the time Error is called. It is a comparable
// value, so two sentinels with the same key are the same error.
type localizedSentinel struct{ key string }

func (e localizedSentinel) Error() string { return i18n.T(e.key) }

// ErrLoginRequired means the user must run `sshtrust login` (no token, session
// expired, or the CA rejected the token with 401).
var ErrLoginRequired error = localizedSentinel{key: "error.login_required"}

// LoginRequired reports whether err means the user must run `sshtrust login`:
// ErrLoginRequired, or a 401 of the CA. A 401 with code reauth_required is not
// a missing login (the session exists and needs a fresh sign-in), so it is not
// reported here. The CLI uses it for its login-required exit status (see
// cmd/sshtrust report), which must not depend on the text of the error.
func LoginRequired(err error) bool {
	var he *HTTPError
	if errors.As(err, &he) && he.Code == api.ErrCodeReauthRequired {
		return false
	}
	return errors.Is(err, ErrLoginRequired)
}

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
	StatusText   string            // "403 Forbidden"
	Message      string            // CA's {"error": ...}: a Vietnamese diagnostic, kept as a fallback
	Code         string            // CA's {"code": ...}; "" when the CA predates error codes
	Params       map[string]string // CA's {"params": ...}: untrusted, cleaned; only ever passed as arguments
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s: %s (%s)", e.Method, e.Path, e.StatusText, e.Message)
}

// Is makes a 401 from the CA count as "login required".
func (e *HTTPError) Is(t error) bool {
	return t == ErrLoginRequired && e.Status == http.StatusUnauthorized
}

// Limits on the error body of the CA. The body is read with a size cap already;
// these bound what is kept from it.
const (
	maxErrorCodeLen  = 64
	maxErrorParams   = 16
	maxErrorParamKey = 64
	maxErrorParamLen = 256
)

// cleanErrorBody keeps the parts of a CA error body this client uses. Every
// string is cleaned, so none of them can carry control sequences to a terminal.
func cleanErrorBody(e api.ErrorResponse) (string, map[string]string) {
	code := truncateRunes(Clean(e.Code), maxErrorCodeLen)
	if len(e.Params) == 0 {
		return code, nil
	}
	names := make([]string, 0, len(e.Params))
	for k := range e.Params {
		names = append(names, k)
	}
	sort.Strings(names)
	params := make(map[string]string, min(len(names), maxErrorParams))
	for _, k := range names {
		if len(params) == maxErrorParams {
			break
		}
		params[truncateRunes(Clean(k), maxErrorParamKey)] = truncateRunes(Clean(e.Params[k]), maxErrorParamLen)
	}
	return code, params
}

func truncateRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// codeMessage says how one CA error code is shown: the headline, an optional
// reason and next step (both translated keys, "" when absent), and the names of
// the ErrorResponse.Params passed as arguments of the headline, in order. A
// missing parameter is passed as "".
type codeMessage struct {
	msg, reason, next string
	params            []string
}

// codeMessageKey maps the CA error codes this client shows specifically: those a
// CLI command can meet (enrollment, signing, devices, CA and host certificates).
// Admin-only codes are not here: they are shown by their HTTP status, without
// matching any text of the CA's message. Codes of a newer CA that are not listed
// take the same route.
var codeMessageKey = map[string]codeMessage{
	api.ErrCodeReauthRequired:        {msg: "error.reauth_required", next: "error.reauth_required_next"},
	api.ErrCodeTokenMissing:          {msg: "error.login_required", next: "error.unauthorized_next"},
	api.ErrCodeTokenInvalid:          {msg: "error.unauthorized", next: "error.unauthorized_next"},
	api.ErrCodeAuthRateLimited:       {msg: "error.auth_rate_limited", next: "error.auth_rate_limited_next", params: []string{"retry_after_seconds"}},
	api.ErrCodeTooManyRequests:       {msg: "error.too_many_requests_retry", next: "error.server_next", params: []string{"retry_after_seconds"}},
	api.ErrCodeDeviceNotFound:        {msg: "error.device_not_found", next: "error.forbidden.unknown_device_next", params: []string{"device_id"}},
	api.ErrCodeUnknownDevice:         {msg: "error.forbidden.unknown_device", next: "error.forbidden.unknown_device_next"},
	api.ErrCodeDeviceNotActive:       {msg: "error.forbidden.device_inactive", next: "error.forbidden.device_inactive_next"},
	api.ErrCodeDeviceRevoked:         {msg: "error.device_revoked", next: "error.device_revoked_next"},
	api.ErrCodeDeviceDeleted:         {msg: "error.device_deleted", next: "error.device_deleted_next"},
	api.ErrCodeDeviceNotOwned:        {msg: "error.forbidden.another_user"},
	api.ErrCodeDeviceExists:          {msg: "error.device_exists", next: "error.device_exists_next"},
	api.ErrCodeTooManyPendingDevices: {msg: "error.too_many_pending_devices", params: []string{"max"}},
	api.ErrCodeSoftwareKey:           {msg: "error.software_key", next: "error.software_key_next"},
	api.ErrCodeAttestationRequired:   {msg: "error.forbidden.attestation"},
	api.ErrCodeAttestationFailed:     {msg: "error.attestation_failed"},
	api.ErrCodeStepUpRequired:        {msg: "error.forbidden.step_up", next: "error.forbidden.step_up_next"},
	api.ErrCodeNoPrincipals:          {msg: "error.forbidden.no_principals", reason: "error.forbidden.no_principals_reason", next: "error.forbidden.no_principals_next"},
	api.ErrCodeProofInvalid:          {msg: "error.forbidden.proof"},
	api.ErrCodeProofClockSkew:        {msg: "error.proof_clock_skew", next: "error.proof_clock_skew_next", params: []string{"max_skew_seconds"}},
	api.ErrCodeAccessChanged:         {msg: "error.conflict.sign", next: "error.conflict.sign_next"},
	api.ErrCodeTooManyPrincipals:     {msg: "error.too_many_principals", params: []string{"max"}},
	api.ErrCodePrincipalInvalid:      {msg: "error.principal_invalid", params: []string{"max_len"}},
	api.ErrCodeHostCAMissing:         {msg: "krl.unsupported"},
	api.ErrCodePolicyDenied:          {msg: "error.policy_denied", next: "error.forbidden.generic_next"},
	api.ErrCodeUnauthorized:          {msg: "error.unauthorized", next: "error.unauthorized_next"},
	api.ErrCodeForbidden:             {msg: "error.forbidden.generic", next: "error.forbidden.generic_next"},
	api.ErrCodeNotFound:              {msg: "error.not_found"},
	api.ErrCodeConflict:              {msg: "error.conflict.generic"},
	api.ErrCodeBadRequest:            {msg: "error.bad_request"},
}

// render returns the headline, the reason and the next step (empty when absent).
// Parameters are cleaned and inserted as arguments; they are never a format.
func (cm codeMessage) render(params map[string]string) (headline, reason, next string) {
	if len(cm.params) == 0 {
		headline = i18n.T(cm.msg)
	} else {
		args := make([]any, len(cm.params))
		for i, name := range cm.params {
			args[i] = Clean(params[name])
		}
		headline = i18n.T(cm.msg, args...)
	}
	if cm.reason != "" {
		reason = i18n.T(cm.reason)
	}
	if cm.next != "" {
		next = i18n.T(cm.next)
	}
	return headline, reason, next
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
	// The code decides first. Only an answer without a code (an older CA) is read
	// by its text, and only as far as the legacy checks below go.
	if he.Code != "" {
		if cm, ok := codeMessageKey[he.Code]; ok {
			headline, reason, next := cm.render(he.Params)
			text := headline + detail
			if reason != "" {
				text += "\n  " + reason
			}
			return withNext(text, next)
		}
	}
	return explainStatus(he, detail, he.Code == "")
}

// explainStatus shows an answer by its HTTP status. legacy enables the text
// checks for CAs that send no error code; with a code they are never used.
func explainStatus(he *HTTPError, detail string, legacy bool) string {
	switch he.Status {
	case http.StatusUnauthorized:
		return withNext(i18n.T("error.unauthorized")+detail, i18n.T("error.unauthorized_next"))
	case http.StatusForbidden:
		return explainForbidden(he, detail, legacy)
	case http.StatusConflict:
		if strings.HasPrefix(he.Path, "/v1/ssh/sign") {
			return withNext(i18n.T("error.conflict.sign")+detail, i18n.T("error.conflict.sign_next"))
		}
		return i18n.T("error.conflict.generic") + detail
	case http.StatusNotFound:
		return i18n.T("error.not_found") + detail
	case http.StatusBadRequest:
		return i18n.T("error.bad_request") + detail
	}
	if he.Status >= 500 {
		return withNext(i18n.T("error.server", Clean(he.StatusText))+detail, i18n.T("error.server_next"))
	}
	return he.Error()
}

// withNext appends the next-step line, if there is one.
func withNext(text, next string) string {
	if next == "" {
		return text
	}
	return text + "\n  " + next
}

func explainForbidden(he *HTTPError, detail string, legacy bool) string {
	if legacy {
		m := strings.ToLower(he.Message)
		switch {
		case strings.Contains(m, "device is not active"):
			return withNext(i18n.T("error.forbidden.device_inactive")+detail, i18n.T("error.forbidden.device_inactive_next"))
		case strings.Contains(m, "unknown device"):
			return withNext(i18n.T("error.forbidden.unknown_device")+detail, i18n.T("error.forbidden.unknown_device_next"))
		case strings.Contains(m, "step-up"):
			return withNext(i18n.T("error.forbidden.step_up")+detail, i18n.T("error.forbidden.step_up_next"))
		case strings.Contains(m, "attestation"):
			return i18n.T("error.forbidden.attestation") + detail
		case strings.Contains(m, "another user"):
			return i18n.T("error.forbidden.another_user") + detail
		case strings.Contains(m, "no ssh principals"), strings.Contains(m, "no principals"):
			return i18n.T("error.forbidden.no_principals") + detail + "\n  " + i18n.T("error.forbidden.no_principals_reason") + "\n  " + i18n.T("error.forbidden.no_principals_next")
		case strings.Contains(m, "proof"):
			return i18n.T("error.forbidden.proof") + detail + "\n  " + i18n.T("error.forbidden.proof_hint")
		}
	}
	return withNext(i18n.T("error.forbidden.generic")+detail, i18n.T("error.forbidden.generic_next"))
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
