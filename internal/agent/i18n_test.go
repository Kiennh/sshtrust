package agent

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// useLanguage switches the process language for one test and restores the
// Vietnamese default that TestMain pins.
func useLanguage(t *testing.T, lang i18n.Language) {
	t.Helper()
	previous := i18n.CurrentLanguage()
	i18n.SetLanguage(string(lang))
	t.Cleanup(func() { i18n.SetLanguage(string(previous)) })
}

func TestEnglishTranslationsForCoreErrors(t *testing.T) {
	useLanguage(t, i18n.EN)

	if _, err := ParseTarget(":bad"); err == nil || !strings.Contains(err.Error(), "server:account") {
		t.Fatalf("ParseTarget English error = %v", err)
	}
	if _, err := CompletionScript("tcsh", &CmdSpec{}, "sshtrust"); err == nil || !strings.Contains(err.Error(), "not supported") {
		t.Fatalf("CompletionScript English error = %v", err)
	}
	if err := ValidServer(api.MyServer{Name: "bad name", Hostname: "host", Port: 22}); err == nil || !strings.Contains(err.Error(), "invalid server name") {
		t.Fatalf("ValidServer English error = %v", err)
	}
	if got := HumanDuration(0); got != "expired" {
		t.Fatalf("HumanDuration English = %q", got)
	}
}

// explainEN returns the English text of err, with the language set for the test.
func explainEN(t *testing.T, err error) string {
	t.Helper()
	useLanguage(t, i18n.EN)
	return Explain(err)
}

func TestEnglishUnauthorizedAndLoginRequired(t *testing.T) {
	err := &HTTPError{Method: "GET", Path: "/v1/devices", Status: http.StatusUnauthorized, StatusText: "401 Unauthorized", Message: "token hết hạn"}
	got := explainEN(t, err)
	for _, want := range []string{"the CA rejected the login session", "CA: token hết hạn", "run `sshtrust login` and try again"} {
		if !strings.Contains(got, want) {
			t.Fatalf("401 English = %q, missing %q", got, want)
		}
	}
	if !errors.Is(err, ErrLoginRequired) {
		t.Fatal("401 must still count as login required")
	}
	// The sentinel follows the language in force when its text is read.
	useLanguage(t, i18n.EN)
	if msg := ErrLoginRequired.Error(); msg != "sign-in required" {
		t.Fatalf("ErrLoginRequired English = %q", msg)
	}
}

func TestEnglishForbiddenByLegacyText(t *testing.T) {
	cases := map[string]string{
		"device is not active":    "has not been approved or has been revoked",
		"unknown device":          "the CA does not know this device",
		"step-up required":        "multi-factor authentication",
		"attestation required":    "hardware attestation",
		"belongs to another user": "belongs to another user",
		"no ssh principals":       "there is no suitable permission",
		"bad proof":               "proof of key possession",
		"nothing matches":         "the CA rejected the request",
	}
	for message, want := range cases {
		err := &HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: http.StatusForbidden, StatusText: "403 Forbidden", Message: message}
		if got := explainEN(t, err); !strings.Contains(got, want) {
			t.Errorf("403 %q English = %q, missing %q", message, got, want)
		}
	}
}

// A CA that sends a code is read by the code only: its text is never matched.
func TestEnglishForbiddenByCodeBeforeText(t *testing.T) {
	err := &HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: http.StatusForbidden, StatusText: "403 Forbidden",
		Code: api.ErrCodeForbidden, Message: "device is not active"}
	got := explainEN(t, err)
	if !strings.Contains(got, "the CA rejected the request") || strings.Contains(got, "approved") {
		t.Fatalf("code must win over text: %q", got)
	}
}

func TestEnglishUnknownCodeIsNotTextMatched(t *testing.T) {
	err := &HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: http.StatusForbidden, StatusText: "403 Forbidden",
		Code: "some_future_code", Message: "no ssh principals"}
	got := explainEN(t, err)
	if strings.Contains(got, "suitable permission") || !strings.Contains(got, "the CA rejected the request") {
		t.Fatalf("unknown code must fall back to the status, not to text: %q", got)
	}
}

func TestEnglishCodeHeadlinesAndNextSteps(t *testing.T) {
	cases := []struct {
		name string
		err  *HTTPError
		want []string
	}{
		{"device inactive", &HTTPError{Status: http.StatusConflict, Code: api.ErrCodeDeviceNotActive},
			[]string{"has not been approved or has been revoked", "wait for an administrator"}},
		{"device revoked", &HTTPError{Status: http.StatusConflict, Code: api.ErrCodeDeviceRevoked},
			[]string{"the device has been revoked", "sshtrust unenroll --local"}},
		{"reauth", &HTTPError{Status: http.StatusUnauthorized, Code: api.ErrCodeReauthRequired},
			[]string{"needs a fresh sign-in", "run `sshtrust login`"}},
		{"software key", &HTTPError{Status: http.StatusConflict, Code: api.ErrCodeSoftwareKey},
			[]string{"requires a hardware key", "sshtrust status"}},
	}
	for _, tc := range cases {
		got := explainEN(t, tc.err)
		for _, want := range tc.want {
			if !strings.Contains(got, want) {
				t.Errorf("%s: English = %q, missing %q", tc.name, got, want)
			}
		}
	}
}

// The device id of an unknown device is a parameter from the network: it is
// inserted as an argument, cleaned, and never read as a format string.
func TestEnglishParamsAreArgumentsOnly(t *testing.T) {
	err := &HTTPError{Status: http.StatusBadRequest, Code: api.ErrCodeDeviceNotFound,
		Params: map[string]string{"device_id": "dev-%d%%\x1b[31m"}}
	got := explainEN(t, err)
	if strings.Contains(got, "\x1b") {
		t.Fatalf("escape sequence reached the message: %q", got)
	}
	if !strings.Contains(got, "device dev-%d%% [31m") {
		t.Fatalf("parameter was not inserted as text: %q", got)
	}
}

func TestEnglishRateLimitParameter(t *testing.T) {
	err := &HTTPError{Status: http.StatusTooManyRequests, Code: api.ErrCodeAuthRateLimited,
		Params: map[string]string{"retry_after_seconds": "30"}}
	if got := explainEN(t, err); !strings.Contains(got, "try again in 30 seconds") {
		t.Fatalf("rate limit English = %q", got)
	}
	// A missing parameter is shown as empty text rather than as a bare verb.
	missing := &HTTPError{Status: http.StatusTooManyRequests, Code: api.ErrCodeAuthRateLimited}
	if got := explainEN(t, missing); strings.Contains(got, "%s") {
		t.Fatalf("missing parameter left a verb: %q", got)
	}
}

func TestCleanErrorBodyBoundsAndCleans(t *testing.T) {
	params := map[string]string{}
	for i := 0; i < 40; i++ {
		params[strings.Repeat("k", i+1)] = "v\x07"
	}
	code, got := cleanErrorBody(api.ErrorResponse{Code: "device_not_found\x1b", Params: params})
	if code != "device_not_found " {
		t.Fatalf("code = %q", code)
	}
	if len(got) != maxErrorParams {
		t.Fatalf("kept %d params, want %d", len(got), maxErrorParams)
	}
	for k, v := range got {
		if strings.ContainsAny(v, "\x07") || len(k) > maxErrorParamKey {
			t.Fatalf("param %q=%q not cleaned/bounded", k, v)
		}
	}
}

func TestEnglishNetworkAndServerErrors(t *testing.T) {
	network := &NetworkError{URL: "https://ca.example.com", Err: errors.New("connection refused")}
	got := explainEN(t, network)
	if !strings.Contains(got, "could not connect to CA https://ca.example.com") || !strings.Contains(got, "hint:") {
		t.Fatalf("network English = %q", got)
	}
	server := &HTTPError{Status: http.StatusBadGateway, StatusText: "502 Bad Gateway"}
	if got := explainEN(t, server); !strings.Contains(got, "the CA is experiencing an error (502 Bad Gateway)") {
		t.Fatalf("server English = %q", got)
	}
}

func TestEnglishConflictAndNotFound(t *testing.T) {
	signing := &HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: http.StatusConflict, StatusText: "409 Conflict"}
	if got := explainEN(t, signing); !strings.Contains(got, "access changed while the certificate was being issued") {
		t.Fatalf("sign conflict English = %q", got)
	}
	if got := explainEN(t, &HTTPError{Status: http.StatusNotFound, StatusText: "404 Not Found"}); !strings.HasPrefix(got, "not found") {
		t.Fatalf("404 English = %q", got)
	}
}

// Every code this client maps must have text in both catalogs, so a code can
// never show a raw key.
func TestCodeMessageTableIsTranslated(t *testing.T) {
	for code, cm := range codeMessageKey {
		for _, key := range []string{cm.msg, cm.next} {
			if key == "" {
				continue
			}
			for _, lang := range []i18n.Language{i18n.VI, i18n.EN} {
				if _, ok := i18n.CatalogValue(lang, key); !ok {
					t.Errorf("code %q: key %q missing from the %s catalog", code, key, lang)
				}
			}
		}
	}
}

// Every code this client maps must be a code of the API: a typo would make the
// mapping silently dead. The API list grows over time, so unmapped codes are not
// an error here; they are shown by HTTP status.
func TestCodeMessageTableUsesAPICodes(t *testing.T) {
	known := map[string]bool{}
	for _, code := range api.ErrorCodes {
		known[code] = true
	}
	for code := range codeMessageKey {
		if !known[code] {
			t.Errorf("codeMessageKey maps %q, which is not in api.ErrorCodes", code)
		}
	}
}

// A coded refusal keeps the CA's diagnostic in parentheses, then the reason and
// the next step, in that order.
func TestEnglishNoPrincipalsOrder(t *testing.T) {
	err := &HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: http.StatusForbidden, StatusText: "403 Forbidden",
		Code: api.ErrCodeNoPrincipals, Message: "no principal"}
	got := explainEN(t, err)
	i := strings.Index(got, "(CA: no principal)")
	j := strings.Index(got, "common causes")
	k := strings.Index(got, "next step")
	if i < 0 || j < i || k < j {
		t.Fatalf("order wrong: %q", got)
	}
}

func TestEnglishCodedParamsAndConflict(t *testing.T) {
	skew := &HTTPError{Status: http.StatusForbidden, Code: api.ErrCodeProofClockSkew, Params: map[string]string{"max_skew_seconds": "120"}}
	if got := explainEN(t, skew); !strings.Contains(got, "by more than 120 seconds") {
		t.Fatalf("clock skew English = %q", got)
	}
	retry := &HTTPError{Status: http.StatusTooManyRequests, Code: api.ErrCodeTooManyRequests, Params: map[string]string{"retry_after_seconds": "7"}}
	if got := explainEN(t, retry); !strings.Contains(got, "try again in 7 seconds") {
		t.Fatalf("too many requests English = %q", got)
	}
	changed := &HTTPError{Method: "POST", Path: "/v1/ssh/sign", Status: http.StatusConflict, Code: api.ErrCodeAccessChanged}
	if got := explainEN(t, changed); !strings.Contains(got, "access changed while the certificate was being issued") {
		t.Fatalf("access changed English = %q", got)
	}
}
