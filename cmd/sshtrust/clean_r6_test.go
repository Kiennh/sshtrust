package main

import (
	"errors"
	"net/http"
	"strings"
	"testing"
)

// R6-01: a network error whose text holds ESC (a x509 hostname error lists the
// names of the peer's certificate, which may hold control characters) does not
// reach the terminal, on any path that prints it.

// escTransport fails every request with a network error carrying ESC, as a
// peer with a crafted certificate would.
type escTransport struct{}

func (escTransport) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("x509: certificate is valid for a\x1b[2J.example, not ca.test")
}

func noEscape(t *testing.T, what, s string) {
	t.Helper()
	if strings.ContainsAny(s, "\x1b\x07") {
		t.Fatalf("%s carries an escape character: %q", what, s)
	}
}

// The stale-cache warning of `servers --refresh` prints the network error: the
// cached list is still used, and the warning is clean.
func TestServersWarningCleansNetworkError(t *testing.T) {
	e := newTestEnv(t)
	e.enrollApproved()
	e.seed()
	if code := e.exec("servers"); code != 0 { // fills the cache
		t.Fatalf("servers: exit %d\nerr: %s", code, e.errw)
	}
	e.reset()
	e.a.ca.HTTP = &http.Client{Transport: escTransport{}}

	if code := e.exec("servers", "--refresh"); code != 0 {
		t.Fatalf("servers --refresh: exit %d\nerr: %s", code, e.errw)
	}
	if !strings.Contains(e.errw.String(), "dùng danh sách đã lưu") {
		t.Fatalf("no stale-cache warning: %s", e.errw)
	}
	noEscape(t, "warning", e.errw.String())
	noEscape(t, "output", e.out.String())
}

// The error report path cleans both usage errors (the user's own arguments and
// flag names) and other errors.
func TestReportCleansErrors(t *testing.T) {
	var buf strings.Builder
	report(&buf, errUsage{"cờ không hợp lệ \x1b[2J"})
	noEscape(t, "usage error", buf.String())

	buf.Reset()
	report(&buf, errors.New("không kết nối được CA: x509: a\x1b[2J"))
	noEscape(t, "generic error", buf.String())
}
