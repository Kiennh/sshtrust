package agent

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/oauth2"
)

// R6-01: text from the network, from the CA or from Keycloak that reaches the
// terminal carries no control character (ESC starts a terminal sequence). A
// x509 hostname error lists the names of the peer's certificate, which may hold
// ESC: that is the case tested here.

const escText = "x509: certificate is valid for a\x1b[2J.example, not ca.test"

func noControl(t *testing.T, what, s string) {
	t.Helper()
	for _, r := range s {
		if r == 0x1b || (r < ' ' && r != '\n') || r == 0x7f {
			t.Fatalf("%s carries control character %U: %q", what, r, s)
		}
	}
}

// The error itself is clean, wherever it is printed from, and so is Explain.
func TestNetworkErrorCleansCause(t *testing.T) {
	ne := &NetworkError{URL: "https://ca.test\x1b[0m", Err: errors.New(escText)}
	noControl(t, "NetworkError.Error()", ne.Error())
	noControl(t, "Explain(NetworkError)", Explain(ne))
	if !strings.Contains(ne.Error(), "x509: certificate is valid for a") {
		t.Fatalf("the cause was dropped: %q", ne.Error())
	}
}

// The KRL warnings go through one place, which cleans the whole text.
func TestHostKRLWarningIsCleaned(t *testing.T) {
	var got []string
	s := &HostKRLStore{Warn: func(msg string) { got = append(got, msg) }}
	s.warn("cảnh báo: không tải được KRL từ %s (%v)", "https://ca.test", errors.New(escText))
	if len(got) != 1 {
		t.Fatalf("warnings = %q", got)
	}
	noControl(t, "KRL warning", got[0])
}

// The binding error names the issuer of a stored token, which came from the
// CA's answer: it is cleaned when Logout prints it.
func TestBindingErrorIsCleaned(t *testing.T) {
	e := &errBinding{field: "issuer", oldVal: "https://a\x1b[2J", newVal: "https://b‮"}
	noControl(t, "errBinding", e.Error())
}

// Keycloak's discovery answer names an issuer that is not the one asked for:
// go-oidc quotes it in the error. Logout prints that error (the SSO warning) and
// must not carry the ESC to the terminal.
func TestLogoutWarningCleansKeycloakText(t *testing.T) {
	mux := http.NewServeMux()
	var srv *httptest.Server
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                 srv.URL + "/other\x1b[2J",
			"authorization_endpoint": srv.URL + "/auth",
			"token_endpoint":         srv.URL + "/token",
		})
	})
	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	var out strings.Builder
	l := &Login{Issuer: srv.URL, ClientID: "sshtrust-client", Dir: t.TempDir(),
		Out: func(format string, a ...any) { out.WriteString(sprintf(format, a...)) }}
	if err := l.Save(&oauth2.Token{AccessToken: "a", RefreshToken: "r", Expiry: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := l.Logout(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cảnh báo") {
		t.Fatalf("no warning printed: %q", out.String())
	}
	noControl(t, "logout output", out.String())
}
