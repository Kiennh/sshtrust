package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/evgcorp/sshtrust/internal/i18n"
)

// M2 at the CLI: the login prints through the writer of the app. A translated
// line with a URL that has %3A escapes, and Keycloak-like text with %s, %d and
// %!, must reach stdout unchanged (the bug was a format string at this point).
func TestLoginOutputIsPrintedVerbatim(t *testing.T) {
	var out, errw bytes.Buffer
	a := newApp(t.TempDir(), &clientConfig{CAURL: "https://ca.test"}, &out, &errw)
	url := "https://sso.test/auth?redirect_uri=http%3A%2F%2F127.0.0.1%3A4321%2Fcallback&next=%s%d%!"
	a.login.Out("%s\n", i18n.T("login.open_browser", url))
	a.login.Out("%s\n", i18n.T("login.sso_warning", "oidc: %s %d %! %3A"))
	got := out.String()
	if !strings.Contains(got, url) {
		t.Fatalf("login URL not printed verbatim:\n%s", got)
	}
	if strings.Contains(got, "%!(") || strings.Contains(got, "MISSING") {
		t.Fatalf("login output was formatted:\n%s", got)
	}
	if !strings.Contains(got, "oidc: %s %d %! %3A") {
		t.Fatalf("Keycloak-like text not printed verbatim:\n%s", got)
	}
}
