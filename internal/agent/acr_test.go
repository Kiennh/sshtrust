package agent

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// jwtWithPayload builds an unsigned JWT-shaped string whose payload is payload.
// The signature is not checked by the client, so a fake one is enough.
func jwtWithPayload(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func TestValidateRequiredACR(t *testing.T) {
	ok := []string{"", "1", "2", "a.b-c_d", "urn-acr", strings.Repeat("a", 64)}
	bad := []string{"2 3", "2;x", "é", "a/b", "a%20b", "2\n", "a:b", strings.Repeat("a", 65)}
	for _, s := range ok {
		if err := ValidateRequiredACR(s); err != nil {
			t.Errorf("%q refused: %v", s, err)
		}
	}
	for _, s := range bad {
		if err := ValidateRequiredACR(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestFetchClientConfigRequiredACR(t *testing.T) {
	base := `"issuer":"https://sso.example/r","client_id":"c"`
	ts, _ := discoveryCA(t, 200, `{`+base+`,"required_acr":"2"}`)
	d, err := FetchClientConfig(context.Background(), ts.URL, nil)
	if err != nil || d.RequiredACR != "2" {
		t.Fatalf("required_acr: %+v %v", d, err)
	}
	ts, _ = discoveryCA(t, 200, `{`+base+`}`)
	d, err = FetchClientConfig(context.Background(), ts.URL, nil)
	if err != nil || d.RequiredACR != "" {
		t.Fatalf("absent: %+v %v", d, err)
	}
	for name, v := range map[string]string{
		"khoảng trắng":     `"2 3"`,
		"ký tự lạ":         `"2;rm"`,
		"quá dài":          `"` + strings.Repeat("a", 65) + `"`,
		"không phải chuỗi": `2`,
	} {
		ts, _ := discoveryCA(t, 200, `{`+base+`,"required_acr":`+v+`}`)
		if d, err := FetchClientConfig(context.Background(), ts.URL, nil); err == nil {
			t.Errorf("%s: accepted %+v", name, d)
		}
	}
}

func TestDiscoveryCacheRejectsBadRequiredACR(t *testing.T) {
	dir := t.TempDir()
	c := &DiscoveryCache{CAURL: "https://ca", FetchedAt: time.Now(),
		ClientDiscovery: ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", RequiredACR: "2\n3"}}
	if err := SaveDiscoveryCache(dir, c); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadDiscoveryCache(dir, "https://ca"); !errors.Is(err, ErrNoCache) {
		t.Fatalf("bad required_acr in cache accepted: %v", err)
	}
}

// acrOfAuthURL runs Browser against a fake Keycloak and returns the
// authorization URL the browser was sent to.
func acrOfAuthURL(t *testing.T, acr string) string {
	t.Helper()
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.ACR = acr
	var authURL string
	l.OpenURL = func(u string) {
		authURL = u
		go func() {
			resp, err := http.Get(u)
			if err == nil {
				resp.Body.Close()
			}
		}()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := l.Browser(ctx); err != nil {
		t.Fatal(err)
	}
	return authURL
}

func TestLoginBrowserSendsACR(t *testing.T) {
	u, err := url.Parse(acrOfAuthURL(t, "2"))
	if err != nil {
		t.Fatal(err)
	}
	if got := u.Query().Get("acr_values"); got != "2" {
		t.Fatalf("acr_values = %q, want 2", got)
	}
	if u.Query().Get("code_challenge_method") != "S256" {
		t.Fatal("PKCE lost when acr_values is sent")
	}
	u, _ = url.Parse(acrOfAuthURL(t, ""))
	if _, ok := u.Query()["acr_values"]; ok {
		t.Fatalf("acr_values sent without a requirement: %q", u.RawQuery)
	}
}

func TestLoginBrowserRefusesInvalidACR(t *testing.T) {
	f := newFakeOIDC(t)
	l, _ := newLogin(t, f)
	l.ACR = "2 3"
	l.OpenURL = func(string) { t.Error("browser opened with an invalid acr") }
	if _, err := l.Browser(context.Background()); err == nil {
		t.Fatal("invalid acr accepted")
	}
}

func TestLoginDeviceWarnsOnACR(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	l.ACR = "2"
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := l.Device(ctx); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cảnh báo") || !strings.Contains(out.String(), "mức xác thực 2") {
		t.Fatalf("no acr warning: %q", out.String())
	}
	if !strings.Contains(out.String(), "ABCD-EFGH") {
		t.Fatalf("device flow output lost: %q", out.String())
	}
}

func TestLoginDeviceSilentWithoutACR(t *testing.T) {
	f := newFakeOIDC(t)
	l, out := newLogin(t, f)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if _, err := l.Device(ctx); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out.String(), "cảnh báo") {
		t.Fatalf("unexpected warning: %q", out.String())
	}
}

func TestACRMismatch(t *testing.T) {
	cases := []struct {
		name, required, payload string
		wantGot                 string
		wantBad                 bool
	}{
		{"khớp", "2", `{"acr":"2","sub":"u"}`, "2", false},
		{"lệch", "2", `{"acr":"1","sub":"u"}`, "1", true},
		{"thiếu claim", "2", `{"sub":"u"}`, "", true},
		{"không yêu cầu", "", `{"acr":"1"}`, "", false},
		{"acr số", "2", `{"acr":2}`, "2", false},
	}
	for _, c := range cases {
		got, bad := ACRMismatch(c.required, jwtWithPayload(c.payload))
		if got != c.wantGot || bad != c.wantBad {
			t.Errorf("%s: got (%q,%v) want (%q,%v)", c.name, got, bad, c.wantGot, c.wantBad)
		}
	}
	// Opaque or undecodable tokens: nothing to compare, so no warning.
	for _, tok := range []string{"opaque-token", "a.b.c", "x.!!!.z"} {
		if _, bad := ACRMismatch("2", tok); bad {
			t.Errorf("%q: warned on an undecodable token", tok)
		}
	}
}
