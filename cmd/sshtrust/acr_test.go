package main

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"
)

// acrToken is an unsigned JWT-shaped access token with the given payload.
func acrToken(payload string) string {
	enc := base64.RawURLEncoding.EncodeToString
	return enc([]byte(`{"alg":"none"}`)) + "." + enc([]byte(payload)) + ".sig"
}

func TestDiscoveryCopiesRequiredACRToLogin(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"https://sso.example/realms/x","client_id":"ca-client","required_acr":"2"}`)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.ACR != "2" {
		t.Fatalf("login.ACR = %q, want 2", a.login.ACR)
	}
}

func TestDiscoveryWithoutRequiredACRSendsNone(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	a, _, _ := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	if a.login.ACR != "" {
		t.Fatalf("login.ACR = %q, want empty", a.login.ACR)
	}
}

func TestWarnACRMismatch(t *testing.T) {
	ca, _ := discoCA(t, 200, `{"issuer":"https://sso.example/realms/x","client_id":"ca-client","required_acr":"2"}`)
	a, _, errw := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}

	// Matching acr: silent.
	a.warnACRMismatch(acrToken(`{"acr":"2"}`))
	if errw.Len() != 0 {
		t.Fatalf("warned on a matching acr: %q", errw.String())
	}

	// Different acr: one warning, the token itself is never printed.
	secret := acrToken(`{"acr":"1","sub":"alice"}`)
	a.warnACRMismatch(secret)
	msg := errw.String()
	if !strings.Contains(msg, "cảnh báo") || !strings.Contains(msg, `acr="1"`) || !strings.Contains(msg, "OTP") {
		t.Fatalf("no mismatch warning: %q", msg)
	}
	if strings.Contains(msg, secret) || strings.Contains(msg, "eyJ") {
		t.Fatalf("token leaked into the warning: %q", msg)
	}
	errw.Reset()

	// No acr claim at all: also a mismatch.
	a.warnACRMismatch(acrToken(`{"sub":"alice"}`))
	if !strings.Contains(errw.String(), "không có claim acr") {
		t.Fatalf("missing claim not reported: %q", errw.String())
	}
}

func TestWarnACRMismatchSilentWithoutRequirement(t *testing.T) {
	ca, _ := discoCA(t, 200, discoBody)
	a, _, errw := discoApp(t, &clientConfig{CAURL: ca.URL})
	if err := a.ensureConfig(context.Background(), false); err != nil {
		t.Fatal(err)
	}
	a.warnACRMismatch(acrToken(`{"acr":"1"}`))
	if errw.Len() != 0 {
		t.Fatalf("warned without a requirement: %q", errw.String())
	}
}
