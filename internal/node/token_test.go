package node

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestTokenSourceCachesAndRefreshes(t *testing.T) {
	var calls atomic.Int32
	var gotForm atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm.Store(r.PostForm)
		n := calls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if n == 1 {
			w.Write([]byte(`{"access_token":"tok-1","token_type":"Bearer","expires_in":300}`))
			return
		}
		w.Write([]byte(`{"access_token":"tok-2","token_type":"Bearer","expires_in":300}`))
	}))
	defer srv.Close()
	now := time.Unix(1_000_000, 0)
	ts := &TokenSource{Client: srv.Client(), TokenURL: srv.URL, ClientID: "c1", Secret: SecretFromValue(" s3cret \n"), Now: func() time.Time { return now }}
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		tok, err := ts.Token(ctx)
		if err != nil || tok != "tok-1" {
			t.Fatalf("token %q err %v", tok, err)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("expected cached token, %d calls", calls.Load())
	}
	form := gotForm.Load().(url.Values)
	if form["grant_type"][0] != "client_credentials" || form["client_id"][0] != "c1" || form["client_secret"][0] != "s3cret" {
		t.Fatalf("bad form: %v", form)
	}
	now = now.Add(280 * time.Second) // within the 30s skew of the 300s life
	if tok, _ := ts.Token(ctx); tok != "tok-2" {
		t.Fatalf("expected refresh, got %q", tok)
	}
	ts.Invalidate()
	if tok, _ := ts.Token(ctx); tok != "tok-2" || calls.Load() != 3 {
		t.Fatalf("invalidate must force a refetch: %q %d", tok, calls.Load())
	}
}

func TestTokenSourceErrorsDoNotLeakSecret(t *testing.T) {
	const secret = "very-secret-value"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "bad "+secret, http.StatusUnauthorized)
	}))
	defer srv.Close()
	ts := &TokenSource{Client: srv.Client(), TokenURL: srv.URL, ClientID: "c", Secret: SecretFromValue(secret)}
	_, err := ts.Token(context.Background())
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err=%v", err)
	}
	// Connection error: must not echo the secret either.
	ts2 := &TokenSource{Client: srv.Client(), TokenURL: "http://127.0.0.1:1", ClientID: "c", Secret: SecretFromValue(secret)}
	if _, err := ts2.Token(context.Background()); err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("err=%v", err)
	}
	// Garbage / empty token.
	for _, body := range []string{`nope`, `{}`, `{"access_token":"x","token_type":"mac"}`} {
		bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(body)) }))
		ts3 := &TokenSource{Client: bad.Client(), TokenURL: bad.URL, ClientID: "c", Secret: SecretFromValue(secret)}
		if _, err := ts3.Token(context.Background()); err == nil {
			t.Errorf("body %q accepted", body)
		}
		bad.Close()
	}
}

func TestSecretFromFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s")
	if err := os.WriteFile(p, []byte("abc\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := SecretFromFile(p)(); err != nil || s != "abc" {
		t.Fatalf("%q %v", s, err)
	}
	os.WriteFile(p, []byte("\n"), 0o600)
	if _, err := SecretFromFile(p)(); err == nil {
		t.Fatal("empty secret accepted")
	}
	if _, err := SecretFromFile(p + "x")(); err == nil {
		t.Fatal("missing file accepted")
	}
}

func TestParseTokenURL(t *testing.T) {
	for _, c := range []struct {
		in       string
		insecure bool
		ok       bool
	}{
		{"https://kc.example/realms/r/protocol/openid-connect/token", false, true},
		{"http://keycloak:8080/realms/r/protocol/openid-connect/token", false, false},
		{"http://keycloak:8080/realms/r/protocol/openid-connect/token", true, true},
		{"https://u:p@kc/x", false, false},
		{"", false, false},
		{"ftp://kc/x", true, false},
	} {
		if _, err := ParseTokenURL(c.in, c.insecure); (err == nil) != c.ok {
			t.Errorf("%q insecure=%v: err=%v want ok=%v", c.in, c.insecure, err, c.ok)
		}
	}
}
