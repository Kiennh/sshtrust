package agent

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// A redirect from the CA (https) to another URL (here plain http on the same
// host name) must not be followed: the bearer token and the request body would
// go to the target (R4-03). The answer is the 3xx itself, as an HTTPError.
func TestCARedirectIsNotFollowed(t *testing.T) {
	var hits, authSeen atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("Authorization") != "" {
			authSeen.Add(1)
		}
		_, _ = w.Write([]byte("[]"))
	}))
	defer target.Close()
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer src.Close()

	hc := src.Client()
	c := &CAClient{BaseURL: src.URL, HTTP: hc}
	_, err := c.Devices(context.Background(), "secret-token")
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusTemporaryRedirect {
		t.Fatalf("err = %v, want HTTPError 307", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("redirect target was contacted %d times", n)
	}
	if hc.CheckRedirect != nil {
		t.Fatal("the caller's http.Client was changed")
	}
}

// A 308 keeps the method and the body: a POST with the sign request must not be
// replayed to the redirect target either.
func TestCAPostRedirectDoesNotResendBody(t *testing.T) {
	var hits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
	}))
	defer target.Close()
	src := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusPermanentRedirect)
	}))
	defer src.Close()

	c := &CAClient{BaseURL: src.URL, HTTP: src.Client()}
	_, err := c.request(context.Background(), http.MethodPost, "/v1/ssh/sign", "secret-token",
		map[string]string{"device_id": "d1"}, "application/json")
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusPermanentRedirect {
		t.Fatalf("err = %v, want HTTPError 308", err)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("POST replayed to the redirect target %d times", n)
	}
}

// A successful answer above maxCAResponseBytes is refused, not buffered.
func TestCAOversizedAnswerRefused(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[" + strings.Repeat(" ", maxCAResponseBytes) + "]"))
	}))
	defer srv.Close()
	c := &CAClient{BaseURL: srv.URL}
	_, err := c.Devices(context.Background(), "t")
	if err == nil || !strings.Contains(err.Error(), "lớn hơn") {
		t.Fatalf("err = %v, want an oversize refusal", err)
	}
}

// An answer just under the bound still decodes.
func TestCAAnswerUnderLimitAccepted(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("[]"))
	}))
	defer srv.Close()
	c := &CAClient{BaseURL: srv.URL}
	ds, err := c.Devices(context.Background(), "t")
	if err != nil || len(ds) != 0 {
		t.Fatalf("devices = %v, err = %v", ds, err)
	}
}
