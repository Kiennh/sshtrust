package node

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	rotTestOldSecret = "old-secret-VALUE-1"
	rotTestNewSecret = "new-secret-VALUE-2"
	rotTestStaleBody = `{"error":"token cấp trước khi xoay secret của client node; hãy xin token mới bằng secret mới"}`
)

// rotFakes is a fake Keycloak token endpoint and a fake CA node endpoint.
// The token endpoint accepts only the current secret (401 otherwise) and issues
// tok-1, tok-2, ... The CA answers 403 (caBody) to bearer tokens for which
// refuse returns true, and 200 otherwise. All mutable state is guarded by mu.
type rotFakes struct {
	mu        sync.Mutex
	secret    string
	issued    int
	refuse    func(tok string) bool
	caBody    string
	seenAuth  []string
	tokenHits atomic.Int32
	caHits    atomic.Int32
}

func (f *rotFakes) setSecret(s string) {
	f.mu.Lock()
	f.secret = s
	f.mu.Unlock()
}

func (f *rotFakes) setRefusal(refuse func(string) bool, body string) {
	f.mu.Lock()
	f.refuse, f.caBody = refuse, body
	f.mu.Unlock()
}

func (f *rotFakes) lastAuth() string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seenAuth[len(f.seenAuth)-1]
}

func newRotFakes(t *testing.T, initialSecret string) (*rotFakes, *httptest.Server, *httptest.Server) {
	t.Helper()
	f := &rotFakes{secret: initialSecret}
	kc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.tokenHits.Add(1)
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("client_secret") != f.secret {
			w.WriteHeader(http.StatusUnauthorized)
			w.Write([]byte(`{"error":"invalid_client"}`))
			return
		}
		f.issued++
		fmt.Fprintf(w, `{"access_token":"tok-%d","token_type":"Bearer","expires_in":300}`, f.issued)
	}))
	t.Cleanup(kc.Close)
	ca := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.caHits.Add(1)
		auth := r.Header.Get("Authorization")
		tok := strings.TrimPrefix(auth, "Bearer ")
		f.mu.Lock()
		f.seenAuth = append(f.seenAuth, auth)
		refuse, body := f.refuse, f.caBody
		f.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if refuse != nil && refuse(tok) {
			w.WriteHeader(http.StatusForbidden)
			w.Write([]byte(body))
			return
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(ca.Close)
	return f, kc, ca
}

// rotClient builds a CAClient whose secret is read from sec on every token
// request, like SecretFromFile does, and whose logs go to the returned buffer.
func rotClient(kc, ca *httptest.Server, sec *atomic.Value) (*CAClient, *bytes.Buffer) {
	var buf bytes.Buffer
	log := slog.New(slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	ts := &TokenSource{Client: ca.Client(), TokenURL: kc.URL + "/token", ClientID: "node-1", Secret: func() (string, error) {
		return sec.Load().(string), nil
	}}
	return &CAClient{HTTP: ca.Client(), Tokens: ts, Log: log}, &buf
}

func secretValue(v string) *atomic.Value {
	var a atomic.Value
	a.Store(v)
	return &a
}

// Success path: the cached token is accepted; no extra token request.
func TestRotationSuccessPathNoExtraTokenRequest(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestOldSecret)
	c, _ := rotClient(kc, ca, secretValue(rotTestOldSecret))
	for i := 0; i < 3; i++ {
		if _, err := c.do(context.Background(), http.MethodGet, ca.URL+"/v1/node/principals", nil, 1<<20); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if got := f.tokenHits.Load(); got != 1 {
		t.Fatalf("token endpoint hit %d times, want 1 (cached)", got)
	}
	if got := f.caHits.Load(); got != 3 {
		t.Fatalf("CA hit %d times, want 3", got)
	}
}

// The secret was rotated and the node's secret file now holds the new one. The
// CA refuses the cached (old) token: the node fetches a new token once and
// retries once, and the retry succeeds.
func TestRotationRefusedTokenRetriedOnceWithNewToken(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestOldSecret)
	sec := secretValue(rotTestOldSecret)
	c, logBuf := rotClient(kc, ca, sec)
	ctx := context.Background()
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatalf("warm-up: %v", err)
	}
	f.setSecret(rotTestNewSecret)
	sec.Store(rotTestNewSecret)
	f.setRefusal(func(tok string) bool { return tok == "tok-1" }, rotTestStaleBody)

	caBefore, tokBefore := f.caHits.Load(), f.tokenHits.Load()
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatalf("expected success after one retry, got %v", err)
	}
	if got := f.caHits.Load() - caBefore; got != 2 {
		t.Fatalf("CA requests = %d, want 2 (refused, then retry)", got)
	}
	if got := f.tokenHits.Load() - tokBefore; got != 1 {
		t.Fatalf("token requests = %d, want exactly 1 new token", got)
	}
	if last := f.lastAuth(); last != "Bearer tok-2" {
		t.Fatalf("retry used %q, want the new token", last)
	}
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatalf("later call: %v", err)
	}
	if got := f.tokenHits.Load() - tokBefore; got != 1 {
		t.Fatalf("token requests after later call = %d, want 1", got)
	}
	if !strings.Contains(logBuf.String(), "retrying once") {
		t.Fatalf("expected a log line about the retry, got %s", logBuf.String())
	}
}

// The CA keeps refusing even the new token: exactly one retry, then the 403 is
// returned. No loop, no request storm.
func TestRotationRepeatedRefusalStopsAfterOneRetry(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestNewSecret)
	c, logBuf := rotClient(kc, ca, secretValue(rotTestNewSecret))
	f.setRefusal(func(string) bool { return true }, rotTestStaleBody)

	_, err := c.do(context.Background(), http.MethodPost, ca.URL+"/v1/hosts/sign", []byte(`{}`), 1<<20)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusForbidden {
		t.Fatalf("want 403 HTTPError, got %v", err)
	}
	if got := f.caHits.Load(); got != 2 {
		t.Fatalf("CA requests = %d, want exactly 2 (one retry)", got)
	}
	if got := f.tokenHits.Load(); got != 2 {
		t.Fatalf("token requests = %d, want 2 (initial + one refresh)", got)
	}
	if !strings.Contains(logBuf.String(), "not retrying again") {
		t.Fatalf("expected a log line that the node stopped, got %s", logBuf.String())
	}
}

// Other 403s (not the rotation message) are not retried.
func TestOtherForbiddenNotRetried(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestOldSecret)
	c, _ := rotClient(kc, ca, secretValue(rotTestOldSecret))
	f.setRefusal(func(string) bool { return true }, `{"error":"hostname khác hostname của server"}`)

	_, err := c.do(context.Background(), http.MethodGet, ca.URL+"/x", nil, 1<<20)
	var he *HTTPError
	if !errors.As(err, &he) || he.Status != http.StatusForbidden {
		t.Fatalf("want 403, got %v", err)
	}
	if got := f.caHits.Load(); got != 1 {
		t.Fatalf("CA requests = %d, want 1 (no retry for other 403)", got)
	}
	if got := f.tokenHits.Load(); got != 1 {
		t.Fatalf("token requests = %d, want 1", got)
	}
}

// The node still holds the old secret: the refresh fails with 401 from
// Keycloak. The error is clear, the CA is asked only once more, and neither
// secret nor token appears in the error or the logs.
func TestRotationNewSecretNotYetInstalled(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestOldSecret)
	c, logBuf := rotClient(kc, ca, secretValue(rotTestOldSecret))
	ctx := context.Background()
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatalf("warm-up: %v", err)
	}
	f.setSecret(rotTestNewSecret) // Keycloak rotated; the node still has the old secret
	f.setRefusal(func(string) bool { return true }, rotTestStaleBody)

	_, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20)
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "token after secret rotation") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("error not clear: %v", err)
	}
	if got := f.caHits.Load(); got != 2 {
		t.Fatalf("CA requests = %d, want 2 (warm-up + one refused call)", got)
	}
	assertNoSecretOrToken(t, err.Error()+"\n"+logBuf.String(), rotTestOldSecret, rotTestNewSecret, "tok-1")
}

// Logs and errors never contain the secret or any access token.
func TestRotationLogsDoNotLeakSecretOrToken(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestOldSecret)
	sec := secretValue(rotTestOldSecret)
	c, logBuf := rotClient(kc, ca, sec)
	ctx := context.Background()
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatal(err)
	}
	f.setSecret(rotTestNewSecret)
	sec.Store(rotTestNewSecret)
	f.setRefusal(func(tok string) bool { return tok == "tok-1" }, rotTestStaleBody)
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatal(err)
	}
	assertNoSecretOrToken(t, logBuf.String(), rotTestOldSecret, rotTestNewSecret, "tok-1", "tok-2")
}

// Concurrent callers that all hit the refusal share one refresh: a caller must
// not throw away the fresh token another caller already installed.
func TestRotationConcurrentCallersShareOneRefresh(t *testing.T) {
	f, kc, ca := newRotFakes(t, rotTestOldSecret)
	sec := secretValue(rotTestOldSecret)
	c, _ := rotClient(kc, ca, sec)
	ctx := context.Background()
	if _, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20); err != nil {
		t.Fatal(err)
	}
	f.setSecret(rotTestNewSecret)
	sec.Store(rotTestNewSecret)
	f.setRefusal(func(tok string) bool { return tok == "tok-1" }, rotTestStaleBody)

	const n = 8
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := c.do(ctx, http.MethodGet, ca.URL+"/x", nil, 1<<20)
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent call failed: %v", err)
		}
	}
	if got := f.tokenHits.Load(); got > 2 {
		t.Fatalf("token requests = %d, want at most 2 (initial + one shared refresh)", got)
	}
}

// invalidateIf keeps a token that another caller already replaced.
func TestInvalidateIfKeepsReplacedToken(t *testing.T) {
	now := time.Unix(1_000_000, 0)
	ts := &TokenSource{Now: func() time.Time { return now }}
	ts.token, ts.expiry = "fresh", now.Add(time.Minute)
	ts.invalidateIf("stale")
	if ts.token != "fresh" {
		t.Fatalf("fresh token dropped by stale invalidation")
	}
	ts.invalidateIf("fresh")
	if ts.token != "" {
		t.Fatalf("matching token not dropped")
	}
}

func TestIsStaleTokenRefusal(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("network"), false},
		{&HTTPError{Status: 403, Detail: "token cấp trước khi xoay secret của client node; hãy xin token mới bằng secret mới"}, true},
		{&HTTPError{Status: 403, Detail: "hostname khác"}, false},
		{&HTTPError{Status: 401, Detail: "token cấp trước khi xoay secret"}, false},
		{&HTTPError{Status: 403}, false},
	}
	for i, tc := range cases {
		if got := isStaleTokenRefusal(tc.err); got != tc.want {
			t.Errorf("case %d: got %v want %v", i, got, tc.want)
		}
	}
}

// The marker must be a substring of the CA's text (policy.ErrNodeTokenRotated).
func TestStaleTokenMarkerMatchesCAText(t *testing.T) {
	const caText = "token cấp trước khi xoay secret của client node; hãy xin token mới bằng secret mới"
	if !strings.Contains(caText, staleTokenMarker) {
		t.Fatalf("marker %q not in CA text", staleTokenMarker)
	}
}

// assertNoSecretOrToken fails if any forbidden value appears in text.
func assertNoSecretOrToken(t *testing.T, text string, forbidden ...string) {
	t.Helper()
	for _, s := range forbidden {
		if s != "" && strings.Contains(text, s) {
			t.Fatalf("leaked %q in output: %s", s, text)
		}
	}
}
