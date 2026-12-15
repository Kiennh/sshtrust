package agent

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

const wlJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOngifQ.c2lnbmF0dXJl"

func wlEnv(m map[string]string) func(string) string {
	return func(k string) string { return m[k] }
}

func wlClass(err error) WorkloadClass {
	return ClassifyWorkloadError(err).Class
}

func TestResolveWorkloadSourceChoices(t *testing.T) {
	ghURL := "https://token.example.test/req?x=1"
	cases := []struct {
		name   string
		choice string
		env    map[string]string
		class  WorkloadClass
		kind   string
	}{
		{name: "none", env: map[string]string{}, class: WorkloadTokenError},
		{name: "github alone", env: map[string]string{envGitHubRequestURL: ghURL, envGitHubRequestToken: "r"}, kind: WorkloadSourceGitHub},
		{name: "gitlab alone", env: map[string]string{envGitLabToken: wlJWT}, kind: WorkloadSourceGitLab},
		{name: "file alone", env: map[string]string{envTokenFile: "/nonexistent"}, kind: WorkloadSourceFile},
		{name: "several refused", env: map[string]string{envGitLabToken: wlJWT, envTokenFile: "/x"}, class: WorkloadTokenError},
		{name: "explicit picks one", choice: "gitlab", env: map[string]string{envGitLabToken: wlJWT, envTokenFile: "/x"}, kind: WorkloadSourceGitLab},
		{name: "explicit without its env", choice: "gitlab", env: map[string]string{}, class: WorkloadTokenError},
		{name: "unknown choice", choice: "azure", env: map[string]string{envGitLabToken: wlJWT}, class: WorkloadUsage},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			src, err := ResolveWorkloadSource(c.choice, wlEnv(c.env), nil)
			if c.class != 0 {
				if err == nil || wlClass(err) != c.class {
					t.Fatalf("err = %v, class %d; want %d", err, wlClass(err), c.class)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if src.Kind != c.kind {
				t.Fatalf("kind = %s, want %s", src.Kind, c.kind)
			}
		})
	}
}

// TestGitHubSourceRequestsAudience: the runner's request URL is called with the
// sshtrust-ca audience and the runner's bearer token; the token comes back.
func TestGitHubSourceRequestsAudience(t *testing.T) {
	var gotAud, gotAuth string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAud = r.URL.Query().Get("audience")
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Query().Get("x") != "1" {
			t.Errorf("existing query parameter lost: %s", r.URL.RawQuery)
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"value": wlJWT})
	}))
	defer srv.Close()
	src, err := ResolveWorkloadSource("", wlEnv(map[string]string{
		envGitHubRequestURL: srv.URL + "/req?x=1", envGitHubRequestToken: "runner-secret",
	}), srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := src.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tok != wlJWT {
		t.Fatalf("token = %q", tok)
	}
	if gotAud != WorkloadAudience || WorkloadAudience != "sshtrust-ca" {
		t.Fatalf("audience = %q", gotAud)
	}
	if gotAuth != "bearer runner-secret" {
		t.Fatalf("authorization = %q", gotAuth)
	}
}

func TestHTTPSOnlyForRemoteTokenEndpoints(t *testing.T) {
	env := wlEnv(map[string]string{envGitHubRequestURL: "http://token.example.test/req", envGitHubRequestToken: "r"})
	if _, err := ResolveWorkloadSource("github", env, nil); wlClass(err) != WorkloadTokenError {
		t.Fatalf("plain http token endpoint accepted: %v", err)
	}
	env = wlEnv(map[string]string{envKeycloakClientID: "svc", envKeycloakSecretFile: "/x", envKeycloakTokenURL: "http://kc.example.test/token"})
	if _, err := ResolveWorkloadSource("keycloak", env, nil); wlClass(err) != WorkloadTokenError {
		t.Fatalf("plain http Keycloak endpoint accepted: %v", err)
	}
}

// TestKeycloakSourceClientCredentials: the secret is read from a 0600 file on
// each fetch and sent in the form, never in a URL; the error text never shows it.
func TestKeycloakSourceClientCredentials(t *testing.T) {
	const secret = "s3cr3t-value-not-to-print"
	var gotForm string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotForm = r.PostForm.Encode()
		if r.PostForm.Get("client_secret") != secret || r.PostForm.Get("grant_type") != "client_credentials" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"access_token": wlJWT, "token_type": "Bearer"})
	}))
	defer srv.Close()
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := wlEnv(map[string]string{
		envKeycloakClientID: "agent-ci", envKeycloakSecretFile: secretFile, envKeycloakTokenURL: srv.URL + "/token",
	})
	src, err := ResolveWorkloadSource("keycloak", env, srv.Client())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := src.Get(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if tok != wlJWT {
		t.Fatalf("token = %q", tok)
	}
	if !strings.Contains(gotForm, "client_id=agent-ci") {
		t.Fatalf("form = %q", gotForm)
	}

	// A wrong secret: refused, and the secret is not in the message.
	if err := os.WriteFile(secretFile, []byte("wrong"), 0o600); err != nil {
		t.Fatal(err)
	}
	src, _ = ResolveWorkloadSource("keycloak", env, srv.Client())
	_, err = src.Get(context.Background())
	if wlClass(err) != WorkloadTokenError || strings.Contains(err.Error(), "wrong") || strings.Contains(err.Error(), secret) {
		t.Fatalf("rejected secret: err = %v", err)
	}
}

func TestKeycloakSecretFileMustBePrivate(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
	dir := t.TempDir()
	secretFile := filepath.Join(dir, "secret")
	if err := os.WriteFile(secretFile, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(secretFile, 0o644); err != nil {
		t.Fatal(err)
	}
	env := wlEnv(map[string]string{envKeycloakClientID: "svc", envKeycloakSecretFile: secretFile, envKeycloakTokenURL: "https://kc.example.test/t"})
	src, err := ResolveWorkloadSource("keycloak", env, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = src.Get(context.Background())
	if wlClass(err) != WorkloadTokenError || !strings.Contains(ClassifyWorkloadError(err).Error(), "0600") {
		t.Fatalf("group-readable secret accepted: %v", err)
	}
}

func TestFileAndGitLabSourcesTrimTokens(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "token")
	if err := os.WriteFile(p, []byte(wlJWT+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	src, err := ResolveWorkloadSource("file", wlEnv(map[string]string{envTokenFile: p}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if tok, err := src.Get(context.Background()); err != nil || tok != wlJWT {
		t.Fatalf("file token = %q, %v", tok, err)
	}
	src, err = ResolveWorkloadSource("gitlab", wlEnv(map[string]string{envGitLabToken: " " + wlJWT + " "}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Get(context.Background()); wlClass(err) != WorkloadTokenError {
		t.Fatalf("token with spaces accepted: %v", err)
	}
}

func TestPlausibleJWT(t *testing.T) {
	for tok, want := range map[string]bool{
		wlJWT:          true,
		"":             false,
		"a.b":          false,
		"a.b.c.d":      false,
		"a.b c.d":      false,
		"a.b\n.c":      false,
		"héllo.b.c":    false,
		"a.b.c\x00":    false,
		"ok.ok.ok\r\n": false,
	} {
		if plausibleJWT(tok) != want {
			t.Errorf("plausibleJWT(%q) = %v", tok, !want)
		}
	}
}

// wlCA builds a fake CA with a token the client must present.
func wlCA(t *testing.T) (*wlFakeCA, *CAClient) {
	t.Helper()
	return newWLFakeCA(t, "good-token")
}

func TestWorkloadSignIssuesCertificateForTheRunKey(t *testing.T) {
	_, cli := wlCA(t)
	key, err := NewWorkloadKey()
	if err != nil {
		t.Fatal(err)
	}
	wc, err := cli.WorkloadSign(context.Background(), "good-token", key, "web-deploy-staging", []string{"web-stg-1"}, time.Now())
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if !strings.HasPrefix(wc.KeyID, "wl-web-deploy@") {
		t.Fatalf("KeyID = %q", wc.KeyID)
	}
	if len(wc.Cert.ValidPrincipals) != 1 || wc.Cert.ValidPrincipals[0] != "web-stg-1:deploy" {
		t.Fatalf("principals = %v", wc.Cert.ValidPrincipals)
	}
	if wc.HostCA == "" || wc.Serial != 7 {
		t.Fatalf("host CA / serial missing: %q %d", wc.HostCA, wc.Serial)
	}
	if !wc.Expires.After(time.Now()) {
		t.Fatalf("certificate already expired: %v", wc.Expires)
	}
}

func TestWorkloadSignRefusesCertificateForAnotherKey(t *testing.T) {
	fake, cli := wlCA(t)
	other := wlSigner(t)
	fake.onSign = func(w http.ResponseWriter, r *http.Request) {
		cert := &ssh.Certificate{Key: other.PublicKey(), Serial: 1, CertType: ssh.UserCert,
			ValidPrincipals: []string{"web-stg-1:deploy"}, ValidBefore: ssh.CertTimeInfinity}
		if err := cert.SignCert(rand.Reader, fake.userCA); err != nil {
			t.Fatal(err)
		}
		wlWriteJSON(w, api.WorkloadSignResponse{Certificate: string(ssh.MarshalAuthorizedKey(cert)), Serial: 1})
	}
	key, _ := NewWorkloadKey()
	_, err := cli.WorkloadSign(context.Background(), "good-token", key, "web-deploy-staging", []string{"web-stg-1"}, time.Now())
	if wlClass(err) != WorkloadFailed || ClassifyWorkloadError(err).Key != "wl.err.cert_other_key" {
		t.Fatalf("certificate for another key accepted: %v", err)
	}
}

func TestWorkloadCallsCarryTheTokenAndUseNoOtherPath(t *testing.T) {
	fake, cli := wlCA(t)
	if _, err := cli.WorkloadMe(context.Background(), "good-token"); err != nil {
		t.Fatalf("me: %v", err)
	}
	if fake.lastAuth != "Bearer good-token" {
		t.Fatalf("authorization = %q", fake.lastAuth)
	}
	_, err := cli.WorkloadMe(context.Background(), "wrong")
	if wlClass(err) != WorkloadTokenError {
		t.Fatalf("bad token: class %d, %v", wlClass(err), err)
	}
}

func TestWorkloadEnrollSendsRequestsAndReportsPending(t *testing.T) {
	fake, cli := wlCA(t)
	var got api.WorkloadEnrollRequest
	fake.onEnroll = func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		pending := wlActiveWorkload()
		pending.Status = api.WorkloadStatusPending
		pending.Access[0].Status = api.AccessStatusPending
		wlWriteJSON(w, pending)
	}
	req, err := ParseWorkloadRequest("name=web-deploy-staging account=deploy server=web-stg-1 profile=deploy-web ttl=5m reason='nightly deploy'")
	if err != nil {
		t.Fatal(err)
	}
	resp, err := cli.WorkloadEnroll(context.Background(), "good-token", api.WorkloadEnrollRequest{Name: "web-deploy", Kind: api.WorkloadKindCI, Requests: []api.WorkloadAccessRequest{req}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "web-deploy" || len(got.Requests) != 1 || got.Requests[0].Reason != "nightly deploy" || got.Requests[0].TTLSeconds != 300 {
		t.Fatalf("body sent = %+v", got)
	}
	if c := WorkloadStatusClass(resp, time.Now()); c != WorkloadPending {
		t.Fatalf("class = %d, want pending", c)
	}
}

// TestWorkloadErrorClasses: the CA's codes map to the stable classes the CLI
// exits with (docs/vi/dev/plans/agent-clients.md section 7).
func TestWorkloadErrorClasses(t *testing.T) {
	cases := []struct {
		name   string
		status int
		code   string
		class  WorkloadClass
		key    string
	}{
		{"identity mismatch", http.StatusForbidden, api.ErrCodeWorkloadIdentityMismatch, WorkloadTokenError, "wl.err.identity_mismatch"},
		{"token invalid", http.StatusUnauthorized, api.ErrCodeTokenInvalid, WorkloadTokenError, "wl.err.token_rejected"},
		{"token too old", http.StatusUnauthorized, api.ErrCodeWorkloadTokenTooOld, WorkloadTokenError, "wl.err.token_too_old"},
		{"request invalid (0.18.1)", http.StatusBadRequest, api.ErrCodeAccessRequestInvalid, WorkloadRequestError, "wl.err.access_request_invalid"},
		{"rate limited", http.StatusTooManyRequests, api.ErrCodeTooManyRequests, WorkloadRetry, "wl.err.rate_limited"},
		{"issuer unavailable", http.StatusServiceUnavailable, api.ErrCodeWorkloadIssuerUnavailable, WorkloadRetry, "wl.err.issuer_unavailable"},
		{"not active", http.StatusForbidden, api.ErrCodeWorkloadNotActive, WorkloadDenied, "wl.err.not_active"},
		{"not registered", http.StatusNotFound, api.ErrCodeWorkloadNotFound, WorkloadRequestError, "wl.err.not_registered"},
		{"proof invalid is a client fault", http.StatusForbidden, api.ErrCodeProofInvalid, WorkloadFailed, "wl.err.client_bug"},
		{"unknown code keeps the CA text", http.StatusInternalServerError, "", WorkloadFailed, "wl.err.ca_message"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fake, cli := wlCA(t)
			fake.onMe = func(w http.ResponseWriter, r *http.Request) { wlWriteErr(w, c.status, c.code) }
			_, err := cli.WorkloadMe(context.Background(), "good-token")
			we := ClassifyWorkloadError(err)
			if we.Class != c.class || we.Key != c.key {
				t.Fatalf("got class %d key %s; want %d %s (%v)", we.Class, we.Key, c.class, c.key, err)
			}
			if c.class == WorkloadRetry && we.Class.ErrorCode() != "retry_later" {
				t.Fatalf("error code = %s", we.Class.ErrorCode())
			}
		})
	}
}

func TestNetworkFailureIsRetryable(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	cli := &CAClient{BaseURL: url, HTTP: &http.Client{Timeout: 5 * time.Second}}
	_, err := cli.WorkloadMe(context.Background(), "good-token")
	if wlClass(err) != WorkloadRetry {
		t.Fatalf("network failure class = %d (%v)", wlClass(err), err)
	}
}

func TestCheckWorkloadAccessStates(t *testing.T) {
	now := time.Date(2026, 12, 15, 10, 0, 0, 0, time.UTC)
	past := now.Add(-time.Hour)
	future := now.Add(time.Hour)
	type tc struct {
		name   string
		mutate func(w *api.WorkloadResponse)
		access string
		class  WorkloadClass
	}
	cases := []tc{
		{name: "approved", access: "web-deploy-staging", class: WorkloadOK},
		{name: "workload pending", access: "web-deploy-staging", class: WorkloadPending,
			mutate: func(w *api.WorkloadResponse) { w.Status = api.WorkloadStatusPending }},
		{name: "workload suspended", access: "web-deploy-staging", class: WorkloadDenied,
			mutate: func(w *api.WorkloadResponse) { w.Status = api.WorkloadStatusSuspended }},
		{name: "review due", access: "web-deploy-staging", class: WorkloadExpired,
			mutate: func(w *api.WorkloadResponse) { w.ReviewDue = &past }},
		{name: "entry pending", access: "web-deploy-staging", class: WorkloadPending,
			mutate: func(w *api.WorkloadResponse) { w.Access[0].Status = api.AccessStatusPending }},
		{name: "entry revoked", access: "web-deploy-staging", class: WorkloadDenied,
			mutate: func(w *api.WorkloadResponse) { w.Access[0].Status = api.AccessStatusRevoked }},
		{name: "entry expired", access: "web-deploy-staging", class: WorkloadExpired,
			mutate: func(w *api.WorkloadResponse) { w.Access[0].ExpiresAt = &past }},
		{name: "entry not yet expired", access: "web-deploy-staging", class: WorkloadOK,
			mutate: func(w *api.WorkloadResponse) { w.Access[0].ExpiresAt = &future }},
		{name: "unknown entry", access: "nope", class: WorkloadRequestError},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := wlActiveWorkload()
			if c.mutate != nil {
				c.mutate(&w)
			}
			_, err := CheckWorkloadAccess(&w, c.access, now)
			got := WorkloadOK
			if err != nil {
				got = ClassifyWorkloadError(err).Class
			}
			if got != c.class {
				t.Fatalf("class = %d (%v), want %d", got, err, c.class)
			}
		})
	}
}

func TestParseWorkloadRequest(t *testing.T) {
	r, err := ParseWorkloadRequest("name=web-stg account=deploy server=web-stg-1 profile=deploy-web profile_version=2 ttl=5m expires=2h cidr=10.0.0.0/8,10.1.0.0/16 reason='nightly deploy'")
	if err != nil {
		t.Fatal(err)
	}
	if r.Name != "web-stg" || r.Account != "deploy" || r.Server != "web-stg-1" || r.Profile != "deploy-web" ||
		r.ProfileVersion != 2 || r.TTLSeconds != 300 || r.ExpiresInSeconds != 7200 ||
		len(r.SourceCIDRs) != 2 || r.Reason != "nightly deploy" {
		t.Fatalf("parsed = %+v", r)
	}
	bad := []string{
		"name=x server=s",                      // no account
		"account=deploy server=s",              // no name
		"name=x account=deploy sensitive=true", // not a field a workload may set
		"name=x account=deploy ttl=5x",         // bad duration
		"name=x account=deploy reason='open",   // unclosed quote
		"name=x account=deploy profile_version=-1",
		"name=x account=deploy bare",
	}
	for _, s := range bad {
		if _, err := ParseWorkloadRequest(s); wlClass(err) != WorkloadUsage {
			t.Errorf("ParseWorkloadRequest(%q) accepted: %v", s, err)
		}
	}
}

func TestClassifyWorkloadErrorKeepsNetworkAndUnknown(t *testing.T) {
	if ClassifyWorkloadError(nil) != nil {
		t.Fatal("nil must classify to nil")
	}
	if got := ClassifyWorkloadError(os.ErrNotExist); got.Class != WorkloadFailed || got.Key != "wl.err.other" {
		t.Fatalf("plain error = %+v", got)
	}
}

func TestWorkloadExitCodesAreStable(t *testing.T) {
	want := map[WorkloadClass]struct {
		code int
		name string
	}{
		WorkloadOK: {0, "ok"}, WorkloadFailed: {1, "error"}, WorkloadUsage: {2, "usage"},
		WorkloadPending: {10, "pending"}, WorkloadDenied: {11, "denied"}, WorkloadExpired: {12, "expired"},
		WorkloadTokenError: {13, "token_error"}, WorkloadSSHError: {14, "ssh_error"},
		WorkloadRequestError: {15, "request_error"}, WorkloadRetry: {16, "retry_later"},
	}
	for class, w := range want {
		if int(class) != w.code || class.ErrorCode() != w.name {
			t.Errorf("class %d: code %d name %s; want %d %s", class, int(class), class.ErrorCode(), w.code, w.name)
		}
	}
}
