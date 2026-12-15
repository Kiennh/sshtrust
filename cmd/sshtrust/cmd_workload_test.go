package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
)

const wlTestJWT = "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJyZXBvOngifQ.c2lnbmF0dXJl"

// wlTestCA is a TLS stand-in for the workload endpoints. It serves one workload
// (state set by the test) and signs real certificates after verifying the proof.
type wlTestCA struct {
	srv      *httptest.Server
	userCA   ssh.Signer
	state    api.WorkloadResponse // answered by /v1/workload/me and /enroll
	enrolled atomic.Int32
	signs    atomic.Int32
	lastBody []byte
}

func newWLTestCA(t *testing.T, state api.WorkloadResponse) *wlTestCA {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	ca := &wlTestCA{userCA: signer, state: state}
	ca.srv = httptest.NewTLSServer(http.HandlerFunc(ca.serve))
	t.Cleanup(ca.srv.Close)
	return ca
}

func (ca *wlTestCA) serve(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("Authorization") != "Bearer "+wlTestJWT {
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(api.ErrorResponse{Error: "x", Code: api.ErrCodeTokenInvalid})
		return
	}
	switch r.URL.Path {
	case "/v1/workload/me":
		_ = json.NewEncoder(w).Encode(ca.state)
	case "/v1/workload/enroll":
		ca.enrolled.Add(1)
		var req api.WorkloadEnrollRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		ca.lastBody, _ = json.Marshal(req)
		_ = json.NewEncoder(w).Encode(ca.state)
	case "/v1/workload/ssh/sign":
		ca.signs.Add(1)
		ca.sign(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (ca *wlTestCA) sign(w http.ResponseWriter, r *http.Request) {
	var req api.WorkloadSignRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.SSHPublicKey))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	msg := api.WorkloadSignMessage(req.Timestamp, req.Access, req.Servers, pub)
	if err := api.VerifyProof(pub, msg, req.Timestamp, req.Proof, time.Now()); err != nil {
		w.WriteHeader(http.StatusForbidden)
		_ = json.NewEncoder(w).Encode(api.ErrorResponse{Error: "x", Code: api.ErrCodeProofInvalid})
		return
	}
	now := time.Now()
	cert := &ssh.Certificate{
		Key: pub, Serial: 9, CertType: ssh.UserCert, KeyId: api.WorkloadKeyID("web-deploy", pub),
		ValidPrincipals: []string{req.Servers[0] + ":deploy"},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()), ValidBefore: uint64(now.Add(5 * time.Minute).Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca.userCA); err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	_ = json.NewEncoder(w).Encode(api.WorkloadSignResponse{
		Certificate: string(ssh.MarshalAuthorizedKey(cert)), Serial: 9,
		Principals: cert.ValidPrincipals, ValidUntil: time.Unix(int64(cert.ValidBefore), 0),
		UserCA: string(ssh.MarshalAuthorizedKey(ca.userCA.PublicKey())),
		HostCA: string(ssh.MarshalAuthorizedKey(ca.userCA.PublicKey())),
	})
}

// wlActive is an active workload with one approved entry for web-stg-1.
func wlActive() api.WorkloadResponse {
	return api.WorkloadResponse{
		ID: "w1", Name: "web-deploy", Kind: api.WorkloadKindCI, Issuer: "github", Subject: "repo:evgcorp/web",
		Status: api.WorkloadStatusActive,
		Access: []api.WorkloadAccessResponse{{
			ID: "a1", Name: "web-deploy-staging", TargetType: "server", Account: "deploy",
			Servers: []api.ServerRef{{ID: "s1", Name: "web-stg-1"}}, Profile: "deploy-web", TTLSeconds: 300,
			Status: api.AccessStatusApproved,
		}},
	}
}

// wlCmdEnv clears every platform token variable and sets the GitLab one, so
// that the test never depends on the runner it runs on.
func wlCmdEnv(t *testing.T, withToken bool) {
	t.Helper()
	t.Setenv("SSHTRUST_HOME", t.TempDir())
	for _, k := range []string{"ACTIONS_ID_TOKEN_REQUEST_URL", "ACTIONS_ID_TOKEN_REQUEST_TOKEN", "SSHTRUST_ID_TOKEN_FILE",
		"SSHTRUST_KEYCLOAK_CLIENT_ID", "SSHTRUST_KEYCLOAK_CLIENT_SECRET_FILE", "SSHTRUST_KEYCLOAK_TOKEN_URL"} {
		t.Setenv(k, "")
	}
	tok := ""
	if withToken {
		tok = wlTestJWT
	}
	t.Setenv("SSHTRUST_ID_TOKEN", tok)
}

// wlRun runs one workload command through the real command tree and dispatch.
func wlRun(t *testing.T, caURL string, client *http.Client, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errw bytes.Buffer
	a := newApp(t.TempDir(), &clientConfig{CAURL: caURL}, &out, &errw)
	a.wlHTTP = client
	spec, path, rest, ok := agent.Resolve(commandTree(), args)
	if !ok {
		t.Fatalf("command %v not found", args)
	}
	p, err := agent.ParseArgs(spec, rest)
	if err != nil {
		t.Fatalf("parse %v: %v", args, err)
	}
	err = a.dispatch(context.Background(), path, p)
	var ex errExit
	switch {
	case err == nil:
		code = 0
	case errors.As(err, &ex):
		code = int(ex)
	default:
		code = -1
		t.Logf("non-exit error: %v", err)
	}
	return code, out.String(), errw.String()
}

// wlJSON decodes the one JSON object of --json output.
func wlJSON(t *testing.T, out string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &m); err != nil {
		t.Fatalf("stdout is not one JSON object: %v\n%s", err, out)
	}
	return m
}

func TestWorkloadStatusActiveJSON(t *testing.T) {
	wlCmdEnv(t, true)
	ca := newWLTestCA(t, wlActive())
	code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), "workload", "status", "--json", "--access", "web-deploy-staging")
	if code != 0 {
		t.Fatalf("exit = %d", code)
	}
	m := wlJSON(t, out)
	if m["ok"] != true || m["exit_code"] != float64(0) {
		t.Fatalf("envelope = %v", m)
	}
	if _, has := m["error_code"]; has {
		t.Fatal("error_code present on success")
	}
}

func TestWorkloadExitCodesFollowTheState(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(w *api.WorkloadResponse)
		args   []string
		code   int
		errKey string
	}{
		{"workload pending", func(w *api.WorkloadResponse) { w.Status = api.WorkloadStatusPending }, nil, 10, "pending"},
		{"workload suspended", func(w *api.WorkloadResponse) { w.Status = api.WorkloadStatusSuspended }, nil, 11, "denied"},
		{"entry pending", func(w *api.WorkloadResponse) { w.Access[0].Status = api.AccessStatusPending },
			[]string{"--access", "web-deploy-staging"}, 10, "pending"},
		{"entry rejected", func(w *api.WorkloadResponse) { w.Access[0].Status = api.AccessStatusRejected },
			[]string{"--access", "web-deploy-staging"}, 11, "denied"},
		{"entry expired", func(w *api.WorkloadResponse) {
			past := time.Now().Add(-time.Hour)
			w.Access[0].ExpiresAt = &past
		}, []string{"--access", "web-deploy-staging"}, 12, "expired"},
		{"no such entry", func(w *api.WorkloadResponse) {}, []string{"--access", "nope"}, 15, "request_error"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			wlCmdEnv(t, true)
			w := wlActive()
			c.mutate(&w)
			ca := newWLTestCA(t, w)
			args := append([]string{"workload", "status", "--json"}, c.args...)
			code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), args...)
			if code != c.code {
				t.Fatalf("exit = %d, want %d (%s)", code, c.code, out)
			}
			m := wlJSON(t, out)
			if m["ok"] != false || m["error_code"] != c.errKey {
				t.Fatalf("envelope = %v", m)
			}
		})
	}
}

func TestWorkloadMissingTokenIsExit13AndNeverShowsAToken(t *testing.T) {
	wlCmdEnv(t, false)
	ca := newWLTestCA(t, wlActive())
	code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), "workload", "status", "--json")
	if code != 13 {
		t.Fatalf("exit = %d", code)
	}
	m := wlJSON(t, out)
	if m["error_code"] != "token_error" || strings.Contains(out, wlTestJWT) {
		t.Fatalf("envelope = %v", m)
	}
}

func TestWorkloadRefusesPlainHTTPCA(t *testing.T) {
	wlCmdEnv(t, true)
	code, out, _ := wlRun(t, "http://sshtrust.example.test", nil, "workload", "status", "--json")
	if code != 1 || wlJSON(t, out)["error_code"] != "error" {
		t.Fatalf("plain http CA: exit %d, %s", code, out)
	}
}

func TestWorkloadUsageErrorsExitTwo(t *testing.T) {
	wlCmdEnv(t, true)
	ca := newWLTestCA(t, wlActive())
	cases := [][]string{
		{"workload", "enroll", "--json"},                                                // no --name
		{"workload", "enroll", "--json", "--name", "web-deploy", "--kind", "robot"},     // bad kind
		{"workload", "enroll", "--json", "--name", "web-deploy", "--request", "name=x"}, // no account
		{"workload", "enroll", "--json", "--name", "web-deploy", "--request", "name=x account=deploy sensitive=true"},
		{"workload", "ssh", "--json", "--access", "web-deploy-staging"}, // no server
	}
	for _, args := range cases {
		code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), args...)
		if code != 2 || wlJSON(t, out)["error_code"] != "usage" {
			t.Errorf("%v: exit %d, %s", args, code, out)
		}
	}
	if ca.enrolled.Load() != 0 {
		t.Fatal("a usage error reached the CA")
	}
}

func TestWorkloadEnrollSendsRequestsAndIsPending(t *testing.T) {
	wlCmdEnv(t, true)
	w := wlActive()
	w.Status = api.WorkloadStatusPending
	ca := newWLTestCA(t, w)
	code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), "workload", "enroll", "--json",
		"--name", "web-deploy", "--kind", "ci", "--owner", "kien",
		"--request", "name=web-deploy-staging server=web-stg-1 account=deploy profile=deploy-web ttl=5m reason='nightly deploy'")
	if code != 10 {
		t.Fatalf("exit = %d, want 10 (%s)", code, out)
	}
	if wlJSON(t, out)["error_code"] != "pending" || ca.enrolled.Load() != 1 {
		t.Fatalf("out = %s, enrolled = %d", out, ca.enrolled.Load())
	}
	if !strings.Contains(string(ca.lastBody), `"reason":"nightly deploy"`) || !strings.Contains(string(ca.lastBody), `"account":"deploy"`) {
		t.Fatalf("request body = %s", ca.lastBody)
	}
}

func TestWorkloadCertIssuesAndDiscardsTheKey(t *testing.T) {
	wlCmdEnv(t, true)
	ca := newWLTestCA(t, wlActive())
	code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), "workload", "cert", "--json", "--access", "web-deploy-staging", "web-stg-1")
	if code != 0 {
		t.Fatalf("exit = %d (%s)", code, out)
	}
	m := wlJSON(t, out)
	if !strings.HasPrefix(m["key_id"].(string), "wl-web-deploy@") {
		t.Fatalf("key_id = %v", m["key_id"])
	}
	if ps, _ := m["principals"].([]any); len(ps) != 1 || ps[0] != "web-stg-1:deploy" {
		t.Fatalf("principals = %v", m["principals"])
	}
}

// A server the entry does not cover is refused before anything is signed.
func TestWorkloadSSHRefusesUncoveredServerBeforeSigning(t *testing.T) {
	wlCmdEnv(t, true)
	ca := newWLTestCA(t, wlActive())
	code, out, _ := wlRun(t, ca.srv.URL, ca.srv.Client(), "workload", "ssh", "--json", "--access", "web-deploy-staging", "web-prod-1", "--", "web")
	if code != 15 {
		t.Fatalf("exit = %d (%s)", code, out)
	}
	if ca.signs.Load() != 0 {
		t.Fatal("certificate requested for an uncovered server")
	}
}

func TestWorkloadHelpWithoutSubcommand(t *testing.T) {
	wlCmdEnv(t, false)
	var out, errw bytes.Buffer
	code := run(context.Background(), []string{"workload"}, &out, &errw)
	if code != 2 {
		t.Fatalf("exit = %d", code)
	}
	for _, want := range []string{"enroll", "status", "ssh", "cert"} {
		if !strings.Contains(errw.String()+out.String(), want) {
			t.Errorf("help lacks %q", want)
		}
	}
}
