package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"log/slog"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/policy"
	"github.com/evgcorp/sshtrust/internal/registry"
	"github.com/evgcorp/sshtrust/internal/server"
)

type fakeTokens map[string]*authn.Identity

func (f fakeTokens) Verify(_ context.Context, raw string) (*authn.Identity, error) {
	if id, ok := f[raw]; ok {
		return id, nil
	}
	return nil, errors.New("bad token")
}

func p256(t *testing.T) ssh.Signer {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// testEnv is a real CA (in-process handlers, in-memory store) plus an app
// wired to it with test doubles for everything that touches the terminal,
// the OS keychain or other processes.
type testEnv struct {
	t        *testing.T
	root     string // state root shared with the other CAs of a test (profiles.json)
	api      *httptest.Server
	store    *registry.MemoryStore // what the admin portal would write to
	pol      *policy.Config        // the CA policy (shared with the server: change it before a request)
	a        *app
	out      *bytes.Buffer
	errw     *bytes.Buffer
	tok      string // token the app presents
	signs    int    // calls to a.sign
	execPath string
	execArgs []string
	execed   bool
	picks    []pickCall
	pickAns  []int // answers for successive picks
	stdin    *strings.Reader
}

type pickCall struct {
	title string
	items []agent.PickItem
	query string
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	return newTestEnvWith(t, nil)
}

// newTestEnvWith is newTestEnv with a hook that changes the CA's server before
// it starts (for instance a CA without a Host CA).
func newTestEnvWith(t *testing.T, mutate func(*server.Server)) *testEnv {
	return newTestEnvIn(t, "", "", mutate)
}

// newTestEnvIn is newTestEnvWith for a CA that shares a state root with others
// (root "": a fresh one) and is the profile called name ("": "test"). Only a
// named app takes part in the multi-CA logic (its name and home are set).
func newTestEnvIn(t *testing.T, root, name string, mutate func(*server.Server)) *testEnv {
	t.Helper()
	callerName := name
	t.Setenv("SSH_AUTH_SOCK", "")                // cert issuance must never touch the real agent
	t.Setenv(agent.KeyProtectionEnv, "software") // tests never look for the Secure Enclave helper
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	userCA, hostCA := p256(t), p256(t)
	pol := &policy.Config{}
	pol.Defaults()
	store := registry.NewMemoryStore()
	srv := &server.Server{
		Tokens: fakeTokens{
			"user":    {Subject: "u1", PreferredUsername: "kien"},
			"other":   {Subject: "u2", PreferredUsername: "an"},
			"nogrant": {Subject: "u3", PreferredUsername: "zed"},
		},
		Issuer: ca.NewLocalIssuerFromSigners(userCA, hostCA), HostCA: hostCA.PublicKey(),
		Store: store, Policy: pol, AdminGroup: "/sshtrust/admins",
		Log: slog.New(slog.DiscardHandler),
	}
	if mutate != nil {
		mutate(srv)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	if root == "" {
		root = t.TempDir() + "/state"
	}
	if name == "" {
		name = "test"
	}
	dir := profileDir(root, name)
	addTestProfile(t, root, name, ts.URL)
	e := &testEnv{t: t, root: root, api: ts, store: store, pol: pol, out: &bytes.Buffer{}, errw: &bytes.Buffer{}, tok: "user"}
	cfg := &clientConfig{CAURL: ts.URL}
	a := newApp(dir, cfg, e.out, e.errw)
	a.login.Store = agent.FileTokenStore{Dir: dir}
	a.token = func(context.Context) (string, error) { return e.tok, nil }
	a.interactive = func() bool { return false }
	a.in = bufio.NewReader(strings.NewReader(""))
	a.findSSH = func() (string, error) { return "/usr/bin/ssh", nil }
	a.execSSH = func(path string, args []string) error {
		e.execed, e.execPath, e.execArgs = true, path, args
		return nil
	}
	a.pick = func(title string, items []agent.PickItem, query string) (int, error) {
		e.picks = append(e.picks, pickCall{title, items, query})
		if len(e.pickAns) == 0 {
			return 0, agent.ErrCancelled
		}
		i := e.pickAns[0]
		e.pickAns = e.pickAns[1:]
		return i, nil
	}
	realSign := a.sign
	a.sign = func(ctx context.Context, token string, principals []string) (*api.SignResponse, *ssh.Certificate, error) {
		e.signs++
		return realSign(ctx, token, principals)
	}
	// The CA publishes a host_pattern (as a CA with host_allow does), taken from
	// a cached answer so that the login path is unchanged. Without one the client
	// writes no Host CA at all, since it never falls back to "*".
	if err := agent.SaveDiscoveryCache(dir, &agent.DiscoveryCache{CAURL: ts.URL, FetchedAt: time.Now(),
		ClientDiscovery: agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: harnessHostPattern}}); err != nil {
		t.Fatal(err)
	}
	if callerName != "" {
		a.name, a.home = callerName, root
	}
	e.a = a
	return e
}

// addTestProfile lists the CA at url as profile name in the state root (the
// default when there is none yet).
func addTestProfile(t *testing.T, root, name, url string) {
	t.Helper()
	pf, err := readProfiles(root)
	if err != nil {
		t.Fatal(err)
	}
	if pf == nil {
		pf = &profileFile{Version: profilesVersion}
	}
	if pf.find(name) == nil {
		pf.Profiles = append(pf.Profiles, profile{Name: name, CAURL: url})
	}
	if pf.Default == "" {
		pf.Default = name
	}
	if err := writeProfiles(root, pf); err != nil {
		t.Fatal(err)
	}
}

// harnessHostPattern is the host_pattern the test CA publishes: the names and
// addresses of the seeded servers.
const harnessHostPattern = "*.example.com,10.0.0.5,10.0.0.6"

// enrollApproved enrolls the test device for the "user" token and activates it
// directly in the store: approval is an admin-portal action, the CLI has none.
func (e *testEnv) enrollApproved() {
	e.t.Helper()
	ctx := context.Background()
	d, err := e.a.ca.Enroll(ctx, "user", e.a.ks, "test-mac")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.SetDeviceStatus(ctx, d.ID, registry.StatusActive); err != nil {
		e.t.Fatal(err)
	}
	e.a.cfg.DeviceID = d.ID
}

// addServer creates a server in the store (as the admin portal would).
func (e *testEnv) addServer(name, host string, port int, env string, accounts ...string) string {
	e.t.Helper()
	now := time.Now()
	sv := &registry.Server{ID: registry.NewID(), Name: name, Hostname: host, Port: port, Env: registry.Env(env),
		Description: "mô tả " + name, Accounts: accounts, CreatedAt: now, UpdatedAt: now}
	if err := e.store.CreateServer(context.Background(), sv); err != nil {
		e.t.Fatal(err)
	}
	return sv.ID
}

// addGrant gives user a user-grant on server id (nil exp = never expires).
func (e *testEnv) addGrant(id, account, user string, exp *time.Time) {
	e.t.Helper()
	g := &registry.Grant{ID: registry.NewID(), ServerID: id, Account: account, SubjectType: registry.SubjectUser,
		Subject: user, ExpiresAt: exp, CreatedBy: "seed", CreatedAt: time.Now()}
	if err := e.store.CreateGrant(context.Background(), g); err != nil {
		e.t.Fatal(err)
	}
}

// seed creates servers and grants for "kien" directly in the store.
func (e *testEnv) seed() {
	e.t.Helper()
	s1 := e.addServer("sshd-1", "10.0.0.5", 2222, "dev", "ubuntu", "deploy")
	s2 := e.addServer("sshd-2", "10.0.0.6", 22, "staging", "ubuntu")
	web := e.addServer("web.eu", "web-eu.example.com", 22, "dev", "deploy")
	prod := e.addServer("db-prod", "db1.prod.example.com", 22, "prod", "ubuntu")
	e.addGrant(s1, "ubuntu", "kien", nil)
	e.addGrant(s1, "deploy", "kien", nil)
	e.addGrant(s2, "ubuntu", "kien", nil)
	e.addGrant(web, "deploy", "kien", nil)
	e.addGrant(prod, "ubuntu", "kien", nil)
}

// learnHostCA gets a certificate for sshd-1 once (as `sshtrust cert` does), so
// that the Host CA is stored for the certified hosts of the seeded servers.
func (e *testEnv) learnHostCA(t *testing.T) {
	t.Helper()
	if code := e.exec("cert", "-s", "sshd-1"); code != 0 {
		t.Fatalf("cert: exit %d\nerr: %s", code, e.errw)
	}
	e.reset()
}

// exec runs a full command line (parse + dispatch + error report) and returns
// the exit code. out/errw accumulate; call e.reset() between runs.
func (e *testEnv) exec(args ...string) int {
	e.t.Helper()
	root := commandTree()
	spec, path, rest, ok := agent.Resolve(root, args)
	if !ok {
		e.t.Fatalf("unknown command %v", args)
	}
	p, err := agent.ParseArgs(spec, rest)
	if err != nil {
		return report(e.errw, errUsage{err.Error()})
	}
	return reportCommand(e.out, e.errw, p, e.a.dispatch(context.Background(), path, p))
}

func (e *testEnv) reset() {
	e.out.Reset()
	e.errw.Reset()
	e.execed, e.execArgs, e.execPath = false, nil, ""
	e.picks = nil
}

func (e *testEnv) setInput(s string) { e.a.in = bufio.NewReader(strings.NewReader(s)) }

func validToken(access string) *oauth2.Token {
	return &oauth2.Token{AccessToken: access, TokenType: "Bearer", Expiry: time.Now().Add(time.Hour)}
}
