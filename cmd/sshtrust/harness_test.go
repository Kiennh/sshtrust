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
	api      *httptest.Server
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
	t.Setenv("SSH_AUTH_SOCK", "") // cert issuance must never touch the real agent
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	userCA, hostCA := p256(t), p256(t)
	pol := &policy.Config{}
	pol.Defaults()
	srv := &server.Server{
		Tokens: fakeTokens{
			"user":    {Subject: "u1", PreferredUsername: "kien"},
			"other":   {Subject: "u2", PreferredUsername: "an"},
			"admin":   {Subject: "a1", PreferredUsername: "admin", Groups: []string{"/sshtrust/admins"}, AuthTime: time.Now().Unix()},
			"nogrant": {Subject: "u3", PreferredUsername: "zed"},
		},
		Issuer: ca.NewLocalIssuerFromSigners(userCA, hostCA), HostCA: hostCA.PublicKey(),
		Store: registry.NewMemoryStore(), Policy: pol, AdminGroup: "/sshtrust/admins",
		Log: slog.New(slog.DiscardHandler),
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	dir := t.TempDir() + "/state"
	e := &testEnv{t: t, api: ts, out: &bytes.Buffer{}, errw: &bytes.Buffer{}, tok: "user"}
	cfg := &clientConfig{CAURL: ts.URL, Issuer: "http://issuer.invalid", ClientID: "sshtrust-client", HostPattern: "*"}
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
	e.a = a
	return e
}

// enrollApproved enrolls and approves the test device for the "user" token.
func (e *testEnv) enrollApproved() {
	e.t.Helper()
	ctx := context.Background()
	d, err := e.a.ca.Enroll(ctx, "user", e.a.ks, "test-mac")
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.a.ca.ApproveDevice(ctx, "admin", d.ID); err != nil {
		e.t.Fatal(err)
	}
	e.a.cfg.DeviceID = d.ID
}

// seed creates servers and grants through the admin API.
func (e *testEnv) seed() {
	e.t.Helper()
	ctx := context.Background()
	c := e.a.ca
	mk := func(name, host string, port int, env string, accounts ...string) string {
		s, err := c.CreateServer(ctx, "admin", api.ServerRequest{Name: name, Hostname: host, Port: port, Env: env, Accounts: accounts, Description: "mô tả " + name})
		if err != nil {
			e.t.Fatal(err)
		}
		return s.ID
	}
	grant := func(id, account, user string, exp *time.Time) {
		if _, err := c.CreateGrant(ctx, "admin", api.GrantRequest{ServerID: id, Account: account, SubjectType: "user", Subject: user, ExpiresAt: exp}); err != nil {
			e.t.Fatal(err)
		}
	}
	s1 := mk("sshd-1", "10.0.0.5", 2222, "dev", "ubuntu", "deploy")
	s2 := mk("sshd-2", "10.0.0.6", 22, "staging", "ubuntu")
	web := mk("web.eu", "web-eu.example.com", 22, "dev", "deploy")
	prod := mk("db-prod", "db1.prod.example.com", 22, "prod", "ubuntu")
	grant(s1, "ubuntu", "kien", nil)
	grant(s1, "deploy", "kien", nil)
	grant(s2, "ubuntu", "kien", nil)
	grant(web, "deploy", "kien", nil)
	grant(prod, "ubuntu", "kien", nil)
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
	return report(e.errw, e.a.dispatch(context.Background(), path, p))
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
