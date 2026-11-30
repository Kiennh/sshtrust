//go:build darwin || linux

package main

// E2E với sshd THẬT: CLI `sshtrust ssh` cấp chứng chỉ từ CA test, rồi chạy ssh
// thật (argv do SSHArgs dựng) tới một server có address khác hostname.
// Hostname (web1.corp.example) không resolve được; ssh chỉ nối được qua address
// (127.0.0.1) và phải kiểm host theo hostname (HostKeyAlias + @cert-authority).
//
// Bỏ qua (skip) nếu thiếu /usr/sbin/sshd, ssh-keygen, ssh, hoặc đặt SSHTRUST_SKIP_SSHD=1.

import (
	"bytes"
	"context"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/registry"
	"github.com/evgcorp/sshtrust/internal/server"
)

// addrE2EHostname is the name the host certificate is issued for; it does not
// resolve, so only the address can be reached.
const addrE2EHostname = "web1.corp.example"

// addrE2ELog collects sshd's stderr while the test reads it.
type addrE2ELog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *addrE2ELog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *addrE2ELog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// addrE2ESSHD is a throwaway sshd on 127.0.0.1. Its user CA is the CA the test
// server issues user certificates from; its host CA signs the host certificate
// (principals as given). Login account = the current OS user.
type addrE2ESSHD struct {
	port       int
	account    string
	userSigner ssh.Signer // user CA (TrustedUserCAKeys)
	hostSigner ssh.Signer // host CA (the CA's HostCA)
	hostPub    string     // the host key itself, "ecdsa-sha2-nistp256 AAAA..." (its plain key)
	rogueCA    ssh.Signer // a CA that is NOT the CA's HostCA; signs the cert only with the rogueCA opt
	log        *addrE2ELog
}

// addrE2EHostOpts makes the sshd's host certificate unusable on purpose.
type addrE2EHostOpts struct {
	expired bool // the certificate ended an hour ago
	rogueCA bool // the certificate is signed by rogueCA, not by the CA's HostCA
}

// startAddrE2ESSHD starts sshd with a valid host certificate for hostPrincipals.
func startAddrE2ESSHD(t *testing.T, hostPrincipals []string) *addrE2ESSHD {
	t.Helper()
	return startAddrE2ESSHDWith(t, hostPrincipals, addrE2EHostOpts{})
}

// startAddrE2ESSHDWith is startAddrE2ESSHD with the host certificate shaped by opts.
func startAddrE2ESSHDWith(t *testing.T, hostPrincipals []string, opts addrE2EHostOpts) *addrE2ESSHD {
	t.Helper()
	if os.Getenv("SSHTRUST_SKIP_SSHD") == "1" {
		t.Skip("SSHTRUST_SKIP_SSHD=1")
	}
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		p, lerr := exec.LookPath("sshd")
		if lerr != nil {
			t.Skip("sshd không có trên máy này")
		}
		sshd = p
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen không có trên máy này")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh không có trên máy này")
	}
	u, err := user.Current()
	if err != nil || !api.AccountRe.MatchString(u.Username) {
		t.Skipf("tài khoản %q không thể là account của server", u.Username)
	}
	// Short path: keep sshd's files well clear of any length limit.
	dir, err := os.MkdirTemp("", "sst-addr")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	hostKey := filepath.Join(dir, "host_key")
	if out, err := exec.Command(keygen, "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", hostKey).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v\n%s", err, out)
	}
	hostPubLine, err := os.ReadFile(hostKey + ".pub")
	must(err)
	hostPub, _, _, _, err := ssh.ParseAuthorizedKey(hostPubLine)
	must(err)

	hostSigner, userSigner, rogue := p256(t), p256(t), p256(t)
	signer := hostSigner
	if opts.rogueCA {
		signer = rogue
	}
	now := time.Now()
	validAfter, validBefore := now.Add(-time.Minute), now.Add(time.Hour)
	if opts.expired {
		validAfter, validBefore = now.Add(-2*time.Hour), now.Add(-time.Hour)
	}
	hostCert := &ssh.Certificate{
		Key: hostPub, Serial: 1, CertType: ssh.HostCert, KeyId: "web1",
		ValidPrincipals: hostPrincipals,
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
	}
	must(hostCert.SignCert(rand.Reader, signer))
	hostCertPath := filepath.Join(dir, "host_key-cert.pub")
	must(os.WriteFile(hostCertPath, ssh.MarshalAuthorizedKey(hostCert), 0o600))

	caPub := filepath.Join(dir, "user_ca.pub")
	must(os.WriteFile(caPub, ssh.MarshalAuthorizedKey(userSigner.PublicKey()), 0o600))
	principals := filepath.Join(dir, "principals")
	must(os.WriteFile(principals, []byte(api.ServerPrincipal("web1", u.Username)+"\n"+api.ServerPrincipal("ads3", u.Username)+"\n"), 0o600))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	port := ln.Addr().(*net.TCPAddr).Port
	must(ln.Close())

	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
HostCertificate %s
PidFile %s/sshd.pid
TrustedUserCAKeys %s
AuthorizedPrincipalsFile %s
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
LogLevel VERBOSE
`, port, hostKey, hostCertPath, dir, caPub, principals)
	conf := filepath.Join(dir, "sshd_config")
	must(os.WriteFile(conf, []byte(cfg), 0o600))

	logb := &addrE2ELog{}
	cmd := exec.Command(sshd, "-D", "-e", "-f", conf)
	cmd.Stderr = logb
	must(cmd.Start())
	exited := make(chan struct{})
	go func() { cmd.Wait(); close(exited) }()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-exited
		if t.Failed() {
			t.Logf("sshd log:\n%s", logb.String())
		}
	})
	deadline := time.Now().Add(10 * time.Second)
	for {
		select {
		case <-exited:
			t.Skipf("sshd không khởi động được (chạy không quyền root?): %s", logb.String())
		default:
		}
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("sshd không mở cổng: %s", logb.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &addrE2ESSHD{port: port, account: u.Username, userSigner: userSigner, hostSigner: hostSigner,
		hostPub: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostPub))), rogueCA: rogue, log: logb}
}

// newAddrE2EEnv is a CA whose user certificates are signed by the sshd's user CA
// and whose host CA is the sshd's host CA. It has one server web1 (hostname
// web1.corp.example, given address, the sshd port) granted to the OS user, and
// the host_pattern published by the CA is exactly the hostname, so the client
// certifies only that host (StrictHostKeyChecking=yes).
func newAddrE2EEnv(t *testing.T, fx *addrE2ESSHD, address string) *testEnv {
	t.Helper()
	e := newTestEnvWith(t, func(s *server.Server) {
		s.Issuer = ca.NewLocalIssuerFromSigners(fx.userSigner, fx.hostSigner)
		s.HostCA = fx.hostSigner.PublicKey()
	})
	e.enrollApproved()
	if err := agent.SaveDiscoveryCache(e.a.dir, &agent.DiscoveryCache{CAURL: e.api.URL, FetchedAt: time.Now(),
		ClientDiscovery: agent.ClientDiscovery{Issuer: "https://sso.example/r", ClientID: "c", HostPattern: addrE2EHostname}}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	sv := &registry.Server{ID: registry.NewID(), Name: "web1", Hostname: addrE2EHostname, Address: address,
		Port: fx.port, Env: registry.Env("dev"), Description: "sshd thật", Accounts: []string{fx.account},
		CreatedAt: now, UpdatedAt: now}
	if err := e.store.CreateServer(context.Background(), sv); err != nil {
		t.Fatal(err)
	}
	e.addGrant(sv.ID, fx.account, "kien", nil)
	return e
}

// realSSHResult is what the real ssh process did.
type realSSHResult struct {
	code           int
	stdout, stderr string
	argv           []string
}

// runRealSSH runs `sshtrust ssh <account>@web1 -- <cmd>` with the argv the CLI
// builds, but really executes ssh (the CLI's execSSH hook is replaced by a
// process run that waits and records the exit code). -o BatchMode=yes makes ssh
// fail instead of prompting when it would have to ask (for instance to TOFU).
func (e *testEnv) runRealSSH(t *testing.T, fx *addrE2ESSHD, cmdArgs ...string) realSSHResult {
	t.Helper()
	return e.runRealSSHTo(t, fx, "web1", "", cmdArgs...)
}

// runRealSSHTo is runRealSSH for the server named server. The user's
// ~/.ssh/known_hosts (the UserKnownHostsFile of hosts outside the CA's pattern)
// is replaced for the run by userKH, or by a fresh temp file when userKH is "",
// so a test never reads or writes the real ~/.ssh. res.argv keeps the argv the
// CLI built.
func (e *testEnv) runRealSSHTo(t *testing.T, fx *addrE2ESSHD, server, userKH string, cmdArgs ...string) realSSHResult {
	t.Helper()
	if userKH == "" {
		userKH = filepath.Join(t.TempDir(), "known_hosts")
	}
	var res realSSHResult
	var out, errb bytes.Buffer
	e.a.execSSH = func(path string, argv []string) error {
		res.argv = append([]string(nil), argv...)
		run := redirectUserKnownHosts(argv, userKH)
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path, run...)
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		res.code = 0
		if ee, ok := err.(*exec.ExitError); ok {
			res.code = ee.ExitCode()
		} else if err != nil {
			res.code = -1
			t.Logf("ssh: %v", err)
		}
		return nil
	}
	args := append([]string{"ssh", fx.account + "@" + server, "--", "-o", "BatchMode=yes"}, cmdArgs...)
	if code := e.exec(args...); code != 0 {
		t.Fatalf("sshtrust ssh thất bại trước khi chạy ssh: exit %d\nerr: %s", code, e.errw)
	}
	res.stdout, res.stderr = out.String(), errb.String()
	return res
}

// redirectUserKnownHosts returns argv with the user's ~/.ssh/known_hosts in its
// UserKnownHostsFile option replaced by file. ssh expands ~ from the account's
// passwd entry, not from $HOME, so setting HOME does not keep a test away from
// the real ~/.ssh.
func redirectUserKnownHosts(argv []string, file string) []string {
	const old = "UserKnownHostsFile=~/.ssh/known_hosts "
	out := append([]string(nil), argv...)
	for i, a := range out {
		if strings.HasPrefix(a, old) {
			out[i] = "UserKnownHostsFile=" + file + " " + strings.TrimPrefix(a, old)
		}
	}
	return out
}

// knownHostsText returns the sshtrust known_hosts file ("" if none yet).
func (e *testEnv) knownHostsText(t *testing.T) string {
	t.Helper()
	p, err := e.a.knownHostsPath()
	if err != nil {
		t.Fatal(err)
	}
	if p == "" {
		return ""
	}
	b, err := os.ReadFile(p)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return string(b)
}

// TestAddressE2ERealSSHD: the connection goes to the address, the host is
// verified by its hostname, and sshd accepts the CLI's certificate.
func TestAddressE2ERealSSHD(t *testing.T) {
	fx := startAddrE2ESSHD(t, []string{addrE2EHostname})
	e := newAddrE2EEnv(t, fx, "127.0.0.1")

	res := e.runRealSSH(t, fx, "echo", "ok")
	if res.code != 0 || strings.TrimSpace(res.stdout) != "ok" {
		t.Fatalf("ssh exit %d, stdout %q\nstderr: %s\nargv: %v", res.code, res.stdout, res.stderr, res.argv)
	}
	// Argument check: the destination is the address; identity is the hostname.
	argv := strings.Join(res.argv, " ")
	for _, want := range []string{"-p " + fmt.Sprint(fx.port), "HostKeyAlias=" + addrE2EHostname, "-- 127.0.0.1"} {
		if !strings.Contains(argv, want) {
			t.Errorf("argv lacks %q: %s", want, argv)
		}
	}
	if strings.Contains(argv, "-- "+addrE2EHostname) {
		t.Errorf("ssh was given the hostname as destination: %s", argv)
	}
	// (1) sshd accepted the certificate login.
	if log := fx.log.String(); !strings.Contains(log, "Accepted publickey for "+fx.account) {
		t.Errorf("sshd did not log an accepted login:\n%s", log)
	}
	// The Host CA is what verified the host: the known_hosts line names the hostname.
	if kh := e.knownHostsText(t); !strings.Contains(kh, "@cert-authority "+addrE2EHostname+",") {
		t.Errorf("known_hosts lacks the @cert-authority line for the hostname:\n%s", kh)
	}
}

// TestAddressE2EWrongHostPrincipalRefused: a host certificate that does not name
// the hostname (only the address, or another host) is refused, and ssh does not
// fall back to trust on first use.
func TestAddressE2EWrongHostPrincipalRefused(t *testing.T) {
	for _, tc := range []struct {
		name       string
		principals []string
	}{
		{"principal là địa chỉ", []string{"127.0.0.1"}},
		{"principal là host khác", []string{"web2.corp.example"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fx := startAddrE2ESSHD(t, tc.principals)
			e := newAddrE2EEnv(t, fx, "127.0.0.1")
			before := e.knownHostsText(t)

			res := e.runRealSSH(t, fx, "echo", "ok")
			if res.code == 0 {
				t.Fatalf("ssh must fail, got exit 0\nstdout: %s", res.stdout)
			}
			if strings.Contains(res.stdout, "ok") {
				t.Fatalf("command ran on an unverified host: %q", res.stdout)
			}
			t.Logf("ssh stderr: %s", res.stderr)
			if !strings.Contains(res.stderr, "Host key verification failed") {
				t.Errorf("expected a host key refusal, stderr: %s", res.stderr)
			}
			if strings.Contains(res.stderr, "Permanently added") {
				t.Errorf("ssh trusted the host on first use: %s", res.stderr)
			}
			if strings.Contains(fx.log.String(), "Accepted publickey") {
				t.Errorf("sshd accepted a login despite the refused host:\n%s", fx.log.String())
			}
			// Only the Host CA line may be there (written by the sign, before ssh ran):
			// a plain host key line would be trust on first use.
			for _, line := range strings.Split(strings.TrimSpace(e.knownHostsText(t)), "\n") {
				if line != "" && !strings.HasPrefix(line, "@cert-authority ") {
					t.Errorf("known_hosts gained a plain host key (TOFU?): %s", line)
				}
			}
			if before != "" {
				t.Errorf("known_hosts was not empty before ssh: %q", before)
			}
		})
	}
}

// TestAddressE2ENoAddressDoesNotResolve: without an address the hostname is the
// destination; it does not resolve, so nothing reaches sshd.
func TestAddressE2ENoAddressDoesNotResolve(t *testing.T) {
	fx := startAddrE2ESSHD(t, []string{addrE2EHostname})
	e := newAddrE2EEnv(t, fx, "")

	res := e.runRealSSH(t, fx, "echo", "ok")
	if res.code == 0 {
		t.Fatalf("ssh must fail without an address, got exit 0\nstdout: %s", res.stdout)
	}
	if argv := strings.Join(res.argv, " "); !strings.Contains(argv, "-- "+addrE2EHostname) || strings.Contains(argv, "HostKeyAlias") {
		t.Errorf("no address: hostname must be the destination: %s", argv)
	}
	if !strings.Contains(res.stderr, "Could not resolve hostname") {
		t.Errorf("expected a resolution failure, stderr: %s", res.stderr)
	}
	if strings.Contains(fx.log.String(), "Accepted publickey") {
		t.Errorf("sshd saw a login without an address:\n%s", fx.log.String())
	}
}

// TestAddressE2ETOFUOutsidePatternKeepsHostCA: ssh learns the key of a host
// outside the CA's host_pattern on first use. That key must go into the user's
// ~/.ssh/known_hosts (the first UserKnownHostsFile), not into sshtrust's file:
// the certified host must still verify by its Host CA afterwards, and nothing
// may be set aside as foreign.
func TestAddressE2ETOFUOutsidePatternKeepsHostCA(t *testing.T) {
	fx := startAddrE2ESSHD(t, []string{addrE2EHostname})
	e := newAddrE2EEnv(t, fx, "127.0.0.1")
	// The user's known_hosts is a temp file: runRealSSHTo redirects the first
	// UserKnownHostsFile there, so the real ~/.ssh is never written.
	userKH := filepath.Join(t.TempDir(), "known_hosts")

	// The same sshd, under a second server name that the pattern does not cover.
	now := time.Now()
	outside := &registry.Server{ID: registry.NewID(), Name: "ads3", Hostname: "ads3.other.example", Address: "127.0.0.1",
		Port: fx.port, Env: registry.Env("dev"), Description: "ngoài host_pattern", Accounts: []string{fx.account},
		CreatedAt: now, UpdatedAt: now}
	if err := e.store.CreateServer(context.Background(), outside); err != nil {
		t.Fatal(err)
	}
	e.addGrant(outside.ID, fx.account, "kien", nil)

	// (1) The certified host: the Host CA is stored.
	if res := e.runRealSSHTo(t, fx, "web1", userKH, "echo", "ok"); res.code != 0 {
		t.Fatalf("certified host: ssh exit %d\nstderr: %s", res.code, res.stderr)
	}
	before := e.knownHostsText(t)
	if !strings.Contains(before, "@cert-authority "+addrE2EHostname+",") {
		t.Fatalf("no Host CA stored after the certified connection:\n%s", before)
	}

	// (2) First use of the host outside the pattern: ssh learns its key.
	res := e.runRealSSHTo(t, fx, "ads3", userKH, "-o", "StrictHostKeyChecking=accept-new", "echo", "ok")
	if !strings.Contains(res.stderr, "Permanently added") {
		t.Fatalf("ssh did not learn the outside host on first use (exit %d)\nstderr: %s", res.code, res.stderr)
	}
	if res.code != 0 || strings.TrimSpace(res.stdout) != "ok" {
		t.Fatalf("outside host: ssh exit %d, stdout %q\nstderr: %s", res.code, res.stdout, res.stderr)
	}
	// sshtrust's file is untouched: no plain host key line, nothing set aside.
	if after := e.knownHostsText(t); after != before {
		t.Errorf("sshtrust known_hosts changed by ssh's first use:\nbefore: %q\nafter:  %q", before, after)
	}
	if baks, _ := filepath.Glob(filepath.Join(e.a.dir, "known_hosts.bak*")); len(baks) > 0 {
		t.Errorf("sshtrust moved a file aside: %v", baks)
	}
	// The learned key is the outside host's (ssh writes "[host]:port" off port 22).
	learned, err := os.ReadFile(userKH)
	if err != nil || !strings.Contains(string(learned), "ads3.other.example") {
		t.Errorf("the user's known_hosts lacks the key learned for ads3.other.example: %v %q", err, learned)
	}

	// (3) The certified host still verifies by its Host CA: no TOFU, no refusal.
	res = e.runRealSSHTo(t, fx, "web1", userKH, "echo", "ok")
	if res.code != 0 || strings.TrimSpace(res.stdout) != "ok" {
		t.Fatalf("certified host after TOFU: ssh exit %d, stdout %q\nstderr: %s\nargv: %v", res.code, res.stdout, res.stderr, res.argv)
	}
	if strings.Contains(res.stderr, "Permanently added") {
		t.Errorf("certified host was learned on first use again: %s", res.stderr)
	}
}

// writeUserKnownHosts writes the user's known_hosts stand-in (a temp file) with
// the given lines and returns its path.
func writeUserKnownHosts(t *testing.T, lines ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestAddressE2EExpiredHostCertRefusedDespiteUserPlainKey: the host of the CA's
// pattern presents an EXPIRED certificate, while the user's known_hosts holds the
// host's plain key (learned before the host was certified). ssh must refuse: a
// certified host is verified only by sshtrust's Host CA line, never by a plain
// key in the user's file. The bare "host key" form is the one OpenSSH 10.3 accepted
// for an expired certificate (found by hand); the "[host]:port" form is written
// too, so the test does not depend on which of the two ssh looks up.
func TestAddressE2EExpiredHostCertRefusedDespiteUserPlainKey(t *testing.T) {
	fx := startAddrE2ESSHDWith(t, []string{addrE2EHostname}, addrE2EHostOpts{expired: true})
	e := newAddrE2EEnv(t, fx, "127.0.0.1")
	userKH := writeUserKnownHosts(t,
		fmt.Sprintf("[%s]:%d %s", addrE2EHostname, fx.port, fx.hostPub),
		addrE2EHostname+" "+fx.hostPub)

	res := e.runRealSSHTo(t, fx, "web1", userKH, "echo", "ok")
	if res.code == 0 || strings.Contains(res.stdout, "ok") {
		t.Fatalf("expired host certificate accepted through a plain key in the user's known_hosts: exit %d, stdout %q\nstderr: %s\nargv: %v",
			res.code, res.stdout, res.stderr, res.argv)
	}
	if !strings.Contains(res.stderr, "Host key verification failed") {
		t.Errorf("expected a host key refusal, stderr: %s", res.stderr)
	}
	if strings.Contains(fx.log.String(), "Accepted publickey") {
		t.Errorf("sshd accepted a login to the refused host:\n%s", fx.log.String())
	}
}

// TestAddressE2EUserCertAuthorityNotTrustedForCertifiedHost: the host presents a
// valid certificate, but signed by a CA that is not the CA's Host CA. The user's
// known_hosts names that other CA for the host (@cert-authority). ssh must refuse:
// the user's file must not add trust for a certified host.
func TestAddressE2EUserCertAuthorityNotTrustedForCertifiedHost(t *testing.T) {
	fx := startAddrE2ESSHDWith(t, []string{addrE2EHostname}, addrE2EHostOpts{rogueCA: true})
	e := newAddrE2EEnv(t, fx, "127.0.0.1")
	userKH := writeUserKnownHosts(t, "@cert-authority "+addrE2EHostname+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(fx.rogueCA.PublicKey()))))

	res := e.runRealSSHTo(t, fx, "web1", userKH, "echo", "ok")
	if res.code == 0 || strings.Contains(res.stdout, "ok") {
		t.Fatalf("host certified by a foreign CA accepted through the user's @cert-authority: exit %d, stdout %q\nstderr: %s\nargv: %v",
			res.code, res.stdout, res.stderr, res.argv)
	}
	if strings.Contains(fx.log.String(), "Accepted publickey") {
		t.Errorf("sshd accepted a login to the refused host:\n%s", fx.log.String())
	}
}
