//go:build darwin || linux

package agent

import (
	"bytes"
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

	"github.com/evgcorp/sshtrust/internal/api"
)

// sshdFixture is a throwaway sshd on 127.0.0.1 that trusts one user CA and
// authorises the principal sshd-1:<current user>, plus the CA key to issue
// certificates from. Nothing is left behind: the process is killed and the
// directory removed when the test ends.
type sshdFixture struct {
	dir, caKey string
	port       int
	account    string
	log        *lockedBuf
}

// lockedBuf collects sshd's stderr while the test reads it.
type lockedBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuf) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuf) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

func startSSHD(t *testing.T) *sshdFixture {
	t.Helper()
	sshd := "/usr/sbin/sshd"
	if _, err := os.Stat(sshd); err != nil {
		p, lerr := exec.LookPath("sshd")
		if lerr != nil {
			t.Skip("sshd not installed")
		}
		sshd = p
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen not installed")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not installed")
	}
	u, err := user.Current()
	if err != nil || !api.AccountRe.MatchString(u.Username) {
		t.Skipf("current user %q cannot be a server account", u.Username)
	}
	// Short path: unix sockets and ssh's own paths stay well under 104 bytes.
	dir, err := os.MkdirTemp("", "sst-sshd")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	gen := func(name string) string {
		p := filepath.Join(dir, name)
		if out, err := exec.Command(keygen, "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", p).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v\n%s", err, out)
		}
		return p
	}
	ca, host := gen("ca"), gen("host")
	principal := api.ServerPrincipal("sshd-1", u.Username)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(filepath.Join(dir, "principals"), []byte(principal+"\n"), 0o600))

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	must(err)
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()

	cfg := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
PidFile %s/sshd.pid
TrustedUserCAKeys %s.pub
AuthorizedPrincipalsFile %s/principals
AuthorizedKeysFile none
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
StrictModes no
LogLevel VERBOSE
`, port, host, dir, ca, dir)
	conf := filepath.Join(dir, "sshd_config")
	must(os.WriteFile(conf, []byte(cfg), 0o600))

	logb := &lockedBuf{}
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
			t.Skipf("sshd would not start (cannot run unprivileged here?): %s", logb.String())
		default:
		}
		if c, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", port)); err == nil {
			c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Skipf("sshd did not listen: %s", logb.String())
		}
		time.Sleep(50 * time.Millisecond)
	}
	return &sshdFixture{dir: dir, caKey: ca, port: port, account: u.Username, log: logb}
}

// issue signs pubFile with the CA exactly as the CA service's output looks to
// ssh: user cert, one principal, KeyId <user>@<device>.
func (f *sshdFixture) issue(t *testing.T, caKey, pubFile string, principals string) string {
	t.Helper()
	out, err := exec.Command("ssh-keygen", "-q", "-s", caKey, "-I", "kien@dev-1", "-n", principals, "-V", "-1m:+10m", pubFile).CombinedOutput()
	if err != nil {
		t.Fatalf("ssh-keygen -s: %v\n%s", err, out)
	}
	return strings.TrimSuffix(pubFile, ".pub") + "-cert.pub"
}

// login runs `ssh <account>@127.0.0.1 echo SE-LOGIN-OK` against the fixture
// through the in-process Secure Enclave agent (the production code path:
// RunSSHWithSEAgent + SSHArgs) and returns exit code, stdout, stderr and the
// agent socket path that was used.
func (f *sshdFixture) login(t *testing.T, cert *ssh.Certificate, signer ssh.Signer, certPath string) (code int, stdout, stderr, sock string) {
	t.Helper()
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Fatal(err)
	}
	srv := api.MyServer{Name: "sshd-1", Hostname: "127.0.0.1", Port: f.port, Env: "dev"}
	var out, errb bytes.Buffer
	c, e := RunSSHWithSEAgent(SEAgentRun{
		SSHPath: sshPath, Cert: cert, Signer: signer,
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb,
		BuildArgs: func(s string) ([]string, error) {
			sock = s
			return SSHArgs(SSHParams{
				Server: srv, Account: f.account, CertPath: certPath, AgentSock: s,
				// Isolate from the developer's ~/.ssh and known_hosts.
				Extra: []string{"-F", "/dev/null", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null",
					"-o", "BatchMode=yes", "-o", "ConnectTimeout=10", "echo", "SE-LOGIN-OK"},
			})
		},
	})
	if e != nil {
		t.Fatal(e)
	}
	return c, out.String(), errb.String(), sock
}

// TestSSHLoginThroughSEAgent is the end-to-end proof for the Secure Enclave
// path: certificate issued with ssh-keygen -s, listed by the in-process agent,
// ssh asks it to sign, a real sshd accepts. The "hardware" key is the fake
// helper's software key; everything else is the production code path.
func TestSSHLoginThroughSEAgent(t *testing.T) {
	fx := startSSHD(t)
	ks, logf := newSEStore(t)
	signer, _, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	principal := api.ServerPrincipal("sshd-1", fx.account)
	pubFile := filepath.Join(fx.dir, "user.pub")
	if err := os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	certFile := fx.issue(t, fx.caKey, pubFile, principal)
	cert, err := ReadCert(certFile)
	if err != nil {
		t.Fatal(err)
	}
	run := func(cert *ssh.Certificate, signer ssh.Signer, certPath string) (int, string, string, string) {
		return fx.login(t, cert, signer, certPath)
	}

	code, out, errs, sock := run(cert, signer, certFile)
	if code != 0 {
		// An unprivileged sshd cannot always log this user in (locked account in
		// a container, restricted shell...): that is the environment, not the code.
		if l := fx.log.String(); strings.Contains(l, "locked") || strings.Contains(l, "not allowed") {
			t.Skipf("sshd refuses to log in %q here: %s", fx.account, l)
		}
	}
	if code != 0 || !strings.Contains(out, "SE-LOGIN-OK") {
		t.Fatalf("login failed: code=%d\nstdout: %s\nstderr: %s", code, out, errs)
	}
	if strings.Contains(errs, "WARNING") || strings.Contains(errs, "Load key") {
		t.Fatalf("ssh complained about the identity: %s", errs)
	}
	log := readLog(t, logf)
	if !strings.Contains(log, "sign --dir") || !strings.Contains(log, "--role user") {
		t.Fatalf("the helper never signed; log:\n%s", log)
	}
	if _, err := os.Stat(filepath.Dir(sock)); !os.IsNotExist(err) {
		t.Fatalf("agent socket directory left behind: %v", err)
	}

	// Negative control: a certificate from another CA must be refused by sshd,
	// proving the success above is the CA chain and not an accident.
	badCA := filepath.Join(fx.dir, "ca2")
	if o, err := exec.Command("ssh-keygen", "-q", "-t", "ecdsa", "-b", "256", "-N", "", "-f", badCA).CombinedOutput(); err != nil {
		t.Fatalf("%v %s", err, o)
	}
	badPub := filepath.Join(fx.dir, "user2.pub")
	if err := os.WriteFile(badPub, ssh.MarshalAuthorizedKey(signer.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	badCertFile := fx.issue(t, badCA, badPub, principal)
	badCert, err := ReadCert(badCertFile)
	if err != nil {
		t.Fatal(err)
	}
	if code, out, _, _ := run(badCert, signer, badCertFile); code == 0 || strings.Contains(out, "SE-LOGIN-OK") {
		t.Fatalf("sshd accepted a certificate from an untrusted CA (code %d)", code)
	}

	// Cancelling the authentication box: ssh fails, no hang, nothing left.
	t.Setenv("SSHTRUST_FAKE_SE_FAIL", "cancel")
	goodAgain, err := ReadCert(certFile)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		if code, out, _, _ := run(goodAgain, signer, certFile); code == 0 || strings.Contains(out, "SE-LOGIN-OK") {
			t.Errorf("login succeeded although signing was cancelled (code %d)", code)
		}
	}()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		t.Fatal("ssh hung after the helper cancelled")
	}
}
