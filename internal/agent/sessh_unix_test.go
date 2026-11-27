//go:build !windows

package agent

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// fakeSSH writes an executable shell script standing in for ssh.
func fakeSSH(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ssh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func seRun(t *testing.T, sshPath string, build func(sock string) ([]string, error)) (SEAgentRun, *bytes.Buffer, *bytes.Buffer) {
	t.Helper()
	ks, _ := newSEStore(t)
	signer, _, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	return SEAgentRun{SSHPath: sshPath, Cert: seCert(t, signer, "s:a"), Signer: signer, BuildArgs: build,
		Stdin: strings.NewReader(""), Stdout: &out, Stderr: &errb}, &out, &errb
}

func TestRunSSHWithSEAgentExitCodeEnvAndCleanup(t *testing.T) {
	prog := fakeSSH(t, `echo "sock=$SSH_AUTH_SOCK"; echo "args=$*"; test -S "$SSH_AUTH_SOCK" || exit 99; exit 7`)
	var sockSeen string
	r, out, _ := seRun(t, prog, func(sock string) ([]string, error) {
		sockSeen = sock
		return []string{"-o", "IdentityAgent=" + sock, "--", "host"}, nil
	})
	code, err := RunSSHWithSEAgent(r)
	if err != nil || code != 7 {
		t.Fatalf("code=%d err=%v out=%s", code, err, out)
	}
	if !strings.Contains(out.String(), "sock="+sockSeen) || !strings.Contains(out.String(), "args=-o IdentityAgent="+sockSeen+" -- host") {
		t.Fatalf("child saw: %s", out)
	}
	if _, err := os.Stat(filepath.Dir(sockSeen)); !os.IsNotExist(err) {
		t.Fatalf("temp dir not removed: %v", err)
	}
}

func TestRunSSHWithSEAgentReplacesAuthSockInEnv(t *testing.T) {
	prog := fakeSSH(t, `echo "$SSH_AUTH_SOCK"`)
	t.Setenv("SSH_AUTH_SOCK", "/real/agent.sock")
	r, out, _ := seRun(t, prog, func(string) ([]string, error) { return nil, nil })
	if code, err := RunSSHWithSEAgent(r); err != nil || code != 0 {
		t.Fatal(code, err)
	}
	if strings.Contains(out.String(), "/real/agent.sock") || !strings.Contains(out.String(), "sshtrust-") {
		t.Fatalf("SSH_AUTH_SOCK = %q", out)
	}
}

func TestRunSSHWithSEAgentBuildArgsErrorCleansUp(t *testing.T) {
	var sockSeen string
	r, _, _ := seRun(t, "/bin/true", func(sock string) ([]string, error) {
		sockSeen = sock
		return nil, errors.New("đường dẫn không an toàn")
	})
	code, err := RunSSHWithSEAgent(r)
	if err == nil || code == 0 || !strings.Contains(err.Error(), "không an toàn") {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if _, err := os.Stat(filepath.Dir(sockSeen)); !os.IsNotExist(err) {
		t.Fatalf("temp dir not removed: %v", err)
	}
}

func TestRunSSHWithSEAgentMissingSSH(t *testing.T) {
	var sockSeen string
	r, _, _ := seRun(t, filepath.Join(t.TempDir(), "nope"), func(sock string) ([]string, error) {
		sockSeen = sock
		return nil, nil
	})
	if code, err := RunSSHWithSEAgent(r); err == nil || code == 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if _, err := os.Stat(filepath.Dir(sockSeen)); !os.IsNotExist(err) {
		t.Fatal("temp dir not removed")
	}
}

func TestRunSSHWithSEAgentChildKilledBySignal(t *testing.T) {
	prog := fakeSSH(t, `kill -KILL $$`)
	r, _, _ := seRun(t, prog, func(string) ([]string, error) { return nil, nil })
	if code, err := RunSSHWithSEAgent(r); err != nil || code != 128+9 {
		t.Fatalf("code=%d err=%v", code, err)
	}
}

// SIGINT/SIGTSTP are swallowed while ssh runs; SIGTERM is forwarded.
func TestRunSSHWithSEAgentSignals(t *testing.T) {
	ready := filepath.Join(t.TempDir(), "ready")
	prog := fakeSSH(t, `trap 'echo got-term; exit 9' TERM
trap 'echo got-int' INT
: > "`+ready+`"
while :; do sleep 0.05; done`)
	r, out, _ := seRun(t, prog, func(string) ([]string, error) { return nil, nil })
	type res struct {
		code int
		err  error
	}
	done := make(chan res, 1)
	go func() { c, e := RunSSHWithSEAgent(r); done <- res{c, e} }()

	deadline := time.Now().Add(10 * time.Second)
	for {
		if _, err := os.Stat(ready); err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("fake ssh did not start")
		}
		time.Sleep(20 * time.Millisecond)
	}
	// The signals go to our own process (the parent), as a terminal would send
	// them to the whole group; the parent must stay alive and keep waiting.
	for _, s := range []syscall.Signal{syscall.SIGINT, syscall.SIGTSTP} {
		if err := syscall.Kill(os.Getpid(), s); err != nil {
			t.Fatal(err)
		}
	}
	select {
	case r := <-done:
		t.Fatalf("returned after SIGINT/SIGTSTP: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if err := syscall.Kill(os.Getpid(), syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	select {
	case r := <-done:
		if r.err != nil || r.code != 9 || !strings.Contains(out.String(), "got-term") {
			t.Fatalf("code=%d err=%v out=%s", r.code, r.err, out)
		}
		if strings.Contains(out.String(), "got-int") {
			t.Fatal("SIGINT must not be forwarded to ssh")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SIGTERM was not forwarded")
	}
}
