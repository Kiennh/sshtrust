//go:build !windows

package agent

import (
	"errors"
	"fmt"
	"github.com/evgcorp/sshtrust/internal/i18n"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"

	"golang.org/x/crypto/ssh"
)

// SEAgentRun describes one ssh run served by the in-process Secure Enclave
// agent.
type SEAgentRun struct {
	SSHPath string
	Cert    *ssh.Certificate // the certificate the agent serves
	Signer  ssh.Signer       // Secure Enclave signer of Cert's key
	// BuildArgs returns the ssh argv given the agent socket path.
	BuildArgs func(sock string) ([]string, error)
	// Stdin, Stdout, Stderr default to the process's own (ssh keeps the terminal).
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Env            []string // default os.Environ()
}

// RunSSHWithSEAgent serves the certificate from a temporary ssh-agent socket
// and runs ssh as a child process (exec is impossible: ssh needs the agent
// alive for the whole handshake). It returns ssh's exit status (128+n when ssh
// died from signal n). The socket and its directory are removed before it
// returns, however ssh ended.
//
// While ssh runs, SIGINT and SIGTSTP are swallowed here (the terminal sends
// them to the whole foreground group, and ssh decides what Ctrl-C and Ctrl-Z
// mean for the session), while SIGTERM and SIGHUP are forwarded to ssh.
func RunSSHWithSEAgent(r SEAgentRun) (int, error) {
	sigc := make(chan os.Signal, 8)
	signal.Notify(sigc, syscall.SIGINT, syscall.SIGTSTP, syscall.SIGTERM, syscall.SIGHUP)
	defer signal.Stop(sigc)

	srv, err := StartSEAgent(r.Cert, r.Signer)
	if err != nil {
		return 1, fmt.Errorf(i18n.T("agent.temp_agent_failed"), err)
	}
	defer srv.Close()

	args, err := r.BuildArgs(srv.Socket())
	if err != nil {
		return 1, err
	}
	cmd := exec.Command(r.SSHPath, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = r.Stdin, r.Stdout, r.Stderr
	if cmd.Stdin == nil {
		cmd.Stdin = os.Stdin
	}
	if cmd.Stdout == nil {
		cmd.Stdout = os.Stdout
	}
	if cmd.Stderr == nil {
		cmd.Stderr = os.Stderr
	}
	env := r.Env
	if env == nil {
		env = os.Environ()
	}
	cmd.Env = withAuthSock(env, srv.Socket())

	var mu sync.Mutex
	var pending os.Signal // SIGTERM/SIGHUP that arrived before ssh started
	started := false
	done := make(chan struct{})
	fwdDone := make(chan struct{})
	go func() {
		defer close(fwdDone)
		for {
			select {
			case s := <-sigc:
				if s != syscall.SIGTERM && s != syscall.SIGHUP {
					continue
				}
				mu.Lock()
				if started {
					_ = cmd.Process.Signal(s)
				} else {
					pending = s
				}
				mu.Unlock()
			case <-done:
				return
			}
		}
	}()
	defer func() { close(done); <-fwdDone }()

	mu.Lock()
	if pending != nil {
		mu.Unlock()
		return 128 + int(pending.(syscall.Signal)), nil
	}
	if err := cmd.Start(); err != nil {
		mu.Unlock()
		return 1, fmt.Errorf(i18n.T("agent.ssh_run_failed"), err)
	}
	started = true
	mu.Unlock()

	err = cmd.Wait()
	if err == nil {
		return 0, nil
	}
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		if ws, ok := ee.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), nil
		}
		return ee.ExitCode(), nil
	}
	return 1, err
}

// withAuthSock returns env with SSH_AUTH_SOCK replaced by sock, so programs
// ssh runs (ProxyCommand and the like) talk to the same agent.
func withAuthSock(env []string, sock string) []string {
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		if !strings.HasPrefix(e, "SSH_AUTH_SOCK=") {
			out = append(out, e)
		}
	}
	return append(out, "SSH_AUTH_SOCK="+sock)
}
