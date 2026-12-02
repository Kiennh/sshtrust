package agent

import (
	"errors"
	"github.com/evgcorp/sshtrust/internal/i18n"
	"io"

	"golang.org/x/crypto/ssh"
)

// SEAgentRun mirrors the unix type so callers compile everywhere.
type SEAgentRun struct {
	SSHPath        string
	Cert           *ssh.Certificate
	Signer         ssh.Signer
	BuildArgs      func(sock string) ([]string, error)
	Stdin          io.Reader
	Stdout, Stderr io.Writer
	Env            []string
}

// RunSSHWithSEAgent is not available on Windows (no Secure Enclave there).
func RunSSHWithSEAgent(SEAgentRun) (int, error) {
	return 1, errors.New(i18n.T("agent.se_macos_only"))
}
