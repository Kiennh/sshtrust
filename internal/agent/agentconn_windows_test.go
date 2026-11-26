//go:build windows

package agent

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Microsoft/go-winio"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// servePipeAgent runs an in-memory ssh-agent on a unique named pipe, the same
// transport as the OpenSSH for Windows agent service.
func servePipeAgent(t *testing.T) (pipe string, kr sshagent.Agent) {
	t.Helper()
	pipe = fmt.Sprintf(`\\.\pipe\sshtrust-test-%d-%d`, os.Getpid(), time.Now().UnixNano())
	ln, err := winio.ListenPipe(pipe, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	kr = sshagent.NewKeyring()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer c.Close(); sshagent.ServeAgent(kr, c) }()
		}
	}()
	return pipe, kr
}

func TestInstallCertViaNamedPipe(t *testing.T) {
	pipe, kr := servePipeAgent(t)
	t.Setenv("SSH_AUTH_SOCK", pipe)

	userCA := p256(t)
	raw, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	user, _ := ssh.NewSignerFromKey(raw)
	cert := &ssh.Certificate{Key: user.PublicKey(), CertType: ssh.UserCert, KeyId: "kien@dev-1",
		ValidPrincipals: []string{"deploy"}, ValidBefore: uint64(time.Now().Add(time.Hour).Unix())}
	if err := cert.SignCert(rand.Reader, userCA); err != nil {
		t.Fatal(err)
	}

	keyPath := filepath.Join(t.TempDir(), "id_ecdsa")
	loaded, err := InstallCert(keyPath, raw, cert)
	if err != nil || !loaded {
		t.Fatalf("loaded=%v err=%v", loaded, err)
	}
	if _, err := os.Stat(keyPath + "-cert.pub"); err != nil {
		t.Fatal(err)
	}
	keys, err := kr.List()
	if err != nil || len(keys) == 0 {
		t.Fatalf("agent keys=%v err=%v", keys, err)
	}
	var found bool
	for _, k := range keys {
		if k.Comment == "kien@dev-1" && k.Type() == "ecdsa-sha2-nistp256-cert-v01@openssh.com" {
			found = true
		}
	}
	if !found {
		t.Fatalf("certificate not in agent: %v", keys)
	}
}

func TestDialAgentDefaultPipeMissingIsError(t *testing.T) {
	// Only meaningful when no real OpenSSH agent service is running.
	if c, err := dialAgent(""); err == nil {
		c.Close()
		t.Skip("OpenSSH agent service is running on this machine")
	}
}
