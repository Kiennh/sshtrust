package ca

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// BuildKRL produces an OpenSSH Key Revocation List revoking the given cert
// serials issued by caPub. It shells out to `ssh-keygen -k` (openssh-client
// must be installed in the CA image).
func BuildKRL(ctx context.Context, caPub ssh.PublicKey, serials []uint64) ([]byte, error) {
	dir, err := os.MkdirTemp("", "sshtrust-krl")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)

	caFile := filepath.Join(dir, "ca.pub")
	if err := os.WriteFile(caFile, ssh.MarshalAuthorizedKey(caPub), 0o600); err != nil {
		return nil, err
	}
	var spec strings.Builder
	for _, s := range serials {
		fmt.Fprintf(&spec, "serial: %d\n", s)
	}
	specFile := filepath.Join(dir, "spec")
	if err := os.WriteFile(specFile, []byte(spec.String()), 0o600); err != nil {
		return nil, err
	}
	out := filepath.Join(dir, "krl")
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-q", "-k", "-f", out, "-s", caFile, specFile)
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ssh-keygen -k: %v: %s", err, b)
	}
	return os.ReadFile(out)
}
