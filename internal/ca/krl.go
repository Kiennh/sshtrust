package ca

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// BuildKRL produces an OpenSSH Key Revocation List revoking the given cert
// serials issued by caPub. It shells out to `ssh-keygen -k` (openssh-client
// must be installed in the CA image).
//
// version is written to the KRL header (krl_version, via `ssh-keygen -z`).
// Contract with sshtrust-node: krl_version is a monotonically increasing
// integer, so a node can refuse a KRL whose version is lower than the one it
// already installed (rollback / replay of an older list). The CA is stateless
// and runs as several replicas, so callers pass the generation time in unix
// seconds (see KRLVersion); version 0 is rejected because it is what
// ssh-keygen writes when no version is given.
func BuildKRL(ctx context.Context, caPub ssh.PublicKey, serials []uint64, version uint64) ([]byte, error) {
	if version == 0 {
		return nil, errors.New("KRL version must be > 0")
	}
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
		if s == 0 {
			// ssh-keygen -k rejects "serial: 0" ("revoke serial failed") and
			// writes no KRL at all: one bad row must not stop every other
			// revocation from being published (R2-04).
			slog.Error("KRL: skipping certificate serial 0 (cannot be revoked by serial)")
			continue
		}
		fmt.Fprintf(&spec, "serial: %d\n", s)
	}
	specFile := filepath.Join(dir, "spec")
	if err := os.WriteFile(specFile, []byte(spec.String()), 0o600); err != nil {
		return nil, err
	}
	out := filepath.Join(dir, "krl")
	cmd := exec.CommandContext(ctx, "ssh-keygen", "-q", "-k", "-z", strconv.FormatUint(version, 10),
		"-f", out, "-s", caFile, specFile)
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ssh-keygen -k: %v: %s", err, b)
	}
	return os.ReadFile(out)
}

// KRLVersion is the krl_version for a KRL generated at t: unix seconds.
// Monotonic as long as replica clocks are NTP-synchronised; two KRLs built in
// the same second may share a version (nodes must accept an equal version).
func KRLVersion(t time.Time) uint64 {
	if s := t.Unix(); s > 0 {
		return uint64(s)
	}
	return 1
}
