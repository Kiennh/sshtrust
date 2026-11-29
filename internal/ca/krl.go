package ca

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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

// ErrKRLTempDir wraps the failure to create BuildKRL's scratch directory
// (read-only root filesystem without a tmpfs, TMPDIR pointing nowhere).
var ErrKRLTempDir = errors.New("không tạo được thư mục tạm cho KRL")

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
		return nil, fmt.Errorf("%w: %v", ErrKRLTempDir, err)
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
	keygen, err := sshKeygenPath()
	if err != nil {
		return nil, err
	}
	cmd := exec.CommandContext(ctx, keygen, "-q", "-k", "-z", strconv.FormatUint(version, 10),
		"-f", out, "-s", caFile, specFile)
	cmd.Env = keygenEnv()
	if b, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("ssh-keygen -k: %v: %s", err, b)
	}
	return os.ReadFile(out)
}

// keygenDirs are the only places BuildKRL looks for ssh-keygen (R4-03): a
// PATH of the CA process must not pick the binary. A variable so tests can
// point it at a wrapper.
var keygenDirs = []string{"/usr/bin", "/bin", "/usr/local/bin"}

// sshKeygenPath returns the first executable ssh-keygen in keygenDirs.
func sshKeygenPath() (string, error) {
	for _, d := range keygenDirs {
		p := filepath.Join(d, "ssh-keygen")
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0 {
			return p, nil
		}
	}
	return "", fmt.Errorf("không tìm thấy ssh-keygen trong %s (cần openssh-keygen trong image CA)", strings.Join(keygenDirs, ", "))
}

// keygenEnv is the whole environment of ssh-keygen (R4-03): none of the CA's
// variables (Vault token, DSN) reach the child. `ssh-keygen -k -s` only reads
// and writes the temp files it is given, so it needs nothing else.
func keygenEnv() []string {
	return []string{"PATH=" + strings.Join(keygenDirs, ":"), "LC_ALL=C"}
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

// CheckKRLBuild builds a tiny KRL with a throwaway ECDSA P-256 key (never a
// real CA key) and one valid serial, to prove at startup that BuildKRL works
// in this environment (R5-01). Without it a read-only temp directory or a
// missing ssh-keygen only shows as HTTP 500 on every /v1/krl, so revocations
// silently never reach the nodes. The error is in Vietnamese, names the real
// cause and says how to fix it.
func CheckKRLBuild(ctx context.Context) error {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return fmt.Errorf("không sinh được khóa thử cho KRL: %w", err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		return fmt.Errorf("không dựng được khóa thử cho KRL: %w", err)
	}
	b, err := BuildKRL(ctx, pub, []uint64{1}, KRLVersion(time.Now()))
	switch {
	case errors.Is(err, ErrKRLTempDir):
		return fmt.Errorf("CA không dựng được KRL nên thu hồi sẽ không bao giờ tới node: %v; thư mục tạm (TMPDIR, mặc định %s) phải ghi được: trong compose đặt `tmpfs: /tmp` cho service ca (rootfs chỉ đọc)", err, os.TempDir())
	case err != nil:
		return fmt.Errorf("CA không dựng được KRL nên thu hồi sẽ không bao giờ tới node: %v; kiểm tra ssh-keygen (openssh-keygen) có ở %s và thư mục tạm (TMPDIR, mặc định %s) ghi được", err, strings.Join(keygenDirs, ", "), os.TempDir())
	}
	if !bytes.HasPrefix(b, []byte("SSHKRL\n\x00")) {
		return errors.New("CA dựng KRL thử nhưng kết quả không phải KRL hợp lệ (kiểm tra ssh-keygen trong image CA)")
	}
	return nil
}
