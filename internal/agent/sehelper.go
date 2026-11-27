package agent

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Secure Enclave on macOS is reached through the helper binary `sshtrust-se`
// (Swift, built from apple/macos) because Go cannot call CryptoKit without cgo.
// The protocol is fixed (docs/keys.md, section 2.1); every call is one process
// with separate argv entries (never a shell), data over stdin/stdout:
//
//	sshtrust-se available                            exit 0 = usable, 1 = not
//	sshtrust-se pubkey --dir D --role device|user    one authorized_keys line
//	sshtrust-se sign   --dir D --role device|user    stdin = message, stdout = base64(r||s) + "\n"
//	sshtrust-se delete --dir D
//
// Failures: exit 2 = user cancelled authentication, 3 = no Secure Enclave or
// no biometrics/password set up, 1 = anything else; stderr carries a message.

const (
	// SEHelperEnv overrides where the helper is looked for. It exists for tests
	// and for custom deployments (the default is the file named sshtrust-se next
	// to the sshtrust executable). The value must be an absolute path; PATH is
	// never searched.
	SEHelperEnv = "SSHTRUST_SE_HELPER"

	// KeyProtectionEnv selects the key type at enroll time: "software" turns
	// Secure Enclave off, "secure_enclave" insists on it (no fallback), "auto"
	// or empty uses it when available. It never changes an enrolled device.
	KeyProtectionEnv = "SSHTRUST_KEY_PROTECTION"

	seHelperName = "sshtrust-se"

	seMaxOutput = 8 << 10
)

// Helper call timeouts (variables so tests can shorten them). Signing waits
// for the user at the Touch ID / password box, so it is long; the other calls
// never prompt.
var (
	seSignTimeout  = 2 * time.Minute
	seQuickTimeout = 20 * time.Second
)

// ErrSECancelled is returned (wrapped) when the user dismissed the Secure
// Enclave authentication box. It also matches ErrCancelled so the CLI exits
// with the usual "cancelled" status.
var ErrSECancelled = errors.New("đã hủy xác thực Secure Enclave")

// ErrSEUnsupported is returned (wrapped) when this Mac cannot use the Secure
// Enclave (no chip, or neither Touch ID nor a login password to protect keys).
var ErrSEUnsupported = errors.New("máy này không dùng được Secure Enclave")

// SEError is a failed helper invocation.
type SEError struct {
	Op   string // helper command: pubkey, sign, ...
	Code int    // exit status (-1 = could not run / timed out)
	Msg  string // helper's stderr, sanitised
}

func (e *SEError) Error() string {
	switch e.Code {
	case 2:
		return ErrSECancelled.Error()
	case 3:
		s := ErrSEUnsupported.Error() + " (cần chip Secure Enclave và Touch ID hoặc mật khẩu đăng nhập)"
		if e.Msg != "" {
			s += ": " + e.Msg
		}
		return s
	}
	s := fmt.Sprintf("%s %s lỗi", seHelperName, e.Op)
	if e.Code > 0 {
		s += fmt.Sprintf(" (mã %d)", e.Code)
	}
	if e.Msg != "" {
		s += ": " + e.Msg
	}
	return s
}

func (e *SEError) Is(t error) bool {
	switch e.Code {
	case 2:
		return t == ErrSECancelled || t == ErrCancelled
	case 3:
		return t == ErrSEUnsupported
	}
	return false
}

// FindSEHelper locates sshtrust-se: SSHTRUST_SE_HELPER if set, otherwise the
// file next to the running executable (symlinks resolved, so a Homebrew-style
// link still finds the sibling). PATH is deliberately not used. The file must
// be a regular executable that is not writable by group or others.
func FindSEHelper() (string, error) {
	if p := os.Getenv(SEHelperEnv); p != "" {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("%s phải là đường dẫn tuyệt đối: %q", SEHelperEnv, Clean(p))
		}
		return checkSEHelper(p)
	}
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("không xác định được vị trí sshtrust để tìm %s: %w", seHelperName, err)
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	name := seHelperName
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	return checkSEHelper(filepath.Join(filepath.Dir(exe), name))
}

func checkSEHelper(p string) (string, error) {
	st, err := os.Stat(p)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", fmt.Errorf("không tìm thấy %s (cần nằm cạnh sshtrust): %s", seHelperName, Clean(p))
	case err != nil:
		return "", fmt.Errorf("không đọc được %s: %w", Clean(p), err)
	case !st.Mode().IsRegular():
		return "", fmt.Errorf("%s không phải tệp thường", Clean(p))
	}
	if runtime.GOOS != "windows" {
		if st.Mode().Perm()&0o111 == 0 {
			return "", fmt.Errorf("%s không có quyền thực thi", Clean(p))
		}
		if st.Mode().Perm()&0o022 != 0 {
			return "", fmt.Errorf("%s cho phép nhóm/người khác ghi (chmod go-w), từ chối chạy", Clean(p))
		}
	}
	return p, nil
}

// seHelper runs one helper binary.
type seHelper struct{ path string }

type cappedBuffer struct {
	buf      bytes.Buffer
	overflow bool
}

func (c *cappedBuffer) Write(p []byte) (int, error) {
	if room := seMaxOutput - c.buf.Len(); len(p) > room {
		c.overflow = true
		if room > 0 {
			c.buf.Write(p[:room])
		}
		return len(p), nil
	}
	return c.buf.Write(p)
}

func (h seHelper) run(ctx context.Context, timeout time.Duration, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, h.path, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb cappedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	cmd.WaitDelay = 2 * time.Second
	op := args[0]
	if err := cmd.Run(); err != nil {
		msg := Clean(strings.TrimSpace(errb.buf.String()))
		var ee *exec.ExitError
		switch {
		case errors.Is(ctx.Err(), context.DeadlineExceeded):
			return nil, &SEError{Op: op, Code: -1, Msg: "quá thời gian chờ"}
		case ctx.Err() != nil:
			return nil, ctx.Err()
		case errors.As(err, &ee):
			return nil, &SEError{Op: op, Code: ee.ExitCode(), Msg: msg}
		}
		return nil, &SEError{Op: op, Code: -1, Msg: err.Error()}
	}
	if out.overflow {
		return nil, &SEError{Op: op, Code: -1, Msg: "đầu ra quá dài"}
	}
	return out.buf.Bytes(), nil
}

// seAvailable asks the helper whether this Mac can use the Secure Enclave.
func seAvailable(ctx context.Context, path string) bool {
	_, err := seHelper{path}.run(ctx, seQuickTimeout, nil, "available")
	return err == nil
}

func (h seHelper) pubkey(ctx context.Context, dir, role string) (ssh.PublicKey, error) {
	out, err := h.run(ctx, seQuickTimeout, nil, "pubkey", "--dir", dir, "--role", role)
	if err != nil {
		return nil, err
	}
	pk, _, _, rest, err := ssh.ParseAuthorizedKey(out)
	if err != nil {
		return nil, fmt.Errorf("%s pubkey trả khóa công khai không đọc được: %w", seHelperName, err)
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, fmt.Errorf("%s pubkey trả nhiều hơn một khóa", seHelperName)
	}
	if pk.Type() != ssh.KeyAlgoECDSA256 {
		return nil, fmt.Errorf("%s pubkey trả khóa loại %q, cần %s", seHelperName, Clean(pk.Type()), ssh.KeyAlgoECDSA256)
	}
	return pk, nil
}

func (h seHelper) delete(ctx context.Context, dir string) error {
	_, err := h.run(ctx, seQuickTimeout, nil, "delete", "--dir", dir)
	return err
}

// seSigner is a non-exportable key living in the Secure Enclave. Every Sign is
// one helper call and therefore one authentication box for the user, so calls
// are serialised through mu (shared by all signers of a store).
type seSigner struct {
	h    seHelper
	dir  string
	role string
	pub  ssh.PublicKey
	ec   *ecdsa.PublicKey
	mu   *sync.Mutex
}

func newSESigner(h seHelper, dir, role string, pub ssh.PublicKey, mu *sync.Mutex) (*seSigner, error) {
	cp, ok := pub.(ssh.CryptoPublicKey)
	if !ok {
		return nil, errors.New("khóa công khai không phải khóa mật mã")
	}
	ec, ok := cp.CryptoPublicKey().(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("khóa công khai không phải ECDSA")
	}
	return &seSigner{h: h, dir: dir, role: role, pub: pub, ec: ec, mu: mu}, nil
}

func (s *seSigner) PublicKey() ssh.PublicKey { return s.pub }

func (s *seSigner) Sign(rand io.Reader, data []byte) (*ssh.Signature, error) {
	return s.SignWithAlgorithm(rand, data, "")
}

// SignWithAlgorithm implements ssh.AlgorithmSigner; ECDSA has one algorithm.
func (s *seSigner) SignWithAlgorithm(_ io.Reader, data []byte, algorithm string) (*ssh.Signature, error) {
	if algorithm != "" && algorithm != ssh.KeyAlgoECDSA256 {
		return nil, fmt.Errorf("thuật toán ký %q không được hỗ trợ cho khóa Secure Enclave", Clean(algorithm))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Background context: a signature is only worth waiting for, the helper
	// bounds itself with seSignTimeout.
	out, err := s.h.run(context.Background(), seSignTimeout, data, "sign", "--dir", s.dir, "--role", s.role)
	if err != nil {
		return nil, err
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(out)))
	if err != nil {
		return nil, fmt.Errorf("%s sign trả dữ liệu không phải base64", seHelperName)
	}
	if len(raw) != 64 {
		return nil, fmt.Errorf("%s sign trả chữ ký %d byte, cần 64 (r||s)", seHelperName, len(raw))
	}
	r, sv := new(big.Int).SetBytes(raw[:32]), new(big.Int).SetBytes(raw[32:])
	h := sha256.Sum256(data)
	// Never hand out a signature the public key does not accept: a wrong key
	// blob or a broken helper must fail here, not at the CA or in sshd.
	if !ecdsa.Verify(s.ec, h[:], r, sv) {
		return nil, fmt.Errorf("chữ ký từ %s không khớp khóa công khai (%s)", seHelperName, s.role)
	}
	sig := &ssh.Signature{
		Format: ssh.KeyAlgoECDSA256,
		Blob:   ssh.Marshal(struct{ R, S *big.Int }{r, sv}),
	}
	if err := s.pub.Verify(data, sig); err != nil {
		return nil, fmt.Errorf("chữ ký từ %s không qua kiểm tra SSH: %w", seHelperName, err)
	}
	return sig, nil
}
