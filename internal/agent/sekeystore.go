package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"golang.org/x/crypto/ssh"
)

// Key protection values the desktop client can produce (registry.KeyProtection).
const (
	ProtectionSoftware      = "software"
	ProtectionSecureEnclave = "secure_enclave"
)

// DesktopKeyStore is a KeyStore the CLI can also locate on disk and wipe.
type DesktopKeyStore interface {
	KeyStore
	// UserKeyPath is the path ssh uses as IdentityFile: the private key file
	// for software keys. For Secure Enclave it names the (opaque) key blob, which
	// ssh never reads: it gets signatures from the agent (see SEAgentServer).
	UserKeyPath() string
	// Forget deletes the device and user keys of this store. Idempotent.
	Forget(ctx context.Context) error
}

var _ DesktopKeyStore = (*SoftwareKeyStore)(nil)

// Forget removes the key files (and the certificate next to the user key).
func (s *SoftwareKeyStore) Forget(context.Context) error {
	var errs []error
	for _, n := range []string{"device_ecdsa", "device_ecdsa.pub", "id_ecdsa", "id_ecdsa.pub", "id_ecdsa-cert.pub"} {
		if err := os.Remove(filepath.Join(s.Dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// seEligibleOS says whether this build may use the Secure Enclave helper at
// all. A variable (not a constant) so tests on other systems can exercise the
// selection logic.
var seEligibleOS = runtime.GOOS == "darwin"

// SetSEEligibleForTest forces the OS gate of the Secure Enclave key selection
// and returns a function that restores it. Tests only.
func SetSEEligibleForTest(v bool) (restore func()) {
	old := seEligibleOS
	seEligibleOS = v
	return func() { seEligibleOS = old }
}

// SecureEnclaveKeyStore keeps an ECDSA P-256 key inside the Secure Enclave via
// the sshtrust-se helper. The key cannot be exported, so UserKey returns a nil
// raw key and ssh gets signatures from the in-process agent (see SEAgentServer).
//
// There is ONE key: the CA only grants hardware treatment to a certificate on
// the device key itself (policy.HardwareBackedKey), so the key that gets
// certified is the device key. The helper's `--role user` therefore returns the
// same public key as `--role device`; the two roles differ only in which
// messages the helper agrees to sign (proof-of-possession vs ssh userauth).
// The opaque blob is a 0600 file in Dir (device_se). Older versions kept a
// separate user key (id_se); it is no longer used and is removed by Forget.
type SecureEnclaveKeyStore struct {
	Dir string
	// HelperPath is the sshtrust-se binary; empty = FindSEHelper at first use
	// (so commands that never touch a key work without the helper).
	HelperPath string

	mu     sync.Mutex
	signMu sync.Mutex // one authentication box at a time
	h      *seHelper
	dev    *seSigner
	user   *seSigner
}

var _ DesktopKeyStore = (*SecureEnclaveKeyStore)(nil)

func (s *SecureEnclaveKeyStore) Protection() string { return ProtectionSecureEnclave }

// UserKeyPath names the key blob; only used to place the certificate file
// (<path>-cert.pub). ssh never reads it.
func (s *SecureEnclaveKeyStore) UserKeyPath() string { return filepath.Join(s.Dir, "device_se") }

func (s *SecureEnclaveKeyStore) helper() (seHelper, error) {
	if s.h != nil {
		return *s.h, nil
	}
	if !seEligibleOS {
		return seHelper{}, errors.New("khóa Secure Enclave chỉ dùng được trên macOS")
	}
	p := s.HelperPath
	if p == "" {
		var err error
		if p, err = FindSEHelper(); err != nil {
			return seHelper{}, fmt.Errorf("thiết bị dùng khóa Secure Enclave nhưng %w", err)
		}
	}
	s.h = &seHelper{path: p}
	return *s.h, nil
}

func (s *SecureEnclaveKeyStore) absDir() (string, error) {
	d, err := filepath.Abs(s.Dir)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(d, 0o700); err != nil {
		return "", err
	}
	return d, nil
}

func (s *SecureEnclaveKeyStore) signer(slot **seSigner, role string) (*seSigner, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if *slot != nil {
		return *slot, nil
	}
	h, err := s.helper()
	if err != nil {
		return nil, err
	}
	dir, err := s.absDir()
	if err != nil {
		return nil, err
	}
	pub, err := h.pubkey(context.Background(), dir, role)
	if err != nil {
		return nil, err
	}
	sg, err := newSESigner(h, dir, role, pub, &s.signMu)
	if err != nil {
		return nil, err
	}
	*slot = sg
	return sg, nil
}

func (s *SecureEnclaveKeyStore) DeviceKey() (ssh.Signer, error) {
	sg, err := s.signer(&s.dev, "device")
	if err != nil {
		return nil, err
	}
	return sg, nil
}

// UserKey returns the Secure Enclave signer and a nil raw key.
//
// The public key must equal DeviceKey's: a helper that still has a separate user
// key is out of step with this client and is refused rather than used silently
// (the certificate would then not be on the device key and the CA would not
// treat it as hardware-backed).
func (s *SecureEnclaveKeyStore) UserKey() (ssh.Signer, any, error) {
	dev, err := s.signer(&s.dev, "device")
	if err != nil {
		return nil, nil, err
	}
	sg, err := s.signer(&s.user, "user")
	if err != nil {
		return nil, nil, err
	}
	if !bytes.Equal(dev.PublicKey().Marshal(), sg.PublicKey().Marshal()) {
		s.mu.Lock()
		s.user = nil
		s.mu.Unlock()
		return nil, nil, fmt.Errorf("%s trả khóa người dùng khác khóa thiết bị: %s này lệch phiên bản với sshtrust "+
			"(bản mới dùng chung một khóa Secure Enclave cho cả hai vai trò) — cập nhật %s cùng phiên bản với sshtrust",
			seHelperName, seHelperName, seHelperName)
	}
	return sg, nil, nil
}

// Forget asks the helper to delete the keys and removes the files derived from
// them. If the helper cannot run, the opaque blobs are removed directly (the
// chip key is unusable without them) and the helper error is still returned.
func (s *SecureEnclaveKeyStore) Forget(ctx context.Context) error {
	s.mu.Lock()
	s.dev, s.user = nil, nil
	s.mu.Unlock()
	var errs []error
	if h, err := s.helper(); err != nil {
		errs = append(errs, err)
	} else if d, err := filepath.Abs(s.Dir); err != nil {
		errs = append(errs, err)
	} else if err := h.delete(ctx, d); err != nil {
		errs = append(errs, err)
	}
	for _, n := range []string{"device_se", "device_se-cert.pub", "id_se", "id_se.pub", "id_se-cert.pub"} {
		if err := os.Remove(filepath.Join(s.Dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// brokenKeyStore stands in for a key type this build cannot use; every key
// operation fails with err so nothing silently falls back to another key type.
type brokenKeyStore struct {
	SoftwareKeyStore
	prot string
	err  error
}

func (b *brokenKeyStore) Protection() string                { return b.prot }
func (b *brokenKeyStore) DeviceKey() (ssh.Signer, error)    { return nil, b.err }
func (b *brokenKeyStore) UserKey() (ssh.Signer, any, error) { return nil, nil, b.err }
func (b *brokenKeyStore) Forget(context.Context) error      { return nil }

// KeyStoreFor opens the key store of an already enrolled device. protection is
// the key_protection recorded at enroll time ("" in state written by older
// versions means software). The key type is never switched here: the device
// key is the device's identity at the CA.
func KeyStoreFor(dir, protection string) DesktopKeyStore {
	switch protection {
	case "", ProtectionSoftware:
		return &SoftwareKeyStore{Dir: dir}
	case ProtectionSecureEnclave:
		return &SecureEnclaveKeyStore{Dir: dir}
	}
	return &brokenKeyStore{SoftwareKeyStore: SoftwareKeyStore{Dir: dir}, prot: protection,
		err: fmt.Errorf("thiết bị đã đăng ký với loại khóa %q mà bản sshtrust này chưa hỗ trợ", Clean(protection))}
}

// ChooseEnrollKeyStore picks the key type for a device that is not enrolled
// yet. On macOS it is the Secure Enclave when the sshtrust-se helper is found
// and reports `available`; otherwise (and always on other systems) a software
// key. notify receives one Vietnamese line when it had to fall back on macOS.
// SSHTRUST_KEY_PROTECTION=software forces a software key; =secure_enclave fails
// instead of falling back.
func ChooseEnrollKeyStore(ctx context.Context, dir string, notify func(msg string)) (DesktopKeyStore, error) {
	soft := &SoftwareKeyStore{Dir: dir}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv(KeyProtectionEnv)))
	switch mode {
	case "software":
		return soft, nil
	case "", "auto", ProtectionSecureEnclave:
	default:
		return nil, fmt.Errorf("%s=%q không hợp lệ (dùng software, secure_enclave hoặc auto)", KeyProtectionEnv, Clean(mode))
	}
	force := mode == ProtectionSecureEnclave
	fallback := func(why string) (DesktopKeyStore, error) {
		if force {
			return nil, errors.New(why)
		}
		if notify != nil && seEligibleOS {
			notify(why + "; dùng khóa phần mềm (đặt " + KeyProtectionEnv + "=software để tắt thông báo này).")
		}
		return soft, nil
	}
	if !seEligibleOS {
		return fallback("Secure Enclave chỉ có trên macOS")
	}
	path, err := FindSEHelper()
	if err != nil {
		return fallback("Không dùng được Secure Enclave: " + err.Error())
	}
	if !seAvailable(ctx, path) {
		return fallback("Máy này không có Secure Enclave dùng được (cần chip Secure Enclave và Touch ID hoặc mật khẩu đăng nhập)")
	}
	return &SecureEnclaveKeyStore{Dir: dir, HelperPath: path}, nil
}
