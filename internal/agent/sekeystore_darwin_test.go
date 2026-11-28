//go:build darwin

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestRealSecureEnclaveHelper talks to the real sshtrust-se binary built by
// apple/macos (skipped when it is not there). It never signs: signing shows a
// Touch ID / password box that a test cannot answer. It checks `available`,
// key creation and stability through `pubkey` (one key for both roles; skipped
// while the built helper still has the old two-key convention), and `delete`.
//
// Opt-in: it needs a Mac with Touch ID or a login password set up and may show
// a system prompt, so it runs only with SSHTRUST_TEST_SE_HW=1 (plain `go test`
// and `make test` skip it).
func TestRealSecureEnclaveHelper(t *testing.T) {
	if os.Getenv("SSHTRUST_TEST_SE_HW") != "1" {
		t.Skip("SSHTRUST_TEST_SE_HW=1 not set: this test needs real Secure Enclave hardware and user presence")
	}
	helper, err := filepath.Abs("../../apple/macos/build/sshtrust-se")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(helper); err != nil {
		t.Skip("apple/macos/build/sshtrust-se not built")
	}
	t.Setenv(SEHelperEnv, helper)
	if !seAvailable(context.Background(), helper) {
		t.Skip("this Mac has no usable Secure Enclave")
	}
	ks := &SecureEnclaveKeyStore{Dir: filepath.Join(t.TempDir(), "state")}
	t.Cleanup(func() { _ = ks.Forget(context.Background()) })
	dev, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	user, raw, err := ks.UserKey()
	if err != nil && strings.Contains(err.Error(), "lệch phiên bản") {
		t.Skip("apple/macos/build/sshtrust-se still has the old two-key convention; rebuild it (apple/macos/build-helper.sh)")
	}
	if err != nil || raw != nil {
		t.Fatalf("user key: raw=%v err=%v", raw, err)
	}
	if dev.PublicKey().Type() != ssh.KeyAlgoECDSA256 || string(dev.PublicKey().Marshal()) != string(user.PublicKey().Marshal()) {
		t.Fatal("device and user roles must give the same ecdsa-sha2-nistp256 key")
	}
	st, err := os.Stat(filepath.Join(ks.Dir, "device_se"))
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("device_se: %v %v", st, err)
	}
	if _, err := os.Stat(filepath.Join(ks.Dir, "id_se")); err == nil {
		t.Fatal("a separate id_se key was created")
	}
	// A new process (fresh store) sees the same key.
	dev2, err := (&SecureEnclaveKeyStore{Dir: ks.Dir}).DeviceKey()
	if err != nil || string(dev2.PublicKey().Marshal()) != string(dev.PublicKey().Marshal()) {
		t.Fatalf("device key not stable: %v", err)
	}
	if err := ks.Forget(context.Background()); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	for _, n := range []string{"device_se", "id_se"} {
		if _, err := os.Stat(filepath.Join(ks.Dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived delete", n)
		}
	}
}
