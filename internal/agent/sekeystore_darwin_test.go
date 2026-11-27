//go:build darwin

package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestRealSecureEnclaveHelper talks to the real sshtrust-se binary built by
// apple/macos (skipped when it is not there). It never signs: signing shows a
// Touch ID / password box that a test cannot answer. It checks `available`,
// key creation and stability through `pubkey`, and `delete`.
func TestRealSecureEnclaveHelper(t *testing.T) {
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
	dev, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	user, raw, err := ks.UserKey()
	if err != nil || raw != nil {
		t.Fatalf("user key: raw=%v err=%v", raw, err)
	}
	if dev.PublicKey().Type() != ssh.KeyAlgoECDSA256 || string(dev.PublicKey().Marshal()) == string(user.PublicKey().Marshal()) {
		t.Fatal("device and user keys must be distinct ecdsa-sha2-nistp256 keys")
	}
	for _, n := range []string{"device_se", "id_se"} {
		st, err := os.Stat(filepath.Join(ks.Dir, n))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", n, st, err)
		}
	}
	// A new process (fresh store) sees the same keys.
	dev2, err := (&SecureEnclaveKeyStore{Dir: ks.Dir}).DeviceKey()
	if err != nil || string(dev2.PublicKey().Marshal()) != string(dev.PublicKey().Marshal()) {
		t.Fatalf("device key not stable: %v", err)
	}
	if err := ks.Forget(context.Background()); err != nil {
		t.Fatalf("Forget: %v", err)
	}
	for _, n := range []string{"device_se", "id_se", "id_se.pub"} {
		if _, err := os.Stat(filepath.Join(ks.Dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s survived delete", n)
		}
	}
}
