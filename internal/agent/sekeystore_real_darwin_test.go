//go:build darwin

// Opt-in integration test: the Go CLI against the REAL sshtrust-se helper
// (Swift, apple/macos), including the per-role message-domain checks the
// helper enforces. Needs a DEBUG build of the helper: only debug builds read
// SSHTRUST_SE_POLICY=none (keys without Touch ID/password conditions), which
// is what lets this run unattended. Release builds ignore it, so the test
// would then wait for a sensor nobody touches.
//
// Run:
//
//	(cd apple/macos && swift build -c debug --product sshtrust-se)
//	SSHTRUST_TEST_REAL_SE_HELPER="$PWD/apple/macos/.build/out/Products/Debug/sshtrust-se" \
//	  go test -count=1 -run TestRealHelper ./internal/agent/
//
// (`swift build -c debug --show-bin-path` prints the directory.) Keys live in
// a temporary directory and are deleted through the helper at the end; sshd
// and the agent socket are removed as in TestSSHLoginThroughSEAgent.
package agent

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// realStore returns a SecureEnclaveKeyStore over the real debug helper in a
// fresh temporary directory, or skips.
func realStore(t *testing.T) *SecureEnclaveKeyStore {
	t.Helper()
	helper := os.Getenv("SSHTRUST_TEST_REAL_SE_HELPER")
	if helper == "" {
		t.Skip("SSHTRUST_TEST_REAL_SE_HELPER not set (see the comment at the top of this file)")
	}
	if !filepath.IsAbs(helper) {
		t.Fatalf("SSHTRUST_TEST_REAL_SE_HELPER must be absolute: %q", helper)
	}
	t.Setenv(SEHelperEnv, helper)
	// Read by the helper process (inherited); debug builds only.
	t.Setenv("SSHTRUST_SE_POLICY", "none")
	if !seAvailable(context.Background(), helper) {
		t.Skip("this Mac has no usable Secure Enclave")
	}
	restore := SetSEEligibleForTest(true)
	t.Cleanup(restore)
	ks := &SecureEnclaveKeyStore{Dir: filepath.Join(t.TempDir(), "state")}
	t.Cleanup(func() {
		if err := ks.Forget(context.Background()); err != nil {
			t.Errorf("Forget (helper delete): %v", err)
		}
	})
	// The helper must already follow the one-key convention (`--role user`
	// prints the device key); otherwise there is nothing to verify yet.
	if _, _, err := ks.UserKey(); err != nil && strings.Contains(err.Error(), "lệch phiên bản") {
		t.Skip("this debug helper still has the old two-key convention; rebuild it after the apple/ change and rerun")
	}
	return ks
}

func TestRealHelperKeysAndProofOfPossession(t *testing.T) {
	ks := realStore(t)
	dev, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	user, raw, err := ks.UserKey()
	if err != nil || raw != nil {
		t.Fatalf("user key: raw=%v err=%v", raw, err)
	}
	if dev.PublicKey().Type() != ssh.KeyAlgoECDSA256 || string(dev.PublicKey().Marshal()) != string(user.PublicKey().Marshal()) {
		t.Fatal("device and user roles must give the same ecdsa-sha2-nistp256 key")
	}
	if _, err := os.Stat(filepath.Join(ks.Dir, "id_se")); err == nil {
		t.Fatal("a separate id_se key was created")
	}

	// Device role signs the two PoP messages through the shared api code; the
	// same key then signs the userauth request below (user role): one key,
	// two message domains.
	now := time.Now()
	ts := now.Unix()
	for name, msg := range map[string][]byte{
		"EnrollMessage": api.EnrollMessage(ts, dev.PublicKey()),
		"SignMessage":   api.SignMessage(ts, "dev-1", user.PublicKey()),
	} {
		proof, err := api.Prove(dev, msg)
		if err != nil {
			t.Fatalf("%s: helper refused or failed: %v", name, err)
		}
		if err := api.VerifyProof(dev.PublicKey(), msg, ts, proof, now); err != nil {
			t.Fatalf("%s: proof does not verify: %v", name, err)
		}
	}

	// Domain separation enforced by the helper (nothing reaches the chip):
	// the device key refuses anything that is not a PoP message, in particular
	// an SSH userauth request; the user key refuses PoP messages and noise.
	cert := seCert(t, user, "sshd-1:ubuntu")
	userauth := userAuthData("publickey", cert.Type(), cert.Marshal(), false)
	if sig, err := dev.Sign(nil, userauth); err == nil || sig != nil {
		t.Errorf("device key signed an SSH userauth request (err=%v)", err)
	} else {
		t.Logf("device key vs userauth: %v", err)
	}
	if sig, err := dev.Sign(nil, []byte("arbitrary bytes")); err == nil || sig != nil {
		t.Errorf("device key signed arbitrary data (err=%v)", err)
	}
	if sig, err := user.Sign(nil, api.EnrollMessage(ts, dev.PublicKey())); err == nil || sig != nil {
		t.Errorf("user key signed an enroll message (err=%v)", err)
	}
	if sig, err := user.Sign(nil, []byte("arbitrary bytes")); err == nil || sig != nil {
		t.Errorf("user key signed arbitrary data (err=%v)", err)
	}
	// The user role signs a userauth request for a certificate of THE device key,
	// and the signature verifies against the same public key as the PoP proofs.
	if sig, err := user.Sign(nil, userAuthData("publickey", cert.Type(), cert.Marshal(), false)); err != nil {
		t.Errorf("user role refused a userauth request for its own certificate: %v", err)
	} else if err := dev.PublicKey().Verify(userAuthData("publickey", cert.Type(), cert.Marshal(), false), sig); err != nil {
		t.Errorf("userauth signature does not verify against the device key: %v", err)
	}
	// A userauth request for someone else's certificate is refused by the helper.
	other := seCert(t, p256(t), "sshd-1:ubuntu")
	foreign := userAuthData("publickey", other.Type(), other.Marshal(), false)
	if sig, err := user.Sign(nil, foreign); err == nil || sig != nil {
		t.Errorf("user key signed a userauth request for another key's certificate (err=%v)", err)
	} else {
		t.Logf("user key vs foreign certificate: %v", err)
	}
}

// TestRealHelperSSHLogin: a real sshd accepts a login whose signature came
// from the real helper through the in-process agent, i.e. ssh's genuine
// userauth data (plain and host-bound) passes the helper's domain check.
func TestRealHelperSSHLogin(t *testing.T) {
	ks := realStore(t)
	fx := startSSHD(t)
	user, _, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	pubFile := filepath.Join(fx.dir, "user.pub")
	if err := os.WriteFile(pubFile, ssh.MarshalAuthorizedKey(user.PublicKey()), 0o644); err != nil {
		t.Fatal(err)
	}
	certFile := fx.issue(t, fx.caKey, pubFile, api.ServerPrincipal("sshd-1", fx.account))
	cert, err := ReadCert(certFile)
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs, sock := fx.login(t, cert, user, certFile)
	if code != 0 {
		if l := fx.log.String(); strings.Contains(l, "locked") || strings.Contains(l, "not allowed") {
			t.Skipf("sshd refuses to log in %q here: %s", fx.account, l)
		}
	}
	if code != 0 || !strings.Contains(out, "SE-LOGIN-OK") {
		t.Fatalf("login with the real helper failed: code=%d\nstdout: %s\nstderr: %s\nsshd: %s", code, out, errs, fx.log.String())
	}
	if _, err := os.Stat(filepath.Dir(sock)); !os.IsNotExist(err) {
		t.Fatalf("agent socket directory left behind: %v", err)
	}
}
