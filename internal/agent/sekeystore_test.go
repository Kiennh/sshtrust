package agent

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// userAuthFor is a well-formed ssh userauth request presenting a certificate
// for signer's key: the only thing the user role agrees to sign.
func userAuthFor(t *testing.T, signer ssh.Signer) []byte {
	t.Helper()
	cert := seCert(t, signer, "s:a")
	return userAuthData("publickey", cert.Type(), cert.Marshal(), false)
}

func newSEStore(t *testing.T) (*SecureEnclaveKeyStore, string) {
	t.Helper()
	logf := fakeSE(t)
	restore := SetSEEligibleForTest(true)
	t.Cleanup(restore)
	return &SecureEnclaveKeyStore{Dir: filepath.Join(t.TempDir(), "state")}, logf
}

func TestSecureEnclaveKeyStoreKeys(t *testing.T) {
	ks, logf := newSEStore(t)
	if ks.Protection() != "secure_enclave" {
		t.Fatalf("Protection = %q", ks.Protection())
	}
	dev, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	user, raw, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	if raw != nil {
		t.Fatal("hardware key must not expose a raw private key")
	}
	if dev.PublicKey().Type() != ssh.KeyAlgoECDSA256 || user.PublicKey().Type() != ssh.KeyAlgoECDSA256 {
		t.Fatalf("key types: %s %s", dev.PublicKey().Type(), user.PublicKey().Type())
	}
	// One key for both roles: the CA only treats a certificate on the device
	// key itself as hardware-backed.
	if string(dev.PublicKey().Marshal()) != string(user.PublicKey().Marshal()) {
		t.Fatal("user key must be the device key")
	}
	if ks.UserKeyPath() != filepath.Join(ks.Dir, "device_se") {
		t.Fatalf("UserKeyPath = %q", ks.UserKeyPath())
	}
	if _, err := os.Stat(filepath.Join(ks.Dir, "id_se")); err == nil {
		t.Fatal("no separate id_se key may be created")
	}
	// Same keys on every call and from a fresh store over the same directory
	// (the helper persists them); the helper is not spawned again for a cached key.
	dev2, _ := ks.DeviceKey()
	if string(dev2.PublicKey().Marshal()) != string(dev.PublicKey().Marshal()) {
		t.Fatal("device key changed between calls")
	}
	n := strings.Count(readLog(t, logf), "pubkey")
	ks.DeviceKey()
	ks.UserKey()
	if strings.Count(readLog(t, logf), "pubkey") != n {
		t.Fatal("pubkey must be cached")
	}
	fresh, _, err := (&SecureEnclaveKeyStore{Dir: ks.Dir}).UserKey()
	if err != nil || string(fresh.PublicKey().Marshal()) != string(user.PublicKey().Marshal()) {
		t.Fatalf("fresh store: %v", err)
	}
	// No .pub is written: ssh is given the certificate, not a key file.
	if _, err := os.Stat(ks.UserKeyPath() + ".pub"); err == nil {
		t.Fatal("unexpected .pub file")
	}
}

// TestSecureEnclaveProofOfPossession: the signature goes through the shared
// api.Prove / api.VerifyProof path with the real message formats.
func TestSecureEnclaveProofOfPossession(t *testing.T) {
	ks, _ := newSEStore(t)
	dev, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	user, _, _ := ks.UserKey()
	now := time.Now()
	ts := now.Unix()

	proof, err := api.Prove(dev, api.EnrollMessage(ts, dev.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyProof(dev.PublicKey(), api.EnrollMessage(ts, dev.PublicKey()), ts, proof, now); err != nil {
		t.Fatalf("enroll proof: %v", err)
	}
	proof, err = api.Prove(dev, api.SignMessage(ts, "dev-1", user.PublicKey()))
	if err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyProof(dev.PublicKey(), api.SignMessage(ts, "dev-1", user.PublicKey()), ts, proof, now); err != nil {
		t.Fatalf("sign proof: %v", err)
	}
	// ...and not for another message.
	if err := api.VerifyProof(dev.PublicKey(), api.SignMessage(ts, "dev-2", user.PublicKey()), ts, proof, now); err == nil {
		t.Fatal("proof accepted for a different message")
	}
}

func TestSecureEnclaveSignerAlgorithms(t *testing.T) {
	ks, _ := newSEStore(t)
	sg, _, _ := ks.UserKey()
	as, ok := sg.(ssh.AlgorithmSigner)
	if !ok {
		t.Fatal("signer must implement ssh.AlgorithmSigner")
	}
	data := userAuthFor(t, sg)
	sig, err := as.SignWithAlgorithm(nil, data, ssh.KeyAlgoECDSA256)
	if err != nil || sig.Format != "ecdsa-sha2-nistp256" {
		t.Fatalf("sig=%+v err=%v", sig, err)
	}
	if err := sg.PublicKey().Verify(data, sig); err != nil {
		t.Fatal(err)
	}
	if _, err := as.SignWithAlgorithm(nil, data, ssh.KeyAlgoRSASHA256); err == nil {
		t.Fatal("non-ECDSA algorithm must be refused")
	}
}

func TestSecureEnclaveHelperErrors(t *testing.T) {
	cases := []struct {
		fail, bad string
		isCancel  bool
		isUnsup   bool
		want      string
	}{
		{fail: "cancel", isCancel: true, want: "hủy"},
		{fail: "nosupport", isUnsup: true, want: "Secure Enclave"},
		{fail: "other", want: "simulated error"},
		{bad: "short", want: "63 byte"},
		{bad: "b64", want: "base64"},
		{bad: "sig", want: "không khớp"},
	}
	for _, c := range cases {
		t.Run(c.fail+c.bad, func(t *testing.T) {
			ks, _ := newSEStore(t)
			sg, _, err := ks.UserKey() // created while the helper still behaves
			if c.fail == "nosupport" || c.fail == "other" {
				t.Setenv("SSHTRUST_FAKE_SE_FAIL", c.fail)
				_, err = (&SecureEnclaveKeyStore{Dir: t.TempDir()}).DeviceKey()
			} else {
				if err != nil {
					t.Fatal(err)
				}
				t.Setenv("SSHTRUST_FAKE_SE_FAIL", c.fail)
				t.Setenv("SSHTRUST_FAKE_SE_BAD", c.bad)
				var sig *ssh.Signature
				sig, err = sg.Sign(nil, userAuthFor(t, sg))
				if err != nil && sig != nil {
					t.Fatal("a signature was returned together with an error")
				}
			}
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error %q lacks %q", err, c.want)
			}
			if errors.Is(err, ErrSECancelled) != c.isCancel || errors.Is(err, ErrCancelled) != c.isCancel {
				t.Errorf("cancel mapping wrong for %q", err)
			}
			if errors.Is(err, ErrSEUnsupported) != c.isUnsup {
				t.Errorf("unsupported mapping wrong for %q", err)
			}
		})
	}
}

// A helper that answers pubkey with another key than the one that signs must
// never yield a signature that fails to verify later.
func TestSecureEnclaveWrongPublicKey(t *testing.T) {
	ks, _ := newSEStore(t)
	t.Setenv("SSHTRUST_FAKE_SE_BAD", "key")
	dev, err := ks.DeviceKey()
	if err != nil {
		t.Fatal(err)
	}
	if sig, err := dev.Sign(nil, api.EnrollMessage(time.Now().Unix(), dev.PublicKey())); err == nil || sig != nil {
		t.Fatalf("sig=%v err=%v", sig, err)
	}
	// Here pubkey also answers a different key for each role, which UserKey
	// refuses as a device/user mismatch.
	if _, _, err := ks.UserKey(); err == nil {
		t.Fatal("device/user key mismatch accepted")
	}
}

// A helper that still has a separate user key (the old convention) is refused
// with a clear message, not used silently; nothing is cached from the attempt.
func TestSecureEnclaveUserKeyMustEqualDeviceKey(t *testing.T) {
	ks, _ := newSEStore(t)
	t.Setenv("SSHTRUST_FAKE_SE_LEGACY", "1")
	_, _, err := ks.UserKey()
	if err == nil || !strings.Contains(err.Error(), "lệch phiên bản") {
		t.Fatalf("err = %v", err)
	}
	if _, _, err := ks.UserKey(); err == nil { // still refused, not cached
		t.Fatal("second call accepted the mismatching key")
	}
	t.Setenv("SSHTRUST_FAKE_SE_LEGACY", "")
	ks2 := &SecureEnclaveKeyStore{Dir: filepath.Join(t.TempDir(), "state")}
	if _, _, err := ks2.UserKey(); err != nil {
		t.Fatalf("current convention refused: %v", err)
	}
}

// Message domains per role, as the real helper enforces them: the device role
// signs only PoP messages, the user role only userauth requests for a
// certificate of the same key.
func TestSecureEnclaveMessageDomains(t *testing.T) {
	ks, _ := newSEStore(t)
	dev, _ := ks.DeviceKey()
	user, _, _ := ks.UserKey()
	ts := time.Now().Unix()
	pop := api.EnrollMessage(ts, dev.PublicKey())
	ua := userAuthFor(t, user)

	if _, err := dev.Sign(nil, pop); err != nil {
		t.Errorf("device refused PoP: %v", err)
	}
	if _, err := dev.Sign(nil, api.SignMessage(ts, "dev-1", user.PublicKey())); err != nil {
		t.Errorf("device refused SignMessage: %v", err)
	}
	if _, err := user.Sign(nil, ua); err != nil {
		t.Errorf("user refused userauth: %v", err)
	}
	for name, f := range map[string]func() (*ssh.Signature, error){
		"device/userauth":   func() (*ssh.Signature, error) { return dev.Sign(nil, ua) },
		"device/arbitrary":  func() (*ssh.Signature, error) { return dev.Sign(nil, []byte("x")) },
		"user/PoP":          func() (*ssh.Signature, error) { return user.Sign(nil, pop) },
		"user/arbitrary":    func() (*ssh.Signature, error) { return user.Sign(nil, []byte("x")) },
		"user/foreign cert": func() (*ssh.Signature, error) { return user.Sign(nil, userAuthFor(t, p256(t))) },
	} {
		if sig, err := f(); err == nil || sig != nil {
			t.Errorf("%s: signed (err=%v)", name, err)
		}
	}
}

func TestSecureEnclaveSignTimeout(t *testing.T) {
	ks, _ := newSEStore(t)
	sg, _, err := ks.UserKey()
	if err != nil {
		t.Fatal(err)
	}
	old := seSignTimeout
	seSignTimeout = 300 * time.Millisecond
	t.Cleanup(func() { seSignTimeout = old })
	t.Setenv("SSHTRUST_FAKE_SE_SLEEP", "5000")
	start := time.Now()
	_, err = sg.Sign(nil, userAuthFor(t, sg))
	if err == nil || !strings.Contains(err.Error(), "quá thời gian") {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 4*time.Second {
		t.Fatal("helper was not killed at the timeout")
	}
}

func TestSecureEnclaveForget(t *testing.T) {
	ks, logf := newSEStore(t)
	ks.DeviceKey()
	ks.UserKey()
	if err := ks.Forget(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(readLog(t, logf), "delete --dir ") {
		t.Fatalf("helper delete not called:\n%s", readLog(t, logf))
	}
	for _, n := range []string{"device_se", "id_se"} {
		if _, err := os.Stat(filepath.Join(ks.Dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists", n)
		}
	}
	if err := ks.Forget(context.Background()); err != nil {
		t.Fatalf("Forget must be idempotent: %v", err)
	}
	// Helper missing: the opaque blobs are still removed, the problem is reported.
	t.Setenv(SEHelperEnv, filepath.Join(t.TempDir(), "nope"))
	ks2 := &SecureEnclaveKeyStore{Dir: t.TempDir()}
	blob := filepath.Join(ks2.Dir, "id_se")
	os.WriteFile(blob, []byte("x"), 0o600)
	if err := ks2.Forget(context.Background()); err == nil {
		t.Fatal("missing helper must be reported")
	}
	if _, err := os.Stat(blob); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("blob must be removed even without the helper")
	}
}

func TestSecureEnclaveNotOnOtherSystems(t *testing.T) {
	fakeSE(t)
	defer SetSEEligibleForTest(false)()
	if _, err := (&SecureEnclaveKeyStore{Dir: t.TempDir()}).DeviceKey(); err == nil || !strings.Contains(err.Error(), "macOS") {
		t.Fatalf("err = %v", err)
	}
}

func TestFindSEHelper(t *testing.T) {
	t.Setenv(SEHelperEnv, "relative/sshtrust-se")
	if _, err := FindSEHelper(); err == nil || !strings.Contains(err.Error(), "tuyệt đối") {
		t.Fatalf("relative path: %v", err)
	}
	dir := t.TempDir()
	t.Setenv(SEHelperEnv, filepath.Join(dir, "missing"))
	if _, err := FindSEHelper(); err == nil || !strings.Contains(err.Error(), "không tìm thấy") {
		t.Fatalf("missing: %v", err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	p := filepath.Join(dir, "sshtrust-se")
	os.WriteFile(p, []byte("#!/bin/sh\n"), 0o644)
	t.Setenv(SEHelperEnv, p)
	if _, err := FindSEHelper(); err == nil || !strings.Contains(err.Error(), "thực thi") {
		t.Fatalf("not executable: %v", err)
	}
	os.Chmod(p, 0o775)
	if _, err := FindSEHelper(); err == nil || !strings.Contains(err.Error(), "ghi") {
		t.Fatalf("group-writable: %v", err)
	}
	os.Chmod(p, 0o755)
	if got, err := FindSEHelper(); err != nil || got != p {
		t.Fatalf("ok case: %q %v", got, err)
	}
	// PATH is never consulted.
	t.Setenv(SEHelperEnv, "")
	t.Setenv("PATH", dir)
	if got, err := FindSEHelper(); err == nil {
		t.Fatalf("found %q through PATH", got)
	}
}

func TestChooseEnrollKeyStore(t *testing.T) {
	ctx := context.Background()
	var notes []string
	notify := func(m string) { notes = append(notes, m) }
	reset := func(eligible bool) {
		fakeSE(t)
		notes = nil
		t.Cleanup(SetSEEligibleForTest(eligible))
	}

	reset(true)
	ks, err := ChooseEnrollKeyStore(ctx, t.TempDir(), notify)
	if err != nil || ks.Protection() != "secure_enclave" || len(notes) != 0 {
		t.Fatalf("auto with helper: %v %v %v", ks, err, notes)
	}

	reset(true)
	t.Setenv("SSHTRUST_FAKE_SE_AVAILABLE", "0")
	ks, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify)
	if err != nil || ks.Protection() != "software" || len(notes) != 1 || !strings.Contains(notes[0], "khóa phần mềm") {
		t.Fatalf("unavailable: %v %v %v", ks, err, notes)
	}

	reset(true)
	t.Setenv(SEHelperEnv, filepath.Join(t.TempDir(), "absent"))
	ks, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify)
	if err != nil || ks.Protection() != "software" || len(notes) != 1 || !strings.Contains(notes[0], "sshtrust-se") {
		t.Fatalf("missing helper: %v %v %v", ks, err, notes)
	}

	reset(true)
	t.Setenv(KeyProtectionEnv, "software")
	ks, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify)
	if err != nil || ks.Protection() != "software" || len(notes) != 0 {
		t.Fatalf("forced software: %v %v %v", ks, err, notes)
	}
	if got := strings.Count(readLog(t, os.Getenv("SSHTRUST_FAKE_SE_LOG")), "available"); got != 0 {
		t.Fatalf("helper must not be run when software is forced (%d calls)", got)
	}

	reset(true)
	t.Setenv(KeyProtectionEnv, "secure_enclave")
	t.Setenv("SSHTRUST_FAKE_SE_AVAILABLE", "0")
	if _, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify); err == nil {
		t.Fatal("secure_enclave forced but unavailable must be an error, not a fallback")
	}

	reset(true)
	t.Setenv(KeyProtectionEnv, "tpm")
	if _, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify); err == nil {
		t.Fatal("invalid value must be rejected")
	}

	// Other systems: unchanged behaviour, silent software key.
	reset(false)
	ks, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify)
	if err != nil || ks.Protection() != "software" || len(notes) != 0 {
		t.Fatalf("non-mac: %v %v %v", ks, err, notes)
	}
	t.Setenv(KeyProtectionEnv, "secure_enclave")
	if _, err = ChooseEnrollKeyStore(ctx, t.TempDir(), notify); err == nil {
		t.Fatal("forcing Secure Enclave off macOS must fail")
	}
}

func TestKeyStoreFor(t *testing.T) {
	dir := t.TempDir()
	if ks := KeyStoreFor(dir, ""); ks.Protection() != "software" {
		t.Fatalf("old state without the field = %q", ks.Protection())
	}
	if ks := KeyStoreFor(dir, "software"); ks.Protection() != "software" {
		t.Fatal("software")
	}
	se := KeyStoreFor(dir, "secure_enclave")
	if _, ok := se.(*SecureEnclaveKeyStore); !ok || se.Protection() != "secure_enclave" {
		t.Fatalf("secure_enclave -> %T", se)
	}
	// Unknown types must fail loudly, never fall back to a software key.
	tpm := KeyStoreFor(dir, "tpm")
	if tpm.Protection() != "tpm" {
		t.Fatalf("Protection = %q", tpm.Protection())
	}
	if _, err := tpm.DeviceKey(); err == nil {
		t.Fatal("DeviceKey of an unsupported type must fail")
	}
	if _, _, err := tpm.UserKey(); err == nil {
		t.Fatal("UserKey of an unsupported type must fail")
	}
	if _, err := os.Stat(filepath.Join(dir, "device_ecdsa")); err == nil {
		t.Fatal("a software key was created behind the user's back")
	}
}

func TestSoftwareKeyStoreForget(t *testing.T) {
	ks := &SoftwareKeyStore{Dir: t.TempDir()}
	ks.DeviceKey()
	ks.UserKey()
	if err := ks.Forget(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"device_ecdsa", "id_ecdsa", "id_ecdsa.pub"} {
		if _, err := os.Stat(filepath.Join(ks.Dir, n)); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("%s still exists", n)
		}
	}
}
