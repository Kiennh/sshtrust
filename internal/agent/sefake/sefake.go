// Package sefake is a test double for the `sshtrust-se` helper protocol (see
// docs/vi/dev/keys.md, section 2.1). It keeps software ECDSA P-256 keys as 0600 files
// under --dir and signs for real, so tests can run the whole chain (helper
// client, in-process ssh-agent, ssh, sshd) without a Secure Enclave.
//
// It follows the current helper convention: ONE key (blob device_se) serves
// both roles, `pubkey` prints the same key for device and user, and `sign`
// checks the message domain per role: device = proof-of-possession messages
// (sshtrust-enroll-v1 / sshtrust-sign-v1), user = ssh userauth requests for a
// user certificate of that same key. Anything else exits 1.
//
// It is only imported from tests: a test binary calls Run from TestMain when
// SSHTRUST_FAKE_SE=1 and is then pointed at via SSHTRUST_SE_HELPER.
//
// Behaviour switches (environment):
//
//	SSHTRUST_FAKE_SE_AVAILABLE=0     `available` exits 1
//	SSHTRUST_FAKE_SE_FAIL=cancel     `sign` exits 2 (user cancelled)
//	SSHTRUST_FAKE_SE_FAIL=nosupport  every key command exits 3
//	SSHTRUST_FAKE_SE_FAIL=other      every key command exits 1
//	SSHTRUST_FAKE_SE_BAD=short|b64|sig|key  corrupt the answer of sign/pubkey
//	SSHTRUST_FAKE_SE_LEGACY=1        behave like an old helper: role user has its own key (id_se)
//	SSHTRUST_FAKE_SE_SLEEP=MS        sleep before answering `sign`
//	SSHTRUST_FAKE_SE_LOG=FILE        append one line per invocation
package sefake

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// Run executes one helper invocation and returns its exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "missing command")
		return 1
	}
	logCall(args)
	cmd := args[0]
	if cmd == "available" {
		if os.Getenv("SSHTRUST_FAKE_SE_AVAILABLE") == "0" {
			return 1
		}
		return 0
	}
	switch os.Getenv("SSHTRUST_FAKE_SE_FAIL") {
	case "nosupport":
		fmt.Fprintln(stderr, "this machine has no Secure Enclave")
		return 3
	case "other":
		fmt.Fprintln(stderr, "simulated error")
		return 1
	}
	dir, role := "", ""
	for i := 1; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--dir":
			dir = args[i+1]
		case "--role":
			role = args[i+1]
		}
	}
	if dir == "" {
		fmt.Fprintln(stderr, "missing --dir")
		return 1
	}
	switch cmd {
	case "delete":
		for _, n := range []string{"device_se", "id_se"} { // id_se: left by old versions
			_ = os.Remove(filepath.Join(dir, n))
		}
		return 0
	case "pubkey", "sign":
		if role != "device" && role != "user" {
			fmt.Fprintln(stderr, "invalid role")
			return 1
		}
	default:
		fmt.Fprintln(stderr, "invalid command")
		return 1
	}
	keyRole := "device"
	if role == "user" && os.Getenv("SSHTRUST_FAKE_SE_LEGACY") == "1" {
		keyRole = "user"
	}
	key, err := loadOrCreate(dir, keyRole)
	if err != nil {
		fmt.Fprintln(stderr, "key error:", err)
		return 1
	}
	if cmd == "pubkey" {
		pub, _ := ssh.NewPublicKey(&key.PublicKey)
		if os.Getenv("SSHTRUST_FAKE_SE_BAD") == "key" {
			other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			pub, _ = ssh.NewPublicKey(&other.PublicKey)
		}
		stdout.Write(ssh.MarshalAuthorizedKey(pub))
		return 0
	}
	if os.Getenv("SSHTRUST_FAKE_SE_FAIL") == "cancel" {
		fmt.Fprintln(stderr, "user cancelled authentication")
		return 2
	}
	if ms, _ := strconv.Atoi(os.Getenv("SSHTRUST_FAKE_SE_SLEEP")); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	msg, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
	if err != nil {
		fmt.Fprintln(stderr, "reading stdin:", err)
		return 1
	}
	if why := checkDomain(role, msg, &key.PublicKey); why != "" {
		fmt.Fprintln(stderr, why)
		return 1
	}
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		fmt.Fprintln(stderr, "sign error:", err)
		return 1
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	switch os.Getenv("SSHTRUST_FAKE_SE_BAD") {
	case "short":
		raw = raw[:63]
	case "sig":
		raw[10] ^= 0xff
	case "b64":
		fmt.Fprintln(stdout, "!!not base64!!")
		return 0
	}
	fmt.Fprintln(stdout, base64.StdEncoding.EncodeToString(raw))
	return 0
}

func logCall(args []string) {
	p := os.Getenv("SSHTRUST_FAKE_SE_LOG")
	if p == "" {
		return
	}
	f, err := os.OpenFile(p, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, strings.Join(args, " "))
}

func loadOrCreate(dir, role string) (*ecdsa.PrivateKey, error) {
	name := map[string]string{"device": "device_se", "user": "id_se"}[role]
	path := filepath.Join(dir, name)
	if b, err := os.ReadFile(path); err == nil {
		blk, _ := pem.Decode(b)
		if blk == nil {
			return nil, fmt.Errorf("corrupt blob")
		}
		return x509.ParseECPrivateKey(blk.Bytes)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(k)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "FAKE SE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return k, nil
}

// checkDomain returns "" when role may sign msg, else the refusal message.
func checkDomain(role string, msg []byte, pub *ecdsa.PublicKey) string {
	if role == "device" {
		if bytes.HasPrefix(msg, []byte("sshtrust-enroll-v1\n")) || bytes.HasPrefix(msg, []byte("sshtrust-sign-v1\n")) {
			return ""
		}
		return "The message is not an EnrollMessage/SignMessage of SSHTrust, so the device key refuses to sign."
	}
	const refuse = "The message is not an SSH authentication request for an ecdsa-sha2-nistp256 certificate, so the user key refuses to sign."
	blob, ok := userAuthCertBlob(msg)
	if !ok {
		return refuse
	}
	pk, err := ssh.ParsePublicKey(blob)
	if err != nil {
		return refuse
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert || cert.Type() != ssh.CertAlgoECDSA256v01 {
		return refuse
	}
	mine, _ := ssh.NewPublicKey(pub)
	if !bytes.Equal(cert.Key.Marshal(), mine.Marshal()) {
		return "The certificate in the request does not belong to this device's user key, so nothing is signed."
	}
	return ""
}

func readString(b []byte) (s, rest []byte, ok bool) {
	if len(b) < 4 {
		return nil, nil, false
	}
	n := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	if uint64(n) > uint64(len(b)-4) {
		return nil, nil, false
	}
	return b[4 : 4+n], b[4+n:], true
}

// userAuthCertBlob extracts the public key blob from an ssh userauth request
// (method publickey or publickey-hostbound-v00@openssh.com) whose algorithm is
// the ecdsa certificate type.
func userAuthCertBlob(m []byte) ([]byte, bool) {
	_, rest, ok := readString(m) // session id
	if !ok || len(rest) < 1 || rest[0] != 50 {
		return nil, false
	}
	rest = rest[1:]
	var method []byte
	for i := 0; i < 3; i++ { // user, service, method
		var s []byte
		if s, rest, ok = readString(rest); !ok {
			return nil, false
		}
		if i == 2 {
			method = s
		}
	}
	if string(method) != "publickey" && string(method) != "publickey-hostbound-v00@openssh.com" {
		return nil, false
	}
	if len(rest) < 1 || rest[0] != 1 {
		return nil, false
	}
	var alg, blob []byte
	if alg, rest, ok = readString(rest[1:]); !ok || string(alg) != ssh.CertAlgoECDSA256v01 {
		return nil, false
	}
	if blob, _, ok = readString(rest); !ok {
		return nil, false
	}
	return blob, true
}
