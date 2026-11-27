// Package sefake is a test double for the `sshtrust-se` helper protocol (see
// docs/keys.md, section 2.1). It keeps software ECDSA P-256 keys as 0600 files
// under --dir and signs for real, so tests can run the whole chain (helper
// client, in-process ssh-agent, ssh, sshd) without a Secure Enclave.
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
//	SSHTRUST_FAKE_SE_SLEEP=MS        sleep before answering `sign`
//	SSHTRUST_FAKE_SE_LOG=FILE        append one line per invocation
package sefake

import (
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
		fmt.Fprintln(stderr, "thiếu lệnh")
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
		fmt.Fprintln(stderr, "máy không có Secure Enclave")
		return 3
	case "other":
		fmt.Fprintln(stderr, "lỗi giả lập")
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
		fmt.Fprintln(stderr, "thiếu --dir")
		return 1
	}
	switch cmd {
	case "delete":
		for _, n := range []string{"device_se", "id_se"} {
			_ = os.Remove(filepath.Join(dir, n))
		}
		return 0
	case "pubkey", "sign":
		if role != "device" && role != "user" {
			fmt.Fprintln(stderr, "role không hợp lệ")
			return 1
		}
	default:
		fmt.Fprintln(stderr, "lệnh không hợp lệ")
		return 1
	}
	key, err := loadOrCreate(dir, role)
	if err != nil {
		fmt.Fprintln(stderr, "lỗi khóa:", err)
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
		fmt.Fprintln(stderr, "người dùng đã hủy xác thực")
		return 2
	}
	if ms, _ := strconv.Atoi(os.Getenv("SSHTRUST_FAKE_SE_SLEEP")); ms > 0 {
		time.Sleep(time.Duration(ms) * time.Millisecond)
	}
	msg, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
	if err != nil {
		fmt.Fprintln(stderr, "đọc stdin:", err)
		return 1
	}
	h := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		fmt.Fprintln(stderr, "ký lỗi:", err)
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
		fmt.Fprintln(stdout, "!!không phải base64!!")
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
			return nil, fmt.Errorf("blob hỏng")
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
