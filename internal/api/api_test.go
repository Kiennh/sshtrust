package api_test

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// goldenPubLine is a fixed ECDSA P-256 device key (authorized_keys format).
// Fixed so the golden messages below stay byte-stable across runs.
const goldenPubLine = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBD6wA5+pcZHtkr+XdnlEyBYxMNyUdFJg8NdIPvouBPiIzn0XMWJfZT8UyAMvW/7mAxfeLXIMsB84esrup3zp2FU="

const goldenBlob = "AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBD6wA5+pcZHtkr+XdnlEyBYxMNyUdFJg8NdIPvouBPiIzn0XMWJfZT8UyAMvW/7mAxfeLXIMsB84esrup3zp2FU="

// otherPubLine is a second ECDSA P-256 key, used for wrong-key cases.
const otherPubLine = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEqQfVhXJAGII8X0zTdpue4n7WUtOTj1gHPLyDvfhR0jml1quegKOR9DYGw+fN25zaaShrmWR5JAJNaY3jbZcSM="

func parseKey(t testing.TB, line string) ssh.PublicKey {
	t.Helper()
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	return pub
}

func newECDSASigner(t *testing.T) ssh.Signer {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// --- Golden: định dạng -v1 phải khớp từng byte với mobile ---

func TestEnrollMessageGolden(t *testing.T) {
	pub := parseKey(t, goldenPubLine)
	got := string(api.EnrollMessage(1767225600, pub))
	want := "sshtrust-enroll-v1\n1767225600\n" + goldenBlob
	if got != want {
		t.Fatalf("EnrollMessage mismatch\n got: %q\nwant: %q", got, want)
	}
}

func TestSignMessageGolden(t *testing.T) {
	pub := parseKey(t, goldenPubLine)
	got := string(api.SignMessage(1767225600, "d-7f3a", pub))
	want := "sshtrust-sign-v1\n1767225600\nd-7f3a\n" + goldenBlob
	if got != want {
		t.Fatalf("SignMessage mismatch\n got: %q\nwant: %q", got, want)
	}
}

func TestMessagesHaveNoTrailingNewline(t *testing.T) {
	pub := parseKey(t, goldenPubLine)
	if strings.HasSuffix(string(api.EnrollMessage(1, pub)), "\n") {
		t.Error("EnrollMessage must not end with newline")
	}
	if strings.HasSuffix(string(api.SignMessage(1, "x", pub)), "\n") {
		t.Error("SignMessage must not end with newline")
	}
}

func TestMessagesDomainSeparated(t *testing.T) {
	// Chữ ký enroll không được dùng lại làm chữ ký sign (và ngược lại).
	pub := parseKey(t, goldenPubLine)
	e := string(api.EnrollMessage(1, pub))
	s := string(api.SignMessage(1, "d", pub))
	if !strings.HasPrefix(e, "sshtrust-enroll-v1\n") || !strings.HasPrefix(s, "sshtrust-sign-v1\n") {
		t.Fatalf("unexpected prefixes: %q / %q", e, s)
	}
	if e == s {
		t.Fatal("enroll and sign messages must differ")
	}
}

func TestMessageFieldsChangeOutput(t *testing.T) {
	pub := parseKey(t, goldenPubLine)
	other := parseKey(t, otherPubLine)
	base := string(api.SignMessage(100, "dev", pub))
	cases := map[string]string{
		"ts":       string(api.SignMessage(101, "dev", pub)),
		"deviceID": string(api.SignMessage(100, "dev2", pub)),
		"key":      string(api.SignMessage(100, "dev", other)),
	}
	for name, v := range cases {
		if v == base {
			t.Errorf("changing %s did not change SignMessage output", name)
		}
	}
	if string(api.EnrollMessage(100, pub)) == string(api.EnrollMessage(100, other)) {
		t.Error("changing key did not change EnrollMessage output")
	}
}

// --- Prove / VerifyProof ---

func TestProveVerifyRoundTrip(t *testing.T) {
	signer := newECDSASigner(t)
	now := time.Unix(1767225600, 0)
	msg := api.SignMessage(now.Unix(), "dev", signer.PublicKey())
	proof, err := api.Prove(signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyProof(signer.PublicKey(), msg, now.Unix(), proof, now); err != nil {
		t.Fatalf("valid proof rejected: %v", err)
	}
}

func TestVerifyProofClockSkewBoundary(t *testing.T) {
	signer := newECDSASigner(t)
	ts := int64(1767225600)
	msg := api.EnrollMessage(ts, signer.PublicKey())
	proof, err := api.Prove(signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	skew := api.MaxClockSkew
	ok := []struct {
		name string
		now  time.Time
	}{
		{"now == ts", time.Unix(ts, 0)},
		{"ts ahead by exactly MaxClockSkew", time.Unix(ts, 0).Add(-skew)},
		{"ts behind by exactly MaxClockSkew", time.Unix(ts, 0).Add(skew)},
	}
	for _, c := range ok {
		if err := api.VerifyProof(signer.PublicKey(), msg, ts, proof, c.now); err != nil {
			t.Errorf("%s: expected accept, got %v", c.name, err)
		}
	}
	bad := []struct {
		name string
		now  time.Time
	}{
		{"server ahead by 1s over skew", time.Unix(ts, 0).Add(skew + time.Second)},
		{"server behind by 1s over skew", time.Unix(ts, 0).Add(-skew - time.Second)},
		{"proof a day old", time.Unix(ts, 0).Add(24 * time.Hour)},
	}
	for _, c := range bad {
		if err := api.VerifyProof(signer.PublicKey(), msg, ts, proof, c.now); err == nil {
			t.Errorf("%s: expected reject", c.name)
		}
	}
}

func TestVerifyProofRejectsTamperedMessage(t *testing.T) {
	signer := newECDSASigner(t)
	ts := int64(1767225600)
	now := time.Unix(ts, 0)
	msg := api.SignMessage(ts, "dev-1", signer.PublicKey())
	proof, err := api.Prove(signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	// Đổi đúng 1 byte: mỗi vị trí phải làm chữ ký hỏng.
	for i := range msg {
		tampered := append([]byte(nil), msg...)
		tampered[i] ^= 0x01
		if err := api.VerifyProof(signer.PublicKey(), tampered, ts, proof, now); err == nil {
			t.Fatalf("1-byte flip at offset %d accepted", i)
		}
	}
}

func TestVerifyProofRejectsWrongKey(t *testing.T) {
	signer := newECDSASigner(t)
	ts := int64(1767225600)
	now := time.Unix(ts, 0)
	msg := api.EnrollMessage(ts, signer.PublicKey())
	proof, err := api.Prove(signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyProof(parseKey(t, otherPubLine), msg, ts, proof, now); err == nil {
		t.Fatal("proof accepted under a different device key")
	}
}

func TestVerifyProofRejectsSignatureForOtherMessage(t *testing.T) {
	signer := newECDSASigner(t)
	ts := int64(1767225600)
	now := time.Unix(ts, 0)
	signed := api.SignMessage(ts, "dev-1", signer.PublicKey())
	proof, err := api.Prove(signer, signed)
	if err != nil {
		t.Fatal(err)
	}
	// Replay proof của SignMessage sang EnrollMessage (domain khác).
	enroll := api.EnrollMessage(ts, signer.PublicKey())
	if err := api.VerifyProof(signer.PublicKey(), enroll, ts, proof, now); err == nil {
		t.Fatal("sign proof accepted for enroll message")
	}
}

func TestVerifyProofMalformedInputs(t *testing.T) {
	signer := newECDSASigner(t)
	ts := int64(1767225600)
	now := time.Unix(ts, 0)
	msg := api.EnrollMessage(ts, signer.PublicKey())
	valid, err := api.Prove(signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(valid)

	cases := map[string]string{
		"empty":           "",
		"not base64":      "!!!not-base64!!!",
		"base64 garbage":  base64.StdEncoding.EncodeToString([]byte("garbage")),
		"truncated":       base64.StdEncoding.EncodeToString(raw[:len(raw)-5]),
		"url-safe base64": base64.URLEncoding.EncodeToString(raw),
	}
	for name, proof := range cases {
		if err := api.VerifyProof(signer.PublicKey(), msg, ts, proof, now); err == nil {
			// URL-safe khác StdEncoding chỉ khi có ký tự +/ ; bỏ qua nếu trùng nhau.
			if proof == valid {
				continue
			}
			t.Errorf("%s: expected reject", name)
		}
	}
}

// Bug (đã xác nhận): ssh.Unmarshal trong VerifyProof bỏ qua byte thừa sau
// chữ ký (types.go:93), nên một chữ ký có thể có nhiều chuỗi proof khác nhau.
// Hệ quả: nếu sau này dedup/replay theo chuỗi proof thì có thể bị vượt.
// Đổi thành assert-reject khi đã sửa mã production.
func TestVerifyProofRejectsTrailingBytes(t *testing.T) {
	signer := newECDSASigner(t)
	ts := int64(1767225600)
	now := time.Unix(ts, 0)
	msg := api.EnrollMessage(ts, signer.PublicKey())
	valid, err := api.Prove(signer, msg)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.StdEncoding.DecodeString(valid)
	junk := base64.StdEncoding.EncodeToString(append(append([]byte(nil), raw...), 0x00))
	if err := api.VerifyProof(signer.PublicKey(), msg, ts, junk, now); err == nil {
		t.Fatal("proof with trailing bytes accepted")
	}
}

func TestVerifyProofRejectsSignatureFormatMismatch(t *testing.T) {
	// Khóa thống nhất là ECDSA P-256; chữ ký Ed25519 không được chấp nhận
	// với khóa ECDSA dù có đúng byte thông điệp.
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner := newECDSASigner(t)
	ts := int64(1767225600)
	msg := api.EnrollMessage(ts, ecSigner.PublicKey())
	proof, err := api.Prove(edSigner, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := api.VerifyProof(ecSigner.PublicKey(), msg, ts, proof, time.Unix(ts, 0)); err == nil {
		t.Fatal("ed25519 signature accepted by ECDSA key")
	}
}

// FuzzVerifyProof: đầu vào proof tùy ý không được panic.
func FuzzVerifyProof(f *testing.F) {
	pub := parseKey(f, goldenPubLine)
	ts := int64(1767225600)
	f.Add("")
	f.Add("!!!")
	f.Add(base64.StdEncoding.EncodeToString([]byte("garbage")))
	f.Add(base64.StdEncoding.EncodeToString(make([]byte, 64)))
	f.Fuzz(func(t *testing.T, proof string) {
		_ = api.VerifyProof(pub, api.EnrollMessage(ts, pub), ts, proof, time.Unix(ts, 0))
	})
}
