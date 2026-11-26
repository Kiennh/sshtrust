package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestParseCAURL(t *testing.T) {
	for _, c := range []struct {
		in       string
		insecure bool
		ok       bool
	}{
		{"https://ca.example.com", false, true},
		{"https://ca.example.com:8443/", false, true},
		{"http://ca:8443", false, false},
		{"http://ca:8443", true, true},
		{"https://ca.example.com", true, true},
		{"ftp://ca", true, false},
		{"", false, false},
		{"ca.example.com", false, false},
		{"https://", false, false},
		{"https://user:pw@ca.example.com", false, false},
	} {
		_, err := ParseCAURL(c.in, c.insecure)
		if (err == nil) != c.ok {
			t.Errorf("ParseCAURL(%q, %v) err=%v, want ok=%v", c.in, c.insecure, err, c.ok)
		}
	}
}

func TestHTTPClientRedirects(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "evil") }))
	defer other.Close()
	var self string
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("/same", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, self+"/ok", http.StatusFound) })
	mux.HandleFunc("/other-host", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, other.URL, http.StatusFound) })
	mux.HandleFunc("/loop", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, self+"/loop", http.StatusFound) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	self = srv.URL
	c := NewHTTPClient(time.Second)

	if b, err := Fetch(context.Background(), c, srv.URL+"/same"); err != nil || string(b) != "ok" {
		t.Fatalf("same-host redirect: %q %v", b, err)
	}
	if _, err := Fetch(context.Background(), c, srv.URL+"/other-host"); err == nil || !strings.Contains(err.Error(), "host") {
		t.Fatalf("cross-host redirect must be refused, err=%v", err)
	}
	if _, err := Fetch(context.Background(), c, srv.URL+"/loop"); err == nil {
		t.Fatal("redirect loop must fail")
	}

	// https -> http downgrade on the same host name.
	tls := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://"+r.Host+"/x", http.StatusFound)
	}))
	defer tls.Close()
	tc := tls.Client()
	tc.CheckRedirect = c.CheckRedirect
	if _, err := Fetch(context.Background(), tc, tls.URL); err == nil || !strings.Contains(err.Error(), "scheme") {
		t.Fatalf("https->http redirect must be refused, err=%v", err)
	}
}

func pubLine(t *testing.T) ([]byte, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(pub), ssh.FingerprintSHA256(pub)
}

func TestUserCAPin(t *testing.T) {
	a, fpA := pubLine(t)
	b, fpB := pubLine(t)

	v, err := UserCAPinValidator(fpA)
	if err != nil {
		t.Fatal(err)
	}
	if err := v(a); err != nil {
		t.Errorf("pinned key rejected: %v", err)
	}
	if err := v(append(append([]byte{}, b...), a...)); err != nil {
		t.Errorf("rotation file containing the pinned key rejected: %v", err)
	}
	if err := v(b); err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Errorf("foreign CA accepted: %v", err)
	}
	if err := v([]byte("garbage")); err == nil {
		t.Error("garbage accepted")
	}
	if _, err := UserCAPinValidator("SHA256:!!!"); err == nil {
		t.Error("bad fingerprint accepted")
	}
	if _, err := UserCAPinValidator("MD5:aa:bb"); err == nil {
		t.Error("non-SHA256 fingerprint accepted")
	}
	if _, err := UserCAPinValidator(fpB + "=="); err != nil {
		t.Errorf("padded base64 should be tolerated: %v", err)
	}
}

func TestSyncerPinKeepsOldFile(t *testing.T) {
	good, fpGood := pubLine(t)
	evil, _ := pubLine(t)
	fake := newCAFake(good, validKRL(false))
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := t.TempDir()
	caF, krlF := filepath.Join(dir, "ca.pub"), filepath.Join(dir, "krl")
	s := NewSyncer(NewHTTPClient(time.Second), slog.New(slog.NewTextHandler(io.Discard, nil)), srv.URL, caF, krlF)
	if err := s.PinUserCA("nonsense"); err == nil {
		t.Fatal("bad pin accepted")
	}
	if err := s.PinUserCA(fpGood); err != nil {
		t.Fatal(err)
	}
	if f := s.Run(context.Background()); f != 0 {
		t.Fatalf("failed=%d", f)
	}
	fake.pub.Store(evil)
	if f := s.Run(context.Background()); f != 1 {
		t.Fatalf("pin mismatch must fail the user-ca target, failed=%d", f)
	}
	if got, _ := os.ReadFile(caF); !bytes.Equal(got, good) {
		t.Fatal("old user CA file replaced despite pin mismatch")
	}
}

// krlWith builds a header-only KRL with explicit version/date and optional section.
func krlWith(version, date uint64, section bool) []byte {
	b := append([]byte{}, krlMagic...)
	b = append(b, be32(1)...)
	b = append(b, be64(int(version))...)
	b = append(b, be64(int(date))...)
	b = append(b, be64(0)...)
	b = append(b, be32(0)...)
	b = append(b, be32(0)...)
	if section {
		b = append(b, 1)
		b = append(b, be32(3)...)
		b = append(b, 'x', 'y', 'z')
	}
	return b
}

func TestParseKRLHeader(t *testing.T) {
	h, err := ParseKRL(krlWith(1700000000, 1700000001, true))
	if err != nil || h.Version != 1700000000 || h.GeneratedDate != 1700000001 {
		t.Fatalf("%+v %v", h, err)
	}
}

func TestKRLGuard(t *testing.T) {
	g := KRLGuard{StatePath: filepath.Join(t.TempDir(), "krl.state")}
	apply := func(b []byte) error {
		commit, err := g.Gate(b)
		if err != nil {
			return err
		}
		return commit()
	}
	must := func(name string, b []byte) {
		t.Helper()
		if err := apply(b); err != nil {
			t.Fatalf("%s: unexpected error: %v", name, err)
		}
	}
	reject := func(name string, b []byte) {
		t.Helper()
		if err := apply(b); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}

	must("first, legacy v0", krlWith(0, 0, false))
	must("legacy v0 again, different content", krlWith(0, 0, true)) // old CA, version never set
	must("v100 empty KRL, newer", krlWith(100, 1000, false))
	must("v100 identical = no-op", krlWith(100, 1000, false))
	reject("v100 different content", krlWith(100, 1000, true))
	reject("v99 rollback", krlWith(99, 2000, true))
	reject("v0 after seeing >0", krlWith(0, 0, false))
	reject("not a KRL", []byte("junk"))
	must("v101", krlWith(101, 1001, true))
	st, have, err := g.load()
	if err != nil || !have || st.Version != 101 || st.GeneratedDate != 1001 {
		t.Fatalf("state = %+v %v %v", st, have, err)
	}
	if fi, _ := os.Stat(g.StatePath); fi.Mode().Perm() != 0o600 {
		t.Errorf("state mode = %v", fi.Mode().Perm())
	}

	// A rejected KRL must not alter the state.
	reject("v50", krlWith(50, 1, false))
	if st2, _, _ := g.load(); st2 != st {
		t.Fatalf("state changed by rejected KRL: %+v", st2)
	}

	// Corrupt state: fail loudly (keep old KRL) rather than disable protection.
	os.WriteFile(g.StatePath, []byte("{not json"), 0o600)
	reject("corrupt state", krlWith(500, 1, false))
}

func TestSyncerKRLRollback(t *testing.T) {
	pub := testPub(t)
	v5, v6, v4 := krlWith(5, 50, true), krlWith(6, 60, false), krlWith(4, 40, true)
	fake := newCAFake(pub, v5)
	srv := httptest.NewServer(fake)
	defer srv.Close()
	dir := t.TempDir()
	caF, krlF := filepath.Join(dir, "ca.pub"), filepath.Join(dir, "krl")
	s := NewSyncer(NewHTTPClient(time.Second), slog.New(slog.NewTextHandler(io.Discard, nil)), srv.URL, caF, krlF)
	read := func() []byte { b, _ := os.ReadFile(krlF); return b }
	ctx := context.Background()

	if f := s.Run(ctx); f != 0 || !bytes.Equal(read(), v5) {
		t.Fatalf("initial: failed=%d", f)
	}
	fake.krl.Store(v4)
	if f := s.Run(ctx); f != 1 || !bytes.Equal(read(), v5) {
		t.Fatalf("rollback must be refused and keep v5: failed=%d", f)
	}
	fake.krl.Store(v6) // empty KRL but newer: legitimate
	if f := s.Run(ctx); f != 0 || !bytes.Equal(read(), v6) {
		t.Fatalf("newer empty KRL must apply: failed=%d", f)
	}
	if _, err := os.Stat(krlF + ".state"); err != nil {
		t.Fatalf("state file missing: %v", err)
	}
	// A fresh Syncer (restart) still remembers the version.
	s2 := NewSyncer(NewHTTPClient(time.Second), slog.New(slog.NewTextHandler(io.Discard, nil)), srv.URL, caF, krlF)
	fake.krl.Store(v5)
	if f := s2.Run(ctx); f != 1 || !bytes.Equal(read(), v6) {
		t.Fatalf("rollback after restart must be refused: failed=%d", f)
	}
}

// Real ssh-keygen KRLs with -z: version/date parsed, monotonic enforcement.
func TestKRLGuard_RealSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pub"), testPub(t), 0o600); err != nil {
		t.Fatal(err)
	}
	gen := func(name string, z uint64, spec string) []byte {
		t.Helper()
		specF, out := filepath.Join(dir, name+".spec"), filepath.Join(dir, name+".krl")
		os.WriteFile(specF, []byte(spec), 0o600)
		if b, err := exec.Command("ssh-keygen", "-q", "-k", "-z", fmt.Sprint(z), "-f", out, "-s", filepath.Join(dir, "ca.pub"), specF).CombinedOutput(); err != nil {
			t.Fatalf("ssh-keygen: %v: %s", err, b)
		}
		b, _ := os.ReadFile(out)
		return b
	}
	now := uint64(time.Now().Unix())
	old, cur, newer := gen("old", now-100, ""), gen("cur", now, "serial: 7\n"), gen("newer", now+60, "")

	h, err := ParseKRL(cur)
	if err != nil || h.Version != now {
		t.Fatalf("krl_version = %d (err %v), want %d", h.Version, err, now)
	}
	if h.GeneratedDate == 0 {
		t.Error("generated_date not parsed")
	}
	g := KRLGuard{StatePath: filepath.Join(dir, "state")}
	apply := func(b []byte) error {
		c, err := g.Gate(b)
		if err != nil {
			return err
		}
		return c()
	}
	if err := apply(cur); err != nil {
		t.Fatal(err)
	}
	if err := apply(old); err == nil {
		t.Error("older real KRL accepted")
	}
	if err := apply(cur); err != nil {
		t.Errorf("identical real KRL: %v", err)
	}
	if err := apply(newer); err != nil {
		t.Errorf("newer empty real KRL rejected: %v", err)
	}
	legacy := gen("legacy", 0, "serial: 9\n")
	if err := apply(legacy); err == nil {
		t.Error("version-0 KRL accepted after a version > 0")
	}
}
