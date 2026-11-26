package node

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func testPub(t *testing.T) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&k.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.MarshalAuthorizedKey(pub)
}

func be32(n int) []byte { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
func be64(n int) []byte { return binary.BigEndian.AppendUint64(nil, uint64(n)) }

// validKRL builds a minimal KRL with one (opaque) section.
func validKRL(withSection bool) []byte {
	var b []byte
	b = append(b, krlMagic...)
	b = append(b, be32(1)...)
	b = append(b, be64(1)...) // krl_version
	b = append(b, be64(0)...) // generated_date
	b = append(b, be64(0)...) // flags
	b = append(b, be32(0)...) // reserved
	b = append(b, be32(0)...) // comment
	if withSection {
		b = append(b, 1)
		b = append(b, be32(3)...)
		b = append(b, 'a', 'b', 'c')
	}
	return b
}

func TestValidateUserCA(t *testing.T) {
	good := testPub(t)
	if err := ValidateUserCA(good); err != nil {
		t.Fatalf("valid key rejected: %v", err)
	}
	if err := ValidateUserCA(append([]byte("# rotation\n"), append(good, good...)...)); err != nil {
		t.Fatalf("two keys with comment rejected: %v", err)
	}
	for name, in := range map[string][]byte{
		"empty":      nil,
		"whitespace": []byte("\n \n"),
		"comment":    []byte("# only a comment\n"),
		"html":       []byte("<html>502 Bad Gateway</html>"),
		"truncated":  good[:len(good)/2],
		"good+junk":  append(append([]byte{}, good...), []byte("garbage\n")...),
	} {
		if err := ValidateUserCA(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestValidateKRL(t *testing.T) {
	for name, in := range map[string][]byte{"header only": validKRL(false), "with section": validKRL(true)} {
		if err := ValidateKRL(in); err != nil {
			t.Errorf("%s rejected: %v", name, err)
		}
	}
	full := validKRL(true)
	bad := map[string][]byte{
		"empty":         nil,
		"bad magic":     []byte("not a krl at all, but long enough......"),
		"magic only":    krlMagic,
		"truncated hdr": full[:20],
		"truncated sec": full[:len(full)-1],
		"trailing byte": append(append([]byte{}, validKRL(false)...), 1),
		"wrong version": func() []byte { b := validKRL(false); b[len(krlMagic)+3] = 9; return b }(),
	}
	for name, in := range bad {
		if err := ValidateKRL(in); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

// A KRL produced by the real ssh-keygen must pass validation.
func TestValidateKRL_RealSSHKeygen(t *testing.T) {
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not installed")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ca.pub"), testPub(t), 0o600); err != nil {
		t.Fatal(err)
	}
	for name, spec := range map[string]string{"empty": "", "serials": "serial: 7\nserial: 9-12\n"} {
		specF, out := filepath.Join(dir, name+".spec"), filepath.Join(dir, name+".krl")
		if err := os.WriteFile(specF, []byte(spec), 0o600); err != nil {
			t.Fatal(err)
		}
		if b, err := exec.Command("ssh-keygen", "-q", "-k", "-f", out, "-s", filepath.Join(dir, "ca.pub"), specF).CombinedOutput(); err != nil {
			t.Fatalf("%s: ssh-keygen: %v: %s", name, err, b)
		}
		b, _ := os.ReadFile(out)
		if err := ValidateKRL(b); err != nil {
			t.Errorf("%s: real KRL rejected: %v", name, err)
		}
	}
}

func TestFetch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "hello") })
	mux.HandleFunc("/empty", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/500", func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "boom", 500) })
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) { w.Write(make([]byte, MaxBody+1)) })
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	c := &http.Client{Timeout: 200 * time.Millisecond}

	if b, err := Fetch(context.Background(), c, srv.URL+"/ok"); err != nil || string(b) != "hello" {
		t.Fatalf("ok: %q %v", b, err)
	}
	for _, p := range []string{"/empty", "/500", "/big", "/slow", "/missing"} {
		if _, err := Fetch(context.Background(), c, srv.URL+p); err == nil {
			t.Errorf("%s: expected error", p)
		}
	}
	srv.Close()
	if _, err := Fetch(context.Background(), c, srv.URL+"/ok"); err == nil {
		t.Error("closed server: expected error")
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "f")
	if ch, err := WriteFileAtomic(p, []byte("a"), 0o644); err != nil || !ch {
		t.Fatalf("create: %v %v", ch, err)
	}
	if ch, err := WriteFileAtomic(p, []byte("a"), 0o644); err != nil || ch {
		t.Fatalf("same content must not report change: %v %v", ch, err)
	}
	if ch, err := WriteFileAtomic(p, []byte("b"), 0o644); err != nil || !ch {
		t.Fatalf("update: %v %v", ch, err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm() != 0o644 {
		t.Errorf("mode = %v", st.Mode().Perm())
	}
	// Same content, wrong mode: mode is repaired but no change reported.
	os.Chmod(p, 0o600)
	if ch, err := WriteFileAtomic(p, []byte("b"), 0o644); err != nil || ch {
		t.Fatalf("chmod-only: %v %v", ch, err)
	}
	if st, _ := os.Stat(p); st.Mode().Perm() != 0o644 {
		t.Errorf("mode not repaired: %v", st.Mode().Perm())
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Errorf("leftover temp files: %v", ents)
	}
	// Unwritable directory: error, old file intact.
	if _, err := WriteFileAtomic(filepath.Join(dir, "no", "such", "f"), []byte("x"), 0o644); err == nil {
		t.Error("expected error for missing dir")
	}
}

type caFake struct {
	pub, krl         atomic.Value // []byte
	pubCode, krlCode atomic.Int32
	hits             atomic.Int32
}

func newCAFake(pub, krl []byte) *caFake {
	f := &caFake{}
	f.pub.Store(pub)
	f.krl.Store(krl)
	f.pubCode.Store(200)
	f.krlCode.Store(200)
	return f
}

func (f *caFake) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.hits.Add(1)
	var body []byte
	var code int32
	switch r.URL.Path {
	case "/v1/ca/user.pub":
		body, code = f.pub.Load().([]byte), f.pubCode.Load()
	case "/v1/krl":
		body, code = f.krl.Load().([]byte), f.krlCode.Load()
	default:
		http.NotFound(w, r)
		return
	}
	w.WriteHeader(int(code))
	w.Write(body)
}

func TestSyncer(t *testing.T) {
	pub1, pub2 := testPub(t), testPub(t)
	krl1, krl2 := validKRL(false), krlWith(2, 0, true) // newer krl_version (anti-rollback)
	fake := newCAFake(pub1, krl1)
	srv := httptest.NewServer(fake)
	defer srv.Close()

	dir := t.TempDir()
	caF, krlF := filepath.Join(dir, "ca.pub"), filepath.Join(dir, "krl")
	var changes []string
	s := NewSyncer(&http.Client{Timeout: time.Second}, slog.New(slog.NewTextHandler(io.Discard, nil)), srv.URL+"/", caF, krlF)
	s.OnChange = func(_ context.Context, tg Target) { changes = append(changes, tg.Name) }
	ctx := context.Background()
	read := func(p string) []byte { b, _ := os.ReadFile(p); return b }

	// Initial sync writes both files.
	if f := s.Run(ctx); f != 0 {
		t.Fatalf("failed = %d", f)
	}
	if !bytes.Equal(read(caF), pub1) || !bytes.Equal(read(krlF), krl1) || len(changes) != 2 {
		t.Fatalf("initial state wrong, changes=%v", changes)
	}

	// Unchanged content: no rewrite, no OnChange.
	changes = nil
	if f := s.Run(ctx); f != 0 || len(changes) != 0 {
		t.Fatalf("idempotent run: failed=%d changes=%v", f, changes)
	}

	// Bad responses never touch existing files.
	bad := []struct {
		name string
		set  func()
	}{
		{"500", func() { fake.pubCode.Store(500); fake.krlCode.Store(503) }},
		{"empty", func() {
			fake.pubCode.Store(200)
			fake.krlCode.Store(200)
			fake.pub.Store([]byte{})
			fake.krl.Store([]byte{})
		}},
		{"garbage", func() {
			fake.pub.Store([]byte("<html>oops</html>"))
			fake.krl.Store([]byte("not a krl at all, but long enough"))
		}},
		{"truncated krl", func() { fake.pub.Store(pub1); fake.krl.Store(krl2[:len(krl2)-2]) }},
	}
	for _, c := range bad {
		c.set()
		changes = nil
		f := s.Run(ctx)
		wantFail := 2
		if c.name == "truncated krl" {
			wantFail = 1 // user CA response is fine and identical
		}
		if f != wantFail {
			t.Errorf("%s: failed = %d, want %d", c.name, f, wantFail)
		}
		if !bytes.Equal(read(caF), pub1) || !bytes.Equal(read(krlF), krl1) || len(changes) != 0 {
			t.Fatalf("%s: existing state was modified (changes=%v)", c.name, changes)
		}
	}

	// Recovery: valid new content is applied and reported.
	fake.pub.Store(pub2)
	fake.krl.Store(krl2)
	if f := s.Run(ctx); f != 0 {
		t.Fatalf("recovery failed = %d", f)
	}
	if !bytes.Equal(read(caF), pub2) || !bytes.Equal(read(krlF), krl2) {
		t.Fatal("new content not applied")
	}

	// CA down entirely: state preserved.
	srv.Close()
	if f := s.Run(ctx); f != 2 {
		t.Fatalf("down: failed = %d", f)
	}
	if !bytes.Equal(read(caF), pub2) || !bytes.Equal(read(krlF), krl2) {
		t.Fatal("state lost while CA down")
	}
}
