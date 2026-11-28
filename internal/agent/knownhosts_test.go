package agent

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func mustWriteFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func mustReadFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// caPubKey returns a real public key ("type base64") from ssh-keygen. The
// CA line is only parsed by OpenSSH, so these tests need a key it accepts.
func caPubKey(t *testing.T) string {
	t.Helper()
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen không có trên máy này")
	}
	dir := t.TempDir()
	if out, err := exec.Command(keygen, "-q", "-t", "ed25519", "-N", "", "-f", filepath.Join(dir, "ca")).CombinedOutput(); err != nil {
		t.Skipf("ssh-keygen không tạo được khóa thử: %v %s", err, out)
	}
	f := strings.Fields(mustReadFile(t, filepath.Join(dir, "ca.pub")))
	return f[0] + " " + f[1]
}

// R2-05: OpenSSH looks a host on another port up as "[host]:port", which the
// plain pattern does not match. The written line must cover both forms, and
// negations must exclude both. Verified with ssh-keygen -F (same matching as ssh).
func TestKnownHostsPatternMatchesPorts(t *testing.T) {
	want := "*.prod.evg.internal,[*.prod.evg.internal]:*,!bad.prod.evg.internal,![bad.prod.evg.internal]:*,10.0.0.5,[10.0.0.5]:*"
	if got := knownHostsPattern("*.prod.evg.internal,!bad.prod.evg.internal,10.0.0.5"); got != want {
		t.Fatalf("pattern = %q", got)
	}
	if got := knownHostsPattern(",,"); got != "" {
		t.Fatalf("empty elements kept: %q", got)
	}
	if runtime.GOOS == "windows" {
		t.Skip("ssh-keygen -F: test only on unix")
	}
	keygen, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen không có trên máy này")
	}
	dir := t.TempDir()
	if _, err := WriteKnownHosts(dir, "*.example.com,!bad.example.com", caPubKey(t)); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(dir, "known_hosts")
	for host, certified := range map[string]bool{
		"db1.example.com":        true,
		"[db1.example.com]:2222": true,
		"bad.example.com":        false,
		"[bad.example.com]:2222": false,
		"other.org":              false,
		"[other.org]:2222":       false,
	} {
		// ssh-keygen -F exits 1 when nothing matches; the output is what counts.
		out, _ := exec.Command(keygen, "-F", host, "-f", kh).Output()
		if got := strings.Contains(string(out), "@cert-authority"); got != certified {
			t.Errorf("%s: certified by the Host CA line = %v, want %v\n%s", host, got, certified, out)
		}
	}
}

// A known_hosts that is a symlink must never be written through or removed:
// the target is the user's own file.
func TestKnownHostsSymlinkNeverWrittenThrough(t *testing.T) {
	dir := t.TempDir()
	victim := filepath.Join(t.TempDir(), "victim")
	const own = "github.com ssh-ed25519 AAAAOWN\n"
	mustWriteFile(t, victim, own)
	link := filepath.Join(dir, "known_hosts")
	if err := os.Symlink(victim, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	if _, err := WriteKnownHosts(dir, "*.example.com", testHostCA); err == nil {
		t.Fatal("write through a symlink accepted")
	}
	if _, err := SyncKnownHosts(dir, "*.example.com", ""); err == nil {
		t.Fatal("sync of a symlink accepted")
	}
	if _, err := SyncKnownHosts(dir, "", ""); err == nil {
		t.Fatal("removal of a symlink accepted")
	}
	if got := mustReadFile(t, victim); got != own {
		t.Fatalf("target changed: %q", got)
	}
	if fi, err := os.Lstat(link); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("symlink replaced or removed: %v %v", fi, err)
	}
}

func TestKnownHostsDirectoryRefused(t *testing.T) {
	dir := t.TempDir()
	sub := filepath.Join(dir, "known_hosts")
	if err := os.Mkdir(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteKnownHosts(dir, "*.example.com", testHostCA); err == nil {
		t.Fatal("write over a directory accepted")
	}
	if _, err := SyncKnownHosts(dir, "", ""); err == nil {
		t.Fatal("removal of a directory accepted")
	}
	if fi, err := os.Stat(sub); err != nil || !fi.IsDir() {
		t.Fatalf("directory removed: %v", err)
	}
}

// SSHTRUST_HOME pointed at the user's ~/.ssh, or a symlink to it: known_hosts
// there is the user's own file and must not be replaced, removed or moved.
func TestKnownHostsNeverTouchesUserSSHDir(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sshDir := filepath.Join(home, ".ssh")
	if err := os.Mkdir(sshDir, 0o700); err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(sshDir, "known_hosts")
	const own = "github.com ssh-ed25519 AAAAOWN\n"
	mustWriteFile(t, kh, own)

	check := func(name string, dir string) {
		t.Helper()
		if _, err := WriteKnownHosts(dir, "*.example.com", testHostCA); err == nil {
			t.Errorf("%s: write accepted", name)
		}
		if _, err := SyncKnownHosts(dir, "*.example.com", ""); err == nil {
			t.Errorf("%s: sync of foreign content accepted", name)
		}
		if _, err := SyncKnownHosts(dir, "", ""); err == nil {
			t.Errorf("%s: removal accepted", name)
		}
	}
	check("state dir is ~/.ssh", sshDir)

	link := filepath.Join(home, "state")
	if err := os.Symlink(sshDir, link); err != nil {
		t.Skipf("symlink: %v", err)
	}
	check("state dir symlinks to ~/.ssh", link)

	if got := mustReadFile(t, kh); got != own {
		t.Fatalf("user known_hosts changed: %q", got)
	}
	if _, err := os.Stat(kh + ".bak"); err == nil {
		t.Fatal("user known_hosts moved aside")
	}
}

// A file that is not exactly sshtrust's single line is moved to known_hosts.bak
// (renamed, not deleted), whatever it contains: several lines, empty, or junk.
func TestSyncKnownHostsSetsForeignContentAside(t *testing.T) {
	cases := map[string]string{
		"two lines": "@cert-authority * " + testHostCA + "\n@cert-authority * " + testHostCA + "\n",
		"empty":     "",
		"garbage":   "hello\n",
	}
	for name, content := range cases {
		for _, pattern := range []string{"", "*.example.com"} {
			dir := t.TempDir()
			mustWriteFile(t, filepath.Join(dir, "known_hosts"), content)
			p, err := SyncKnownHosts(dir, pattern, "")
			if err != nil || p != "" {
				t.Errorf("%s/%q: path=%q err=%v", name, pattern, p, err)
			}
			if _, ok := readKnownHosts(t, dir); ok {
				t.Errorf("%s/%q: file still in place", name, pattern)
			}
			if got := mustReadFile(t, filepath.Join(dir, "known_hosts.bak")); got != content {
				t.Errorf("%s/%q: .bak = %q, want the original", name, pattern, got)
			}
		}
	}
}

// Replacing sshtrust's own file is atomic: no temp file is left behind, and the
// line is complete after every write.
func TestWriteKnownHostsAtomicNoLeftovers(t *testing.T) {
	dir := t.TempDir()
	for i := 0; i < 3; i++ {
		if _, err := WriteKnownHosts(dir, "*.example.com", testHostCA); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "known_hosts" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("dir contents: %v", names)
	}
	if got := mustReadFile(t, filepath.Join(dir, "known_hosts")); got != "@cert-authority *.example.com,[*.example.com]:* "+testHostCA+"\n" {
		t.Fatalf("known_hosts = %q", got)
	}
}
