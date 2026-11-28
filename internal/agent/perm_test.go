package agent

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"golang.org/x/oauth2"
)

func requirePOSIXModes(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("POSIX mode bits do not apply on Windows")
	}
}

func modeOf(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

// An existing token file with a loose mode is replaced with 0600 on save, and
// an existing loose mode is tightened on load.
func TestTokenFileModeIsFixedOnSaveAndLoad(t *testing.T) {
	requirePOSIXModes(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "token.json")
	if err := os.WriteFile(path, []byte("{}"), 0o644); err != nil {
		t.Fatal(err)
	}
	st := FileTokenStore{Dir: dir}
	if err := st.Save(&oauth2.Token{AccessToken: "a", RefreshToken: "r"}); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, path); m != 0o600 {
		t.Fatalf("after save: mode %v, want 0600", m)
	}
	if err := os.Chmod(path, 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Load(); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, path); m != 0o600 {
		t.Fatalf("after load: mode %v, want 0600", m)
	}
}

// A pre-existing state directory with other-readable mode is tightened to 0700.
func TestEnsurePrivateDirTightensExisting(t *testing.T) {
	requirePOSIXModes(t)
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, dir); m != 0o700 {
		t.Fatalf("mode %v, want 0700", m)
	}
	// Creation path.
	fresh := filepath.Join(t.TempDir(), "new")
	if err := EnsurePrivateDir(fresh); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, fresh); m != 0o700 {
		t.Fatalf("created mode %v, want 0700", m)
	}
}

// A private key left with a loose mode is tightened when it is loaded, and a
// key written over an existing file ends up 0600.
func TestSoftwareKeyModeIsPrivate(t *testing.T) {
	requirePOSIXModes(t)
	dir := t.TempDir()
	ks := &SoftwareKeyStore{Dir: dir}
	if _, _, err := ks.UserKey(); err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(dir, "id_ecdsa")
	if err := os.Chmod(keyPath, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := ks.UserKey(); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, keyPath); m != 0o600 {
		t.Fatalf("loaded key mode %v, want 0600", m)
	}
}

// Replacing a file atomically leaves no temp files behind and the final mode
// is the requested one even when the old file had another mode.
func TestWriteFileAtomicReplacesMode(t *testing.T) {
	requirePOSIXModes(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "secret")
	if err := os.WriteFile(path, []byte("old"), 0o666); err != nil {
		t.Fatal(err)
	}
	if err := WriteFileAtomic(path, []byte("new"), 0o600); err != nil {
		t.Fatal(err)
	}
	if m := modeOf(t, path); m != 0o600 {
		t.Fatalf("mode %v, want 0600", m)
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("temp files left behind: %v", entries)
	}
}
