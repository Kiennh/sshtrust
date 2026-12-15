package node

import (
	"os"
	"path/filepath"
	"testing"
)

func writeCfg(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestFindForceCommandCleanConfig(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "# ForceCommand in a comment is not a directive\nPasswordAuthentication no\nMatch User alice\n  X11Forwarding no\n")
	got, err := FindForceCommand(main)
	if err != nil || len(got) != 0 {
		t.Fatalf("clean config: %v %v", got, err)
	}
}

// The Match block is the case that matters: a ForceCommand there overrides the
// certificate's force-command for those accounts, and a drop-in is where Debian puts it.
func TestFindForceCommandFollowsIncludes(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "Include sub/*.conf\nForceCommand /usr/bin/global\n")
	writeCfg(t, filepath.Join(dir, "sub", "a.conf"), "Match Group ops\n\tForceCommand=/bin/echo hi\n")
	got, err := FindForceCommand(main)
	if err != nil {
		t.Fatal(err)
	}
	// Findings follow the reading order: the Include line comes before the global ForceCommand.
	if len(got) != 2 {
		t.Fatalf("want 2 findings (Match in include + global), got %+v", got)
	}
	if !got[0].InMatch || filepath.Base(got[0].File) != "a.conf" || got[0].Line != 2 {
		t.Errorf("match finding: %+v", got[0])
	}
	if got[1].InMatch || got[1].Line != 2 || filepath.Base(got[1].File) != "sshd_config" {
		t.Errorf("global finding: %+v", got[1])
	}
}

func TestFindForceCommandSelfIncludeTerminates(t *testing.T) {
	dir := t.TempDir()
	main := filepath.Join(dir, "sshd_config")
	writeCfg(t, main, "Include sshd_config\n")
	if got, err := FindForceCommand(main); err != nil || len(got) != 0 {
		t.Fatalf("self include: %v %v", got, err)
	}
}

func TestFindForceCommandMissingFileIsError(t *testing.T) {
	if _, err := FindForceCommand(filepath.Join(t.TempDir(), "absent")); err == nil {
		t.Fatal("a missing configuration must not read as clean")
	}
}
