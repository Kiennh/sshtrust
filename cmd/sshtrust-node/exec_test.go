package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/node"
)

// captureAudit keeps the lines; it stands in for journald.
type captureAudit struct{ lines []string }

func (c *captureAudit) Write(b []byte) error {
	c.lines = append(c.lines, string(b))
	return nil
}

// The audit sink must open before anything runs: a node that cannot log does not run commands.
func TestExecMainRefusesWhenAuditUnavailable(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	var stderr bytes.Buffer
	code := execMain([]string{"-exec-dir", t.TempDir(), "touch@1"}, func() (node.AuditSink, error) {
		return nil, errors.New("no /dev/log")
	}, strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.Contains(stderr.String(), "audit") {
		t.Fatalf("stderr %q", stderr.String())
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("ran without an audit log")
	}
}

func TestExecMainUsage(t *testing.T) {
	var stderr bytes.Buffer
	open := func() (node.AuditSink, error) { return &captureAudit{}, nil }
	for _, args := range [][]string{{}, {"a@1", "b@1"}, {"-bogus", "a@1"}} {
		if code := execMain(args, open, strings.NewReader(""), &bytes.Buffer{}, &stderr); code != 2 {
			t.Errorf("args %v: exit %d", args, code)
		}
	}
}

// A refused command exits 1 with a static reason on stderr and one audit line.
func TestExecMainRefusedCommand(t *testing.T) {
	dir := t.TempDir()
	audit := &captureAudit{}
	var stderr bytes.Buffer
	code := execMain([]string{"-exec-dir", dir, "deploy@1"}, func() (node.AuditSink, error) { return audit, nil },
		strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	if !strings.HasPrefix(stderr.String(), "sshtrust-node: ") {
		t.Fatalf("stderr %q", stderr.String())
	}
	if len(audit.lines) != 1 || !strings.Contains(audit.lines[0], `"outcome":"refused"`) {
		t.Fatalf("audit %q", audit.lines)
	}
}

func TestSSHClient(t *testing.T) {
	if got := sshClient("192.0.2.7 51234 10.0.0.5 22"); got != "192.0.2.7 51234" {
		t.Fatalf("got %q", got)
	}
	if sshClient("") != "" {
		t.Fatal("empty SSH_CONNECTION must give no client")
	}
}

// The tests pass -accounts "" so no real sshd -T runs on the test machine: the text is what is checked.
func TestCheckSSHDMain(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfg, []byte("PasswordAuthentication no\n"), 0o644)
	var out, errw bytes.Buffer
	if code := checkSSHDMain([]string{"-config", cfg, "-accounts", ""}, &out, &errw); code != 0 {
		t.Fatalf("clean: exit %d %s", code, errw.String())
	}
	os.WriteFile(cfg, []byte("Match User deploy\n  ForceCommand /bin/echo\n"), 0o644)
	out.Reset()
	if code := checkSSHDMain([]string{"-config", cfg, "-accounts", ""}, &out, &errw); code != 1 {
		t.Fatalf("with ForceCommand: exit %d", code)
	}
	if !strings.Contains(out.String(), "WARNING") || !strings.Contains(out.String(), "Match block") {
		t.Fatalf("output %q", out.String())
	}
	if code := checkSSHDMain([]string{"-config", filepath.Join(dir, "absent"), "-accounts", ""}, &out, &errw); code != 2 {
		t.Fatalf("unreadable: exit %d", code)
	}
}

func TestCheckSSHDMainFlagsLoginEnvironment(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	var out, errw bytes.Buffer
	os.WriteFile(cfg, []byte("AcceptEnv LANG LC_*\nPermitUserRC no\n"), 0o644)
	if code := checkSSHDMain([]string{"-config", cfg, "-accounts", ""}, &out, &errw); code != 0 {
		t.Fatalf("locale only and PermitUserRC no: exit %d %s", code, out.String())
	}
	os.WriteFile(cfg, []byte("AcceptEnv LANG TERM\nPermitUserRC yes\nPermitUserEnvironment yes\n"), 0o644)
	out.Reset()
	if code := checkSSHDMain([]string{"-config", cfg, "-accounts", ""}, &out, &errw); code != 1 {
		t.Fatalf("exit %d", code)
	}
	for _, want := range []string{"AcceptEnv LANG TERM", "PermitUserRC yes", "PermitUserEnvironment yes"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("output lacks %q: %s", want, out.String())
		}
	}
}

// SIGHUP to the node (the client's terminal went away) kills the command's process
// group and the end line is still written: start and interrupted, exit 128+9.
func TestExecMainSIGHUPEndsCommand(t *testing.T) {
	execRequireRoot = false
	t.Cleanup(func() { execRequireRoot = true })
	t.Setenv(node.OriginalCommandEnv, "30")
	dir := t.TempDir()
	p := node.ExecProfile{Name: "sleeper", Version: 1, Argv: []string{"/bin/sleep", "{secs}"}, MaxRuntime: 60,
		Params: map[string]node.ExecParam{"secs": {Regex: `^[0-9]+$`}}}
	if _, err := node.ApplyExecProfiles(dir, []node.ExecProfile{p}); err != nil {
		t.Fatal(err)
	}
	audit := &hangupAudit{}
	start := time.Now()
	var stderr bytes.Buffer
	code := execMain([]string{"-exec-dir", dir, "sleeper@1"}, func() (node.AuditSink, error) { return audit, nil },
		strings.NewReader(""), &bytes.Buffer{}, &stderr)
	if code != 128+9 {
		t.Fatalf("exit %d stderr %q", code, stderr.String())
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("SIGHUP did not end the command: %v", elapsed)
	}
	if len(audit.lines) != 2 || !strings.Contains(audit.lines[0], `"outcome":"start"`) ||
		!strings.Contains(audit.lines[1], `"outcome":"interrupted"`) {
		t.Fatalf("audit %q", audit.lines)
	}
}

// hangupAudit keeps the lines and sends the node SIGHUP once the start line is written.
type hangupAudit struct {
	lines []string
}

func (h *hangupAudit) Write(b []byte) error {
	h.lines = append(h.lines, string(b))
	if strings.Contains(string(b), `"outcome":"start"`) {
		if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
			return err
		}
	}
	return nil
}
