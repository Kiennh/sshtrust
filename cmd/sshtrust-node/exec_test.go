package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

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

func TestCheckSSHDMain(t *testing.T) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "sshd_config")
	os.WriteFile(cfg, []byte("PasswordAuthentication no\n"), 0o644)
	var out, errw bytes.Buffer
	if code := checkSSHDMain([]string{"-config", cfg}, &out, &errw); code != 0 {
		t.Fatalf("clean: exit %d %s", code, errw.String())
	}
	os.WriteFile(cfg, []byte("Match User deploy\n  ForceCommand /bin/echo\n"), 0o644)
	out.Reset()
	if code := checkSSHDMain([]string{"-config", cfg}, &out, &errw); code != 1 {
		t.Fatalf("with ForceCommand: exit %d", code)
	}
	if !strings.Contains(out.String(), "WARNING") || !strings.Contains(out.String(), "Match block") {
		t.Fatalf("output %q", out.String())
	}
	if code := checkSSHDMain([]string{"-config", filepath.Join(dir, "absent")}, &out, &errw); code != 2 {
		t.Fatalf("unreadable: exit %d", code)
	}
}
