package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// memAudit keeps the audit lines; failErr makes Write fail.
type memAudit struct {
	lines   [][]byte
	failErr error
}

func (m *memAudit) Write(line []byte) error {
	if m.failErr != nil {
		return m.failErr
	}
	m.lines = append(m.lines, append([]byte(nil), line...))
	return nil
}

func (m *memAudit) record(t *testing.T) map[string]any {
	t.Helper()
	if len(m.lines) != 1 {
		t.Fatalf("want exactly one audit line, got %d", len(m.lines))
	}
	if n := bytes.Count(m.lines[0], []byte("\n")); n != 1 {
		t.Fatalf("audit record must be one line, has %d newlines", n)
	}
	var out map[string]any
	if err := json.Unmarshal(m.lines[0], &out); err != nil {
		t.Fatalf("audit line is not JSON: %v: %s", err, m.lines[0])
	}
	return out
}

// execDirWith writes the given profiles into a fresh directory (not root owned: RequireRootOwner stays false in these tests).
func execDirWith(t *testing.T, ps ...ExecProfile) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := ApplyExecProfiles(dir, ps); err != nil {
		t.Fatal(err)
	}
	return dir
}

func echoProfile(name string, regex string) ExecProfile {
	return ExecProfile{Name: name, Version: 1, Argv: []string{"/bin/echo", "{msg}"}, MaxRuntime: 10,
		Params: map[string]ExecParam{"msg": {Regex: regex}}}
}

func TestRunExecRunsProfileWithoutShell(t *testing.T) {
	dir := execDirWith(t, echoProfile("echo-test", `^[A-Za-z0-9,]+$`))
	var out, errw bytes.Buffer
	audit := &memAudit{}
	t.Setenv("SSHTRUST_TEST_SECRET", "must-not-leak")
	rec, code, err := RunExec(context.Background(), ExecOptions{
		Ref: "echo-test@1", Original: "a,b", Store: ExecStore{Dir: dir}, Audit: audit,
		User: "deploy", Client: "192.0.2.7 51234", Stdout: &out, Stderr: &errw,
	})
	if err != nil || code != 0 || rec.Outcome != "ran" {
		t.Fatalf("run: rec=%+v code=%d err=%v stderr=%q", rec, code, err, errw.String())
	}
	// A comma stays one argv element: the output is exactly one argument.
	if out.String() != "a,b\n" {
		t.Fatalf("stdout %q", out.String())
	}
	line := audit.record(t)
	if line["event"] != ExecEvent || line["outcome"] != "ran" || line["profile"] != "echo-test" || line["user"] != "deploy" ||
		line["client"] != "192.0.2.7 51234" {
		t.Fatalf("audit fields: %v", line)
	}
	if argv, _ := line["argv"].([]any); len(argv) != 2 || argv[1] != "a,b" {
		t.Fatalf("audit argv: %v", line["argv"])
	}
	if line["exit_code"] != float64(0) {
		t.Fatalf("audit exit_code: %v", line["exit_code"])
	}
	if _, ok := line["duration_ms"]; !ok {
		t.Fatal("audit has no duration_ms")
	}
	// The child gets a fixed environment, not the variables of the session.
	for _, kv := range DefaultChildEnv() {
		if strings.Contains(kv, "SSHTRUST_TEST_SECRET") {
			t.Fatalf("secret in child env: %s", kv)
		}
	}
}

func TestRunExecRefusesWithoutRunning(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	p := ExecProfile{Name: "touch-it", Version: 1, Argv: []string{"/usr/bin/touch", "{f}"}, MaxRuntime: 5,
		Params: map[string]ExecParam{"f": {Regex: `^/[a-z/]+$`}}}
	dir := execDirWith(t, p)
	cases := map[string]struct{ ref, orig string }{
		"shell metachar":  {"touch-it@1", "/x;touch " + marker},
		"command subst":   {"touch-it@1", "$(touch " + marker + ")"},
		"unknown profile": {"nope@1", "/tmp/x"},
		"unknown version": {"touch-it@2", "/tmp/x"},
		"too many params": {"touch-it@1", "/tmp/x /tmp/y"},
		"too few params":  {"touch-it@1", ""},
		"value pattern":   {"touch-it@1", "tmp"},
		"option-like":     {"touch-it@1", "-rf"},
		"bad ref":         {"touch-it", "/tmp/x"},
		"bad ref suffix":  {"touch-it@1;id", "/tmp/x"},
		"double space":    {"touch-it@1", "/tmp//x  /y"},
	}
	for name, c := range cases {
		audit := &memAudit{}
		var out bytes.Buffer
		rec, code, err := RunExec(context.Background(), ExecOptions{Ref: c.ref, Original: c.orig, Store: ExecStore{Dir: dir},
			Audit: audit, Stdout: &out, Stderr: &out})
		if err != nil || code != 1 || rec.Outcome != "refused" || rec.Reason == "" {
			t.Errorf("%s: rec=%+v code=%d err=%v", name, rec, code, err)
		}
		if rec.ExitCode != nil {
			t.Errorf("%s: refused run must have no exit code", name)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s: the command ran", name)
		}
		if out.Len() != 0 {
			t.Errorf("%s: output %q", name, out.String())
		}
		if line := audit.record(t); line["outcome"] != "refused" {
			t.Errorf("%s: audit %v", name, line)
		}
	}
}

// The refusal reason never echoes what the client sent.
func TestRefusalReasonDoesNotEchoInput(t *testing.T) {
	dir := execDirWith(t, echoProfile("echo-test", `^[a-z]+$`))
	secret := "evil$(curl-x)"
	audit := &memAudit{}
	rec, _, _ := RunExec(context.Background(), ExecOptions{Ref: "echo-test@1", Original: secret, Store: ExecStore{Dir: dir}, Audit: audit})
	if strings.Contains(rec.Reason, "curl") || strings.Contains(string(audit.lines[0]), "curl") {
		t.Fatalf("refusal echoes input: %q", rec.Reason)
	}
}

func TestRunExecMaxRuntimeKillsGroup(t *testing.T) {
	p := ExecProfile{Name: "sleeper", Version: 1, Argv: []string{"/bin/sleep", "{secs}"}, MaxRuntime: 1,
		Params: map[string]ExecParam{"secs": {Regex: `^[0-9]+$`}}}
	dir := execDirWith(t, p)
	audit := &memAudit{}
	start := time.Now()
	rec, code, err := RunExec(context.Background(), ExecOptions{Ref: "sleeper@1", Original: "30", Store: ExecStore{Dir: dir}, Audit: audit})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	if rec.Outcome != "timeout" || code != 128+9 {
		t.Fatalf("rec=%+v code=%d", rec, code)
	}
	if elapsed > 15*time.Second {
		t.Fatalf("max_runtime 1s but the run took %v", elapsed)
	}
	if line := audit.record(t); line["outcome"] != "timeout" {
		t.Fatalf("audit %v", line)
	}
}

func TestRunExecPropagatesExitStatus(t *testing.T) {
	p := ExecProfile{Name: "fails", Version: 1, Argv: []string{"/usr/bin/false"}, MaxRuntime: 5}
	dir := execDirWith(t, p)
	audit := &memAudit{}
	rec, code, err := RunExec(context.Background(), ExecOptions{Ref: "fails@1", Store: ExecStore{Dir: dir}, Audit: audit})
	if err != nil || code != 1 || rec.Outcome != "ran" || rec.ExitCode == nil || *rec.ExitCode != 1 {
		t.Fatalf("rec=%+v code=%d err=%v", rec, code, err)
	}
}

// A missing argv binary is a failure to start, reported as such (not as a run).
func TestRunExecMissingBinary(t *testing.T) {
	p := ExecProfile{Name: "gone", Version: 1, Argv: []string{"/nonexistent/sshtrust-test-bin"}, MaxRuntime: 5}
	dir := execDirWith(t, p)
	audit := &memAudit{}
	rec, code, _ := RunExec(context.Background(), ExecOptions{Ref: "gone@1", Store: ExecStore{Dir: dir}, Audit: audit})
	if rec.Outcome != "failed" || code != 126 {
		t.Fatalf("rec=%+v code=%d", rec, code)
	}
}

// A failing audit line is reported, but the exit status of the run is still the child's.
func TestRunExecAuditWriteError(t *testing.T) {
	dir := execDirWith(t, echoProfile("echo-test", `^x$`))
	audit := &memAudit{failErr: errors.New("journald gone")}
	_, code, err := RunExec(context.Background(), ExecOptions{Ref: "echo-test@1", Original: "x", Store: ExecStore{Dir: dir}, Audit: audit, Stdout: &bytes.Buffer{}})
	if err == nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
}

func TestMissingExecDirIsNotFound(t *testing.T) {
	// A missing exec directory is "not found", never a silent pass.
	audit := &memAudit{}
	rec, code, _ := RunExec(context.Background(), ExecOptions{Ref: "x@1", Store: ExecStore{Dir: filepath.Join(t.TempDir(), "absent")}, Audit: audit})
	if code != 1 || rec.Outcome != "refused" || rec.Reason != ErrProfileNotFound.Error() {
		t.Fatalf("rec=%+v code=%d", rec, code)
	}
}
