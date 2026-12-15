package node

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// memAudit keeps the audit lines. Writes with index >= failFrom fail with failErr
// (failFrom 0: every write fails). hook runs before each write is kept.
type memAudit struct {
	lines    [][]byte
	failErr  error
	failFrom int
	hook     func(line []byte)
}

func (m *memAudit) Write(line []byte) error {
	if m.hook != nil {
		m.hook(line)
	}
	if m.failErr != nil && len(m.lines) >= m.failFrom {
		return m.failErr
	}
	m.lines = append(m.lines, append([]byte(nil), line...))
	return nil
}

// all decodes every audit line, checking that each is one JSON line.
func (m *memAudit) all(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range m.lines {
		if n := bytes.Count(l, []byte("\n")); n != 1 {
			t.Fatalf("audit record must be one line, has %d newlines", n)
		}
		var rec map[string]any
		if err := json.Unmarshal(l, &rec); err != nil {
			t.Fatalf("audit line is not JSON: %v: %s", err, l)
		}
		out = append(out, rec)
	}
	return out
}

// record returns the only audit line (a refusal writes one and nothing else).
func (m *memAudit) record(t *testing.T) map[string]any {
	t.Helper()
	if len(m.lines) != 1 {
		t.Fatalf("want exactly one audit line, got %d", len(m.lines))
	}
	return m.all(t)[0]
}

// runRecords returns the start and the end line of a run: exactly two lines.
func (m *memAudit) runRecords(t *testing.T) (map[string]any, map[string]any) {
	t.Helper()
	recs := m.all(t)
	if len(recs) != 2 {
		t.Fatalf("a run writes a start and an end line, got %d lines", len(recs))
	}
	return recs[0], recs[1]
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
	startLine, line := audit.runRecords(t)
	if startLine["outcome"] != "start" || startLine["argv"] == nil {
		t.Fatalf("start line: %v", startLine)
	}
	if _, ok := startLine["duration_ms"]; ok {
		t.Fatal("start line must not carry a duration")
	}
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
	if _, end := audit.runRecords(t); end["outcome"] != "timeout" {
		t.Fatalf("audit %v", end)
	}
}

func TestRunExecPropagatesExitStatus(t *testing.T) {
	p := ExecProfile{Name: "fails", Version: 1, Argv: []string{systemBin(falseBin)}, MaxRuntime: 5}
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

// touchProfile runs `touch <marker>` with no client parameters.
func touchProfile(marker string) ExecProfile {
	return ExecProfile{Name: "touch-it", Version: 1, Argv: []string{systemBin(touchBin), marker}, MaxRuntime: 5}
}

// systemBin returns the absolute path of a standard tool: /usr/bin on most
// systems, /bin on Alpine and older ones. The profile argv must be absolute.
func systemBin(name string) string {
	for _, dir := range []string{"/usr/bin", "/bin"} {
		if _, err := os.Stat(dir + "/" + name); err == nil {
			return dir + "/" + name
		}
	}
	return "/usr/bin/" + name
}

const touchBin, falseBin = "touch", "false"

// A failing start line means nothing runs: no marker, exit 1, the error returned.
func TestRunExecStartWriteErrorRunsNothing(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	dir := execDirWith(t, touchProfile(marker))
	audit := &memAudit{failErr: errors.New("journald gone")}
	rec, code, err := RunExec(context.Background(), ExecOptions{Ref: "touch-it@1", Store: ExecStore{Dir: dir}, Audit: audit, Stdout: &bytes.Buffer{}})
	if err == nil || code != 1 || rec.Outcome != "refused" {
		t.Fatalf("rec=%+v code=%d err=%v", rec, code, err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the command ran although the start line was not written")
	}
}

// The start line is written before the child exists: at that moment the marker is absent.
func TestRunExecStartLineBeforeExecve(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	dir := execDirWith(t, touchProfile(marker))
	sawStart := false
	audit := &memAudit{hook: func(line []byte) {
		if bytes.Contains(line, []byte(`"outcome":"start"`)) {
			sawStart = true
			if _, err := os.Stat(marker); err == nil {
				t.Error("marker exists when the start line is written")
			}
		}
	}}
	_, code, err := RunExec(context.Background(), ExecOptions{Ref: "touch-it@1", Store: ExecStore{Dir: dir}, Audit: audit, Stdout: &bytes.Buffer{}})
	if err != nil || code != 0 || !sawStart {
		t.Fatalf("code=%d err=%v sawStart=%v", code, err, sawStart)
	}
	if _, err := os.Stat(marker); err != nil {
		t.Fatal("the command did not run")
	}
}

// A failing end line does not change the child's status; the error is reported.
func TestRunExecEndWriteErrorKeepsChildStatus(t *testing.T) {
	dir := execDirWith(t, echoProfile("echo-test", `^x$`))
	audit := &memAudit{failErr: errors.New("journald gone"), failFrom: 1}
	_, code, err := RunExec(context.Background(), ExecOptions{Ref: "echo-test@1", Original: "x", Store: ExecStore{Dir: dir}, Audit: audit, Stdout: &bytes.Buffer{}})
	if err == nil || code != 0 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if len(audit.lines) != 1 {
		t.Fatalf("want only the start line kept, got %d", len(audit.lines))
	}
}

// A signal to the node (SIGHUP when the client's terminal goes away) cancels the
// run: the process group is killed and the end line says "interrupted".
func TestRunExecInterruptedKillsGroupAndWritesEnd(t *testing.T) {
	p := ExecProfile{Name: "sleeper", Version: 1, Argv: []string{"/bin/sleep", "{secs}"}, MaxRuntime: 60,
		Params: map[string]ExecParam{"secs": {Regex: `^[0-9]+$`}}}
	dir := execDirWith(t, p)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	audit := &memAudit{hook: func(line []byte) {
		if bytes.Contains(line, []byte(`"outcome":"start"`)) {
			// What the signal handler in sshtrust-node does, a moment after the child starts.
			time.AfterFunc(300*time.Millisecond, cancel)
		}
	}}
	start := time.Now()
	_, code, err := RunExec(ctx, ExecOptions{Ref: "sleeper@1", Original: "30", Store: ExecStore{Dir: dir}, Audit: audit})
	if err != nil || code != 128+9 {
		t.Fatalf("code=%d err=%v", code, err)
	}
	if elapsed := time.Since(start); elapsed > 15*time.Second {
		t.Fatalf("interrupted run took %v", elapsed)
	}
	if _, end := audit.runRecords(t); end["outcome"] != "interrupted" {
		t.Fatalf("end line %v", end)
	}
}

// A terminal is only for profiles that declare pty; otherwise the command is refused before anything runs.
func TestRunExecTerminalNeedsPTYProfile(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "ran")
	dir := execDirWith(t, touchProfile(marker))
	old := sessionTTYOf
	sessionTTYOf = func(io.Reader) (int, bool) { return 0, true }
	t.Cleanup(func() { sessionTTYOf = old })
	audit := &memAudit{}
	rec, code, err := RunExec(context.Background(), ExecOptions{Ref: "touch-it@1", Store: ExecStore{Dir: dir}, Audit: audit})
	if err != nil || code != 1 || rec.Outcome != "refused" || rec.Reason != ErrTTYNotAllowed.Error() {
		t.Fatalf("rec=%+v code=%d err=%v", rec, code, err)
	}
	if line := audit.record(t); line["outcome"] != "refused" {
		t.Fatalf("audit %v", line)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("the command ran in a terminal without pty")
	}
}

func TestSafeLocale(t *testing.T) {
	for _, ok := range []string{"C", "POSIX", "en_US", "en_US.UTF-8", "C.UTF-8", "fr_FR.utf8"} {
		if !safeLocale(ok) {
			t.Errorf("%q should pass", ok)
		}
	}
	for _, bad := range []string{"", "en_US;id", "$(id)", "en US", "en_US\nX=1", "/etc/passwd", "=x", "en_US.UTF-8@x",
		strings.Repeat("a", maxLocaleLen+1)} {
		if safeLocale(bad) {
			t.Errorf("%q should be refused", bad)
		}
	}
}

// LANG from the client reaches the child only when it is a locale name.
func TestDefaultChildEnvLANG(t *testing.T) {
	t.Setenv("LANG", "en_US.UTF-8")
	if !hasEnv(DefaultChildEnv(), "LANG=en_US.UTF-8") {
		t.Fatal("a locale name must be passed on")
	}
	t.Setenv("LANG", "en_US;touch /tmp/x")
	for _, kv := range DefaultChildEnv() {
		if strings.HasPrefix(kv, "LANG=") {
			t.Fatalf("unsafe LANG passed on: %q", kv)
		}
	}
}

func hasEnv(env []string, kv string) bool {
	for _, e := range env {
		if e == kv {
			return true
		}
	}
	return false
}

func TestMissingExecDirIsNotFound(t *testing.T) {
	// A missing exec directory is "not found", never a silent pass.
	audit := &memAudit{}
	rec, code, _ := RunExec(context.Background(), ExecOptions{Ref: "x@1", Store: ExecStore{Dir: filepath.Join(t.TempDir(), "absent")}, Audit: audit})
	if code != 1 || rec.Outcome != "refused" || rec.Reason != ErrProfileNotFound.Error() {
		t.Fatalf("rec=%+v code=%d", rec, code)
	}
}
