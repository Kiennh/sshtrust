package node

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// OriginalCommandEnv is set by sshd for a forced command: what the client asked to run.
const OriginalCommandEnv = "SSH_ORIGINAL_COMMAND"

// ExecEvent is the "event" field of every audit line.
const ExecEvent = "sshtrust-node.exec"

const maxOriginalCommandLen = 4096

var (
	// ErrBadRef: argv[1] of `sshtrust-node exec` is not <profile>@<version>.
	ErrBadRef = errors.New("forced command must be <profile>@<version>")
	// ErrCommandSyntax: SSH_ORIGINAL_COMMAND has a character outside the allowed set, or spacing other than single spaces.
	ErrCommandSyntax = errors.New("original command has characters or spacing not allowed")
	// ErrCommandTooLong: SSH_ORIGINAL_COMMAND is longer than maxOriginalCommandLen.
	ErrCommandTooLong = errors.New("original command too long")
	// ErrTooManyParams: more tokens than the profile declares.
	ErrTooManyParams = errors.New("too many parameters for this profile")
	// ErrTooFewParams: fewer tokens than the profile declares.
	ErrTooFewParams = errors.New("too few parameters for this profile")
	// ErrParamValue: a value does not match its enum or regex (the name is appended).
	ErrParamValue = errors.New("parameter value not allowed")
	// ErrParamDash: a value starts with '-' (it could be read as an option).
	ErrParamDash = errors.New("parameter value starts with '-'")
)

var origTokenRe = regexp.MustCompile(`^[A-Za-z0-9._:/@=,+-]+$`)

var execRefRe = regexp.MustCompile(`^([a-z0-9][a-z0-9-]{0,40})@([1-9][0-9]{0,8})$`)

// ParseExecRef splits argv[1] of `sshtrust-node exec` into profile and version.
func ParseExecRef(ref string) (string, int, error) {
	m := execRefRe.FindStringSubmatch(ref)
	if m == nil {
		return "", 0, ErrBadRef
	}
	v, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, ErrBadRef
	}
	return m[1], v, nil
}

// SplitOriginalCommand splits SSH_ORIGINAL_COMMAND into parameter tokens. The
// tokens are separated by single spaces; an unset or empty command has none.
// Only [A-Za-z0-9._:/@=,+-] may appear in a token, so no shell metacharacter,
// quote, backslash, control or non-ASCII byte gets through. The line is never
// echoed back: the error names the rule, not the input.
func SplitOriginalCommand(s string) ([]string, error) {
	if s == "" {
		return nil, nil
	}
	if len(s) > maxOriginalCommandLen {
		return nil, ErrCommandTooLong
	}
	toks := strings.Split(s, " ")
	for _, t := range toks {
		if t == "" {
			return nil, ErrCommandSyntax
		}
		if !origTokenRe.MatchString(t) {
			return nil, ErrCommandSyntax
		}
		if len(t) > maxParamValueLen {
			return nil, ErrParamValue
		}
	}
	return toks, nil
}

// AuditSink receives one JSON line per exec (journald through syslog in the binary).
type AuditSink interface {
	Write(line []byte) error
}

// ExecRecord is the single audit line of an exec: the profile, the argv that
// ran, the exit status and the duration, to match sshd's "Accepted publickey ...
// ID wl-...@... (serial N)" line by time and by the client address and port.
type ExecRecord struct {
	Event      string   `json:"event"`
	Outcome    string   `json:"outcome"` // ran | timeout | refused | failed
	User       string   `json:"user,omitempty"`
	Client     string   `json:"client,omitempty"` // "ip port" from SSH_CONNECTION
	Profile    string   `json:"profile,omitempty"`
	Version    int      `json:"version,omitempty"`
	Argv       []string `json:"argv,omitempty"`
	ExitCode   *int     `json:"exit_code,omitempty"`
	DurationMS int64    `json:"duration_ms"`
	Reason     string   `json:"reason,omitempty"`
}

// ExecOptions is one forced command.
type ExecOptions struct {
	Ref      string // argv[1]: "<profile>@<version>"
	Original string // SSH_ORIGINAL_COMMAND
	Store    ExecStore
	Audit    AuditSink
	Env      []string // environment of the child; nil = DefaultChildEnv()
	User     string
	Client   string
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Now      func() time.Time // nil = time.Now
}

// DefaultChildEnv is the child's environment: a fixed PATH and only the few
// variables that tools expect. The client's environment is not passed on.
func DefaultChildEnv() []string {
	env := []string{"PATH=/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"}
	for _, k := range []string{"HOME", "USER", "LOGNAME", "LANG"} {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}

// RunExec checks the forced command and, if it passes, runs the argv of the
// profile with execve (never through a shell). It returns the audit record and
// the exit status the process should have. The error is non-nil only when the
// audit line could not be written; the run itself is then already over.
func RunExec(ctx context.Context, o ExecOptions) (ExecRecord, int, error) {
	now := o.Now
	if now == nil {
		now = time.Now
	}
	start := now()
	rec := ExecRecord{Event: ExecEvent, User: o.User, Client: o.Client}
	finish := func() error {
		rec.DurationMS = now().Sub(start).Milliseconds()
		b, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return o.Audit.Write(append(b, '\n'))
	}
	refuse := func(err error) (ExecRecord, int, error) {
		rec.Outcome = "refused"
		rec.Reason = err.Error()
		return rec, 1, finish()
	}

	name, ver, err := ParseExecRef(o.Ref)
	if err != nil {
		return refuse(err)
	}
	rec.Profile, rec.Version = name, ver
	cp, err := o.Store.Load(name, ver)
	if err != nil {
		return refuse(err)
	}
	tokens, err := SplitOriginalCommand(o.Original)
	if err != nil {
		return refuse(err)
	}
	argv, err := cp.Bind(tokens)
	if err != nil {
		return refuse(err)
	}
	rec.Argv = argv

	env := o.Env
	if env == nil {
		env = DefaultChildEnv()
	}
	runCtx, cancel := context.WithTimeout(ctx, time.Duration(cp.Profile.MaxRuntime)*time.Second)
	defer cancel()
	code, timedOut, err := runChild(runCtx, argv, env, o.Stdin, o.Stdout, o.Stderr)
	if err != nil {
		rec.Outcome = "failed"
		rec.Reason = "could not start the profile argv"
		return rec, 126, finish()
	}
	rec.Outcome = "ran"
	if timedOut {
		rec.Outcome = "timeout"
		rec.Reason = "max_runtime_seconds exceeded; process group killed"
	}
	rec.ExitCode = &code
	return rec, code, finish()
}
