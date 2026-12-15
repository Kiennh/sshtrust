package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"log/syslog"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/evgcorp/sshtrust/internal/node"
)

// execUsage is printed on a malformed `sshtrust-node exec` (stderr goes to the client).
const execUsage = "usage: sshtrust-node exec [-exec-dir DIR] <profile>@<version>"

// syslogAudit writes exec audit lines to syslog, which journald stores (tag
// sshtrust-node, priority auth.info). Opening it is the check that the audit
// trail exists: when it fails nothing runs.
type syslogAudit struct{ w *syslog.Writer }

func (s syslogAudit) Write(line []byte) error {
	return s.w.Info(strings.TrimRight(string(line), "\n"))
}

// openSyslogAudit connects to /dev/log.
func openSyslogAudit() (node.AuditSink, error) {
	w, err := syslog.New(syslog.LOG_AUTH|syslog.LOG_INFO, "sshtrust-node")
	if err != nil {
		return nil, err
	}
	return syslogAudit{w: w}, nil
}

// execMain is `sshtrust-node exec`, the forced command of workload certificates
// (force-command "sshtrust-node exec <profile>@<version>"). It returns the exit
// status of the process it ran, or 1 when the command was refused.
func execMain(args []string, openAudit func() (node.AuditSink, error), stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("exec-dir", node.DefaultExecDir, "directory of exec profile files")
	if err := fs.Parse(args); err != nil || fs.NArg() != 1 {
		fmt.Fprintln(stderr, execUsage)
		return 2
	}
	sink, err := openAudit()
	if err != nil {
		fmt.Fprintln(stderr, "sshtrust-node: cannot open the audit log (journald); nothing was run")
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	rec, code, werr := node.RunExec(ctx, node.ExecOptions{
		Ref:      fs.Arg(0),
		Original: os.Getenv(node.OriginalCommandEnv),
		Store:    node.ExecStore{Dir: *dir, RequireRootOwner: true},
		Audit:    sink,
		User:     os.Getenv("USER"),
		Client:   sshClient(os.Getenv("SSH_CONNECTION")),
		Stdin:    stdin,
		Stdout:   stdout,
		Stderr:   stderr,
	})
	if rec.Outcome == "refused" || rec.Outcome == "failed" {
		fmt.Fprintf(stderr, "sshtrust-node: %s\n", rec.Reason)
	}
	if werr != nil {
		fmt.Fprintln(stderr, "sshtrust-node: the audit line could not be written")
	}
	return code
}

// sshClient returns "ip port" of the client from SSH_CONNECTION
// ("ip port serverip serverport"), the pair sshd logs as "from ip port N".
func sshClient(conn string) string {
	f := strings.Fields(conn)
	if len(f) < 2 {
		return ""
	}
	return f[0] + " " + f[1]
}

// checkSSHDMain is `sshtrust-node check-sshd`: it lists ForceCommand directives in
// the sshd configuration. One of them overrides the certificates' force-command,
// so exec profiles would not be what runs. Exit 0 = none, 1 = found, 2 = error.
func checkSSHDMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-sshd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", "/etc/ssh/sshd_config", "sshd configuration to check (Includes are followed)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: sshtrust-node check-sshd [-config FILE]")
		return 2
	}
	found, err := node.FindForceCommand(*cfg)
	if err != nil {
		fmt.Fprintf(stderr, "check-sshd: %v\n", err)
		return 2
	}
	if len(found) == 0 {
		fmt.Fprintln(stdout, "check-sshd: no ForceCommand in the sshd configuration")
		return 0
	}
	for _, f := range found {
		where := "global"
		if f.InMatch {
			where = "Match block"
		}
		fmt.Fprintf(stdout, "WARNING: %s:%d (%s): %s overrides the force-command of workload certificates; remove it or move those accounts out of the block\n",
			f.File, f.Line, where, f.Text)
	}
	return 1
}

// warnForceCommand logs the ForceCommand findings at daemon start. It never stops the node.
func warnForceCommand(log *slog.Logger, cfg string) {
	found, err := node.FindForceCommand(cfg)
	if err != nil {
		log.Warn("cannot check sshd configuration for ForceCommand", "path", cfg, "err", err)
		return
	}
	for _, f := range found {
		log.Warn("ForceCommand in sshd configuration overrides workload force-command", "file", f.File, "line", f.Line, "match", f.InMatch)
	}
}
