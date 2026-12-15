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

// execRequireRoot: profile files must be owned by root. Only tests, which run as
// a user, turn it off.
var execRequireRoot = true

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
	// SIGHUP is what the session sends when the client's terminal goes away (pty):
	// the process group of the command is then killed, and the end line is still written.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	rec, code, werr := node.RunExec(ctx, node.ExecOptions{
		Ref:      fs.Arg(0),
		Original: os.Getenv(node.OriginalCommandEnv),
		Store:    node.ExecStore{Dir: *dir, RequireRootOwner: execRequireRoot},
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

// checkSSHDMain is `sshtrust-node check-sshd`: it lists the sshd settings that defeat
// workload access (see node.CheckSSHD). Exit 0 = none, 1 = found, 2 = error.
func checkSSHDMain(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("check-sshd", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", "/etc/ssh/sshd_config", "sshd configuration to check (Includes are followed)")
	accounts := fs.String("accounts", "deploy,ops", "workload accounts whose effective settings sshd -T reports (comma-separated; empty = text only)")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		fmt.Fprintln(stderr, "usage: sshtrust-node check-sshd [-config FILE] [-accounts A,B]")
		return 2
	}
	var eff node.EffectiveFunc
	if bin := node.SSHDBinary(); bin != "" {
		eff = node.SSHDEffective(bin)
	}
	res, err := node.CheckSSHD(*cfg, splitAccounts(*accounts), eff)
	if err != nil {
		fmt.Fprintf(stderr, "check-sshd: %v\n", err)
		return 2
	}
	for _, n := range res.Notes {
		fmt.Fprintf(stdout, "check-sshd: NOTE %s\n", n)
	}
	if len(res.Issues) == 0 {
		fmt.Fprintln(stdout, "check-sshd: no sshd setting conflicts with workload access")
		return 0
	}
	for _, i := range res.Issues {
		fmt.Fprintf(stdout, "WARNING: %s: %s: %s. Change or remove the line (deploy/README-workload.md, section 4)\n", i.Where, i.Text, i.Why)
	}
	return 1
}

// splitAccounts reads the -accounts list: names separated by commas, blanks dropped.
func splitAccounts(s string) []string {
	var out []string
	for _, a := range strings.Split(s, ",") {
		if a = strings.TrimSpace(a); a != "" {
			out = append(out, a)
		}
	}
	return out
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
