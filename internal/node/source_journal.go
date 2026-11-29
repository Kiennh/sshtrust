package node

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"strconv"
	"time"
)

// JournalSource follows `journalctl -u <unit> -o json`. Entries carry a
// timestamp and trusted fields (_COMM) set by journald from the sending
// process, so a line written to a syslog file (which any local user can do with
// logger -t sshd) is not treated like one. This holds only because
// ParseJournalLine requires _COMM to be sshd or sshd-session: -u alone also
// matches entries from processes inside ssh.service (a login session without
// its own systemd scope, e.g. no pam_systemd, UsePAM no, some containers).
// The _COMM check is not a hard boundary: a local process can rename itself
// with prctl(PR_SET_NAME).
type JournalSource struct {
	Unit  string
	Log   *slog.Logger
	Retry time.Duration // wait before restarting journalctl; default 5s
	Now   func() time.Time
	// Command builds the journalctl command; tests replace it.
	Command func(ctx context.Context, args ...string) *exec.Cmd

	// Refused sshd entries since the last warning (see noteCommRefusal). Only
	// the follow goroutine (Run) touches them.
	refMissing, refOther int
	lastCommWarn         time.Time
}

// commWarnEvery is the minimum time between two "entries skipped" warnings.
const commWarnEvery = 5 * time.Minute

// noteCommRefusal counts one sshd journal entry refused because its _COMM is
// missing (missing=true) or not sshd/sshd-session. A warning is logged at most
// once per commWarnEvery, with the counts since the previous warning. Counts
// that arrive inside the interval wait for the next warning, so a burst is
// reported as one line, not one per entry.
//
// This is usually benign: journald reads _COMM from /proc/<pid> when it stores
// the entry, and a sshd-session that fails before authentication can exit
// before that happens, so its entry arrives without _COMM. The entry is not
// accepted (fail closed), which means its login_failed event is not sent. The
// warning is for the operator to judge, not a sign of an attack by itself.
func (j *JournalSource) noteCommRefusal(missing bool) {
	if missing {
		j.refMissing++
	} else {
		j.refOther++
	}
	now := j.now()
	if d := now.Sub(j.lastCommWarn); !j.lastCommWarn.IsZero() && d >= 0 && d < commWarnEvery {
		return
	}
	if j.Log != nil {
		j.Log.Warn("sshd journal entries skipped: _COMM missing or not sshd (no content logged; "+
			"often normal, a process that exits very fast can lose its _COMM, so its login_failed events are not sent; "+
			"check the source with: journalctl -u "+j.Unit+" -o json --output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM -n 20)",
			"missing_comm", j.refMissing, "other_comm", j.refOther, "interval", commWarnEvery.String())
	}
	j.refMissing, j.refOther, j.lastCommWarn = 0, 0, now
}

func (j *JournalSource) now() time.Time {
	if j.Now != nil {
		return j.Now()
	}
	return time.Now()
}

func (j *JournalSource) Initial(context.Context) (Pos, error) {
	return Pos{Kind: "journal", SinceUnix: j.now().Unix()}, nil
}

func (j *JournalSource) args(p Pos) []string {
	// _COMM is required by ParseJournalLine; without it every entry is refused.
	a := []string{"-u", j.Unit, "-o", "json", "--no-pager", "-q", "-f", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM"}
	switch {
	case p.Cursor != "":
		a = append(a, "--after-cursor="+p.Cursor)
	case p.SinceUnix > 0:
		a = append(a, "--since=@"+strconv.FormatInt(p.SinceUnix, 10))
	default:
		a = append(a, "-n", "0")
	}
	return a
}

func (j *JournalSource) Run(ctx context.Context, from Pos, out chan<- Item) error {
	pos := from
	if pos.Kind != "journal" {
		pos = Pos{Kind: "journal", SinceUnix: j.now().Unix()}
	}
	retry := j.Retry
	if retry <= 0 {
		retry = 5 * time.Second
	}
	for ctx.Err() == nil {
		err := j.follow(ctx, &pos, out)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if j.Log != nil {
			j.Log.Warn("journalctl stopped, restarting", "unit", j.Unit, "err", err, "retry_in", retry.String())
		}
		if !sleepCtx(ctx, retry) {
			return ctx.Err()
		}
	}
	return ctx.Err()
}

// follow runs one journalctl process until it exits. pos is advanced to the
// last entry read so a restart resumes after it.
func (j *JournalSource) follow(ctx context.Context, pos *Pos, out chan<- Item) error {
	mk := j.Command
	if mk == nil {
		mk = func(ctx context.Context, args ...string) *exec.Cmd {
			return exec.CommandContext(ctx, "journalctl", args...)
		}
	}
	// runCtx ends with this call: it kills journalctl and, via the closer
	// below, unblocks a read stuck on a silent pipe.
	runCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := mk(runCtx, j.args(*pos)...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() { <-runCtx.Done(); _ = stdout.Close() }()
	r := bufio.NewReaderSize(stdout, 64<<10)
	for {
		line, _, rerr := readLine(r)
		if rerr != nil {
			_ = cmd.Wait()
			return fmt.Errorf("journalctl output ended: %w", rerr)
		}
		if line == nil {
			continue
		}
		ev, cursor, ok := ParseJournalLine(line)
		if cursor != "" {
			pos.Cursor, pos.SinceUnix = cursor, 0
		}
		if !ok {
			if refused, missing := journalCommRefusal(line); refused {
				j.noteCommRefusal(missing)
			}
			continue
		}
		select {
		case out <- Item{Ev: ev, Pos: Pos{Kind: "journal", Cursor: cursor}}:
		case <-ctx.Done():
			_ = cmd.Wait()
			return ctx.Err()
		}
	}
}
