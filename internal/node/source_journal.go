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

// JournalSource follows `journalctl -u <unit> -o json`. Entries carry their
// own trustworthy timestamp and unit, which user-space cannot forge (unlike
// lines written to a syslog file).
type JournalSource struct {
	Unit  string
	Log   *slog.Logger
	Retry time.Duration // wait before restarting journalctl; default 5s
	Now   func() time.Time
	// Command builds the journalctl command; tests replace it.
	Command func(ctx context.Context, args ...string) *exec.Cmd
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
	a := []string{"-u", j.Unit, "-o", "json", "--no-pager", "-q", "-f", "--output-fields=MESSAGE,SYSLOG_IDENTIFIER"}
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
