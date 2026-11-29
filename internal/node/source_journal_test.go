package node

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"
)

// R4-06: journalctl -u matches entries from processes inside the unit's cgroup,
// including `logger -t sshd` from a session that is not in its own scope. The
// source must ask for _COMM (the field ParseJournalLine checks) and must not
// emit such an entry.
func TestJournalArgsRequestComm(t *testing.T) {
	j := &JournalSource{Unit: "ssh"}
	for _, p := range []Pos{{Kind: "journal", SinceUnix: 1795500000}, {Kind: "journal", Cursor: "s=x"}, {Kind: "journal"}} {
		a := j.args(p)
		if !slices.Contains(a, "--output-fields=MESSAGE,SYSLOG_IDENTIFIER,_COMM") {
			t.Fatalf("args for %+v lack _COMM in --output-fields: %v", p, a)
		}
	}
}

func TestJournalSourceRefusesLoggerEntries(t *testing.T) {
	msg := "Accepted publickey for root from 1.2.3.4 port 1 ssh2: " + certInfo("kien@dev1")
	forged := journalFields(t, map[string]any{"MESSAGE": msg, "__REALTIME_TIMESTAMP": "1795600000000001", "__CURSOR": "c1", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "logger", "_SYSTEMD_UNIT": "ssh.service"})
	good := journalFields(t, map[string]any{"MESSAGE": "Failed password for invalid user x from 1.2.3.4 port 1 ssh2", "__REALTIME_TIMESTAMP": "1795600000000002", "__CURSOR": "c2", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd-session"})
	noComm := journalFields(t, map[string]any{"MESSAGE": msg, "__REALTIME_TIMESTAMP": "1795600000000003", "__CURSOR": "c3", "SYSLOG_IDENTIFIER": "sshd"})

	runs := 0
	js := &JournalSource{
		Unit:  "ssh",
		Log:   quiet(),
		Retry: 10 * time.Millisecond,
		Now:   func() time.Time { return time.Unix(1795500000, 0) },
		Command: func(ctx context.Context, args ...string) *exec.Cmd {
			runs++
			if runs == 1 {
				return exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("printf '%%s\\n%%s\\n%%s\\n' '%s' '%s' '%s'", forged, good, noComm))
			}
			return exec.CommandContext(ctx, "sh", "-c", "exec sleep 30")
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Item, 10)
	done := make(chan error, 1)
	go func() { done <- js.Run(ctx, Pos{Kind: "journal", SinceUnix: 1795500000}, out) }()

	select {
	case it := <-out:
		if it.Ev.Kind != "login_failed" || it.Ev.Account != "x" {
			t.Fatalf("first emitted event %+v, want the sshd-session line", it.Ev)
		}
		if it.Pos.Cursor != "c2" {
			t.Fatalf("cursor %q, want c2", it.Pos.Cursor)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the sshd-session entry")
	}
	// Only the sshd-session entry is emitted: the logger and the no-_COMM
	// entries must not show up before the source is stopped.
	select {
	case it := <-out:
		t.Fatalf("unexpected event %+v (logger or missing _COMM entry emitted)", it.Ev)
	case <-time.After(200 * time.Millisecond):
	}
	cancel()
	<-done
}

// R5-05: refused sshd entries are counted and reported with a rate limit, using
// the fake clock of the source. Counts are reported, never the line content.
func TestJournalCommRefusalWarnRateLimited(t *testing.T) {
	var logs bytes.Buffer
	now := time.Unix(1795500000, 0)
	js := &JournalSource{Unit: "ssh", Log: slog.New(slog.NewTextHandler(&logs, nil)), Now: func() time.Time { return now }}
	warnings := func() int { return strings.Count(logs.String(), "sshd journal entries skipped") }

	js.noteCommRefusal(true) // first refusal: warned at once
	if warnings() != 1 || !strings.Contains(logs.String(), "missing_comm=1 other_comm=0") {
		t.Fatalf("first warning: %q", logs.String())
	}
	for i := 0; i < 5; i++ {
		js.noteCommRefusal(true)
	}
	if warnings() != 1 {
		t.Fatalf("burst inside the interval warned again: %d warnings", warnings())
	}
	if js.refMissing != 5 {
		t.Fatalf("pending missing count %d, want 5", js.refMissing)
	}

	now = now.Add(commWarnEvery - time.Second)
	js.noteCommRefusal(false)
	if warnings() != 1 {
		t.Fatalf("warned before the interval ended: %d", warnings())
	}

	now = now.Add(time.Second)
	js.noteCommRefusal(true)
	if warnings() != 2 || !strings.Contains(logs.String(), "missing_comm=6 other_comm=1") {
		t.Fatalf("second warning: %q", logs.String())
	}
	if js.refMissing != 0 || js.refOther != 0 {
		t.Fatalf("counts not reset after warning: %d %d", js.refMissing, js.refOther)
	}

	// A clock that moved backwards must not silence warnings for good.
	now = now.Add(-time.Hour)
	js.noteCommRefusal(false)
	if warnings() != 3 {
		t.Fatalf("no warning after the clock went back: %d", warnings())
	}

	// Without a logger the counts are still kept and reset, and nothing panics.
	nl := &JournalSource{Unit: "ssh", Now: func() time.Time { return now }}
	nl.noteCommRefusal(true)
	if nl.refMissing != 0 {
		t.Fatalf("counts not reset without a logger: %d", nl.refMissing)
	}
}

// R5-05: an sshd-session entry without _COMM is not emitted, is counted and the
// operator is warned; a non-sshd entry is neither emitted nor counted.
func TestJournalSourceWarnsOnMissingComm(t *testing.T) {
	missingComm := journalFields(t, map[string]any{"MESSAGE": "Failed password for invalid user y from 1.2.3.4 port 1 ssh2", "__REALTIME_TIMESTAMP": "1795600000000004", "__CURSOR": "c4", "SYSLOG_IDENTIFIER": "sshd-session"})
	other := journalFields(t, map[string]any{"MESSAGE": "Failed password for invalid user z from 1.2.3.4 port 1 ssh2", "__REALTIME_TIMESTAMP": "1795600000000005", "__CURSOR": "c5", "SYSLOG_IDENTIFIER": "logger"})
	good := journalFields(t, map[string]any{"MESSAGE": "Failed password for invalid user x from 1.2.3.4 port 1 ssh2", "__REALTIME_TIMESTAMP": "1795600000000002", "__CURSOR": "c2", "SYSLOG_IDENTIFIER": "sshd", "_COMM": "sshd-session"})

	var logs bytes.Buffer
	runs := 0
	js := &JournalSource{
		Unit:  "ssh",
		Log:   slog.New(slog.NewTextHandler(&logs, nil)),
		Retry: 10 * time.Millisecond,
		Now:   func() time.Time { return time.Unix(1795500000, 0) },
		Command: func(ctx context.Context, args ...string) *exec.Cmd {
			runs++
			if runs == 1 {
				return exec.CommandContext(ctx, "sh", "-c", fmt.Sprintf("printf '%%s\\n%%s\\n%%s\\n' '%s' '%s' '%s'", missingComm, other, good))
			}
			return exec.CommandContext(ctx, "sh", "-c", "exec sleep 30")
		},
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Item, 10)
	done := make(chan error, 1)
	go func() { done <- js.Run(ctx, Pos{Kind: "journal", SinceUnix: 1795500000}, out) }()

	select {
	case it := <-out:
		if it.Ev.Account != "x" {
			t.Fatalf("emitted %+v, want only the good sshd-session event", it.Ev)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout waiting for the good entry")
	}
	cancel()
	<-done
	if n := strings.Count(logs.String(), "sshd journal entries skipped"); n != 1 {
		t.Fatalf("warnings %d, want 1 (the non-sshd entry must not count):\n%s", n, logs.String())
	}
	if !strings.Contains(logs.String(), "missing_comm=1 other_comm=0") {
		t.Fatalf("warning counts wrong:\n%s", logs.String())
	}
	if strings.Contains(logs.String(), "invalid user y") {
		t.Fatalf("warning logged line content:\n%s", logs.String())
	}
}
