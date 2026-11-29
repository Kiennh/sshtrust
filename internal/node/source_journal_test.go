package node

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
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
