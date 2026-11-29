package node

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// R6-04: with the default reload, sshd is asked for its state first. A sshd that is not running has
// nothing to reload (it reads HostCertificate when it starts) and must not produce an error or a backoff.

const isActiveSSH = "systemctl is-active ssh"

func TestHostCertInactiveSshdIsNotAnError(t *testing.T) {
	for _, state := range []string{"inactive", "failed", "unknown"} {
		t.Run(state, func(t *testing.T) {
			g := newHCRig(t)
			g.r.StateCmd = []string{"systemctl", "is-active", "ssh"}
			g.outs[isActiveSSH] = state
			g.runErr[isActiveSSH] = errors.New("exit status 3") // systemctl is-active exits 3 when not active
			ctx := context.Background()
			if err := g.r.Run(ctx); err != nil {
				t.Fatalf("Run: %v, want nil for an sshd that is %s", err, state)
			}
			if g.r.failures != 0 {
				t.Errorf("failures = %d, want 0 (no backoff)", g.r.failures)
			}
			if _, err := os.Stat(g.certPath); err != nil {
				t.Fatal("certificate removed")
			}
			if n := g.cmdCount("sshd -t"); n != 0 {
				t.Errorf("sshd -t ran %d times for an inactive sshd", n)
			}
			if n := g.cmdCount("systemctl reload ssh"); n != 0 {
				t.Errorf("reloads = %d, want 0", n)
			}
			// The pending reload is dropped: the next checks do not ask again.
			g.advance(2 * time.Minute)
			if err := g.r.Run(ctx); err != nil {
				t.Fatal(err)
			}
			if n := g.cmdCount(isActiveSSH); n != 1 {
				t.Errorf("is-active asked %d times, want 1", n)
			}
		})
	}
}

func TestHostCertActiveSshdReloadsOnce(t *testing.T) {
	g := newHCRig(t)
	g.r.StateCmd = []string{"systemctl", "is-active", "ssh"}
	g.outs[isActiveSSH] = "active"
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"systemctl is-active ssh", "sshd -t", "systemctl reload ssh"}
	if len(g.runs) != len(want) {
		t.Fatalf("commands = %v, want %v", g.runs, want)
	}
	for i, w := range want {
		if got := strings.Join(g.runs[i], " "); got != w {
			t.Errorf("command %d = %q, want %q (state, then check, then reload)", i, got, w)
		}
	}
	// Later checks with no renewal do not reload again.
	g.advance(time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := g.cmdCount("systemctl reload ssh"); n != 1 {
		t.Errorf("reloads = %d, want exactly 1", n)
	}
}

func TestHostCertStateUnknownKeepsPendingAndRetries(t *testing.T) {
	// systemctl missing or failing (not an inactive state): not silently treated as "not running".
	g := newHCRig(t)
	g.r.StateCmd = []string{"systemctl", "is-active", "ssh"}
	g.runErr[isActiveSSH] = errors.New("exec: systemctl: not found")
	ctx := context.Background()
	if err := g.r.Run(ctx); err == nil || !strings.Contains(err.Error(), "checking sshd") {
		t.Fatalf("error = %v, want a state check error", err)
	}
	if g.cmdCount("systemctl reload ssh") != 0 || g.cmdCount("sshd -t") != 0 {
		t.Error("sshd checked or reloaded although its state is unknown")
	}
	if _, err := os.Stat(g.certPath); err != nil {
		t.Fatal("certificate removed")
	}
	delete(g.runErr, isActiveSSH)
	g.outs[isActiveSSH] = "active"
	g.advance(2 * time.Minute)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if n := g.cmdCount("systemctl reload ssh"); n != 1 {
		t.Errorf("reloads = %d, want 1 once the state is known", n)
	}
}

func TestHostCertSshdStartedAfterInactiveReloadsOnChange(t *testing.T) {
	g := newHCRig(t)
	g.r.StateCmd = []string{"systemctl", "is-active", "ssh"}
	g.outs[isActiveSSH] = "inactive"
	g.runErr[isActiveSSH] = errors.New("exit status 3")
	g.ttl = 90 * time.Hour
	ctx := context.Background()
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	// sshd is started by an admin (or the socket) later; the next renewal writes a new certificate.
	delete(g.runErr, isActiveSSH)
	g.outs[isActiveSSH] = "active"
	g.advance(65 * time.Hour)
	if err := g.r.Run(ctx); err != nil {
		t.Fatal(err)
	}
	if g.hits != 2 {
		t.Fatalf("hits = %d, want a renewal", g.hits)
	}
	if n := g.cmdCount("systemctl reload ssh"); n != 1 {
		t.Errorf("reloads = %d, want 1 for the changed certificate", n)
	}
}

func TestHostCertCustomReloadCommandUnchanged(t *testing.T) {
	// Without StateCmd (a custom -host-cert-reload-cmd) the command runs as before, no state check.
	g := newHCRig(t)
	g.r.ReloadCmd = []string{"/usr/local/bin/reload-sshd", "now"}
	g.r.CheckCmd = nil
	if err := g.r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if n := g.cmdCount("/usr/local/bin/reload-sshd now"); n != 1 {
		t.Errorf("custom reload ran %d times, want 1", n)
	}
	if len(g.runs) != 1 {
		t.Errorf("commands = %v, want only the custom reload", g.runs)
	}
}
