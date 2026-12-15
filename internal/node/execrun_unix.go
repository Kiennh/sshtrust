//go:build unix

package node

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// runChild starts argv[0] with execve (no shell, no PATH lookup: argv[0] is
// absolute, checked by CompileExecProfile) in its own process group, so a
// timeout kills the whole group, not just the direct child. It returns the exit
// status and whether the context deadline ended the run.
//
// fg is the descriptor of the session's terminal when the profile has pty, or
// -1. The child then takes the terminal's foreground: a process in the background
// group that reads the terminal gets SIGTTIN and stops, and a hangup would reach
// only the foreground group, not the child. The node gets the foreground back
// after the child ends.
func runChild(ctx context.Context, argv, env []string, in io.Reader, out, errw io.Writer, fg int) (int, bool, error) {
	// The kernel's death signal for the child (Linux Pdeathsig) fires when the thread that forked it exits.
	// Keep this goroutine on that thread until the child is reaped.
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, errw
	attr := &syscall.SysProcAttr{Setpgid: true}
	setChildDeathSig(attr)
	if fg >= 0 {
		attr.Foreground = true
		attr.Ctty = fg
	}
	cmd.SysProcAttr = attr
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
	if fg >= 0 {
		giveBackTerminal(fg)
	}
	timedOut := errors.Is(ctx.Err(), context.DeadlineExceeded)
	var ee *exec.ExitError
	if err != nil && errors.As(err, &ee) {
		return exitStatus(ee.ProcessState), timedOut, nil
	}
	if err != nil {
		return 126, timedOut, err
	}
	return exitStatus(cmd.ProcessState), timedOut, nil
}

// giveBackTerminal makes this process group the terminal's foreground again.
// A background process may call tcsetpgrp only with SIGTTOU ignored. It is
// best effort: the session is ending, and a failure changes nothing for the audit.
func giveBackTerminal(fd int) {
	signal.Ignore(syscall.SIGTTOU)
	defer signal.Reset(syscall.SIGTTOU)
	_ = unix.IoctlSetPointerInt(fd, unix.TIOCSPGRP, syscall.Getpgrp())
}

// sessionTTY returns the descriptor of the terminal behind in, when in is one.
// sshd gives a `ssh -t` session its pty on stdin, stdout and stderr.
func sessionTTY(in io.Reader) (int, bool) {
	f, ok := in.(*os.File)
	if !ok {
		return -1, false
	}
	fd := int(f.Fd())
	if _, err := unix.IoctlGetInt(fd, unix.TIOCGPGRP); err != nil {
		return -1, false
	}
	return fd, true
}

// exitStatus maps a finished process to a shell-style status: 128+signal when killed by a signal.
func exitStatus(ps *os.ProcessState) int {
	if ws, ok := ps.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
		return 128 + int(ws.Signal())
	}
	return ps.ExitCode()
}

// ownerUID returns the owner of fi (uid 0 = root).
func ownerUID(fi os.FileInfo) (uint32, bool) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return st.Uid, true
}
