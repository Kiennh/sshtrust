//go:build unix

package node

import (
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// runChild starts argv[0] with execve (no shell, no PATH lookup: argv[0] is
// absolute, checked by CompileExecProfile) in its own process group, so a
// timeout kills the whole group, not just the direct child. It returns the exit
// status and whether the context deadline ended the run.
func runChild(ctx context.Context, argv, env []string, in io.Reader, out, errw io.Writer) (int, bool, error) {
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = in, out, errw
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error { return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL) }
	cmd.WaitDelay = 5 * time.Second
	err := cmd.Run()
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
