//go:build !windows

package main

import (
	"os/exec"
	"syscall"
)

// detach makes the child independent of the shell's session and terminal.
func detach(cmd *exec.Cmd) { cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} }
