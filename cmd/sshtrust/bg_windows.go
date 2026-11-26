package main

import (
	"os/exec"
	"syscall"
)

// detach starts the child without a console window and outside the current
// process group, so completion in PowerShell does not wait for it or flash a window.
func detach(cmd *exec.Cmd) {
	const createNoWindow, detachedProcess = 0x08000000, 0x00000008
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow | detachedProcess}
}
