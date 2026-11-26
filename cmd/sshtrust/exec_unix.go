//go:build !windows

package main

import (
	"os"
	"syscall"
)

// execProgram replaces the current process with ssh (same TTY, signals and
// exit status as running ssh directly). argv is passed as-is: no shell.
func execProgram(path string, args []string) error {
	return syscall.Exec(path, append([]string{"ssh"}, args...), os.Environ())
}
