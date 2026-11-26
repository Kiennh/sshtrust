package main

import (
	"errors"
	"os"
	"os/exec"
)

// execProgram runs ssh as a child (Windows has no exec) wired to our console
// and exits with its status. argv is passed as-is: no shell.
func execProgram(path string, args []string) error {
	cmd := exec.Command(path, args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	err := cmd.Run()
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		os.Exit(ee.ExitCode())
	}
	if err != nil {
		return err
	}
	os.Exit(0)
	return nil
}
