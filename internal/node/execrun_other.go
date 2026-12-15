//go:build !unix

package node

import (
	"context"
	"errors"
	"io"
	"os"
)

// runChild is unsupported off unix: sshtrust-node runs on Linux servers only.
func runChild(context.Context, []string, []string, io.Reader, io.Writer, io.Writer, int) (int, bool, error) {
	return 126, false, errors.New("exec needs a unix system")
}

// sessionTTY: no terminal handling off unix.
func sessionTTY(io.Reader) (int, bool) { return -1, false }

func exitStatus(ps *os.ProcessState) int { return ps.ExitCode() }

// ownerUID is unknown off unix, so RequireRootOwner refuses every file there.
func ownerUID(os.FileInfo) (uint32, bool) { return 0, false }
