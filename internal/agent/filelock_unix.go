//go:build linux || darwin

package agent

import (
	"errors"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// lockExclusive takes a blocking, exclusive inter-process lock on f (flock).
// The lock belongs to the open file description, so two opens in one process
// exclude each other too. It is released by unlockFile or when f is closed.
func lockExclusive(f *os.File) error {
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX)
		if !errors.Is(err, syscall.EINTR) {
			return err
		}
	}
}

func unlockFile(f *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
