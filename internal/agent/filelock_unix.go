//go:build linux || darwin

package agent

import (
	"errors"
	"os"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// lockExclusive takes an exclusive inter-process lock on f (flock). The lock
// belongs to the open file description, so two opens in one process exclude
// each other too. It is released by unlockFile or when f is closed.
//
// The lock is tried without blocking and retried for lockWait, then errLockBusy
// is returned: a blocking flock would hang ssh forever behind a stopped writer
// or a broken NFS lock daemon (R4 gia cố).
const lockSupported = true

func lockExclusive(f *os.File) error {
	deadline := time.Now().Add(lockWait)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, unix.EWOULDBLOCK):
			if time.Now().After(deadline) {
				return errLockBusy
			}
			time.Sleep(lockPoll)
		default:
			return err
		}
	}
}

func unlockFile(f *os.File) {
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
}
