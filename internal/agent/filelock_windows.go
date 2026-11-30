//go:build windows

package agent

import (
	"errors"
	"os"
	"time"

	"golang.org/x/sys/windows"
)

const lockSupported = true

// lockExclusive takes an exclusive inter-process lock on the whole of f
// (LockFileEx). It is released by unlockFile or when f is closed. The request
// fails at once when the lock is held and is retried for lockWait, then
// errLockBusy is returned, as on unix (R4 gia cố).
func lockExclusive(f *os.File) error {
	h := windows.Handle(f.Fd())
	deadline := time.Now().Add(lockWait)
	for {
		var ol windows.Overlapped
		err := windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &ol)
		switch {
		case err == nil:
			return nil
		case errors.Is(err, windows.ERROR_LOCK_VIOLATION):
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
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(h, 0, 1, 0, &ol)
}
