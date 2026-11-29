//go:build windows

package agent

import (
	"os"

	"golang.org/x/sys/windows"
)

// lockExclusive takes a blocking, exclusive inter-process lock on the whole of
// f (LockFileEx). It is released by unlockFile or when f is closed.
func lockExclusive(f *os.File) error {
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	return windows.LockFileEx(h, windows.LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &ol)
}

func unlockFile(f *os.File) {
	h := windows.Handle(f.Fd())
	var ol windows.Overlapped
	_ = windows.UnlockFileEx(h, 0, 1, 0, &ol)
}
