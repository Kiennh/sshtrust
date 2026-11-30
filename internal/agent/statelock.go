package agent

import (
	"errors"
	"os"
)

// ErrStateLockUnsupported means this build has no inter-process file lock, so
// a state root cannot be locked (F9): the client refuses to change state
// rather than changing it unlocked. The supported targets all have a lock.
var ErrStateLockUnsupported = errors.New("khóa thư mục trạng thái không có trên nền tảng này")

// LockSupported reports whether LockState can lock a state root here.
func LockSupported() bool { return lockSupported }

// LockState takes the exclusive lock of a state root (a file such as
// ~/.sshtrust/.lock) and returns its release function. Two processes, or two
// goroutines with separate opens, exclude each other. It waits lockWait at most
// and then fails with a message instead of hanging (see lockExclusive).
func LockState(path string) (func(), error) {
	if !lockSupported {
		return nil, ErrStateLockUnsupported
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := lockExclusive(f); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		unlockFile(f)
		f.Close()
	}, nil
}
