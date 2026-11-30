package agent

import "os"

// LockState takes the exclusive lock of a state root (a file such as
// ~/.sshtrust/.lock) and returns its release function. Two processes, or two
// goroutines with separate opens, exclude each other. It waits lockWait at most
// and then fails with a message instead of hanging (see lockExclusive).
func LockState(path string) (func(), error) {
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
