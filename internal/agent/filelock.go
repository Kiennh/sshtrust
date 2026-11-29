package agent

import (
	"errors"
	"time"
)

// lockWait bounds how long lockExclusive waits for a lock another process
// holds. ssh runs interactively and must not hang on a cache writer that was
// stopped or on a broken NFS lock daemon (R3-03 follow-up, R4): past this the
// caller writes without the lock, with a warning (HostKRLStore.adopt).
const lockWait = 2 * time.Second

// lockPoll is the pause between two attempts to take a busy lock.
const lockPoll = 50 * time.Millisecond

// errLockBusy means the lock stayed held by someone else for lockWait.
var errLockBusy = errors.New("khóa đang do tiến trình khác giữ quá 2 giây")
