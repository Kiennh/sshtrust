package agent

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

// A lock held by another open file (in this process, which is enough: the lock
// belongs to the open file description) is not waited for forever: lockExclusive
// gives up after lockWait, and succeeds as soon as the holder lets go (R4 gia
// cố). Without this a stopped writer would hang ssh.
func TestLockExclusiveGivesUpWhenHeld(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("no file lock on this OS")
	}
	path := filepath.Join(t.TempDir(), "host_krl.lock")
	open := func() *os.File {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { f.Close() })
		return f
	}
	holder, waiter := open(), open()
	if err := lockExclusive(holder); err != nil {
		t.Fatalf("first lock: %v", err)
	}
	start := time.Now()
	err := lockExclusive(waiter)
	elapsed := time.Since(start)
	if !errors.Is(err, errLockBusy) {
		t.Fatalf("held lock: err = %v, want errLockBusy", err)
	}
	if elapsed < lockWait || elapsed > lockWait+3*time.Second {
		t.Fatalf("waited %v, want about %v", elapsed, lockWait)
	}
	unlockFile(holder)
	if err := lockExclusive(waiter); err != nil {
		t.Fatalf("after release: %v", err)
	}
	unlockFile(waiter)
}
