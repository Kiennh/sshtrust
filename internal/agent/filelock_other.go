//go:build !linux && !darwin && !windows

package agent

import "os"

const lockSupported = false

// lockExclusive is a no-op on systems without a file lock implementation here:
// concurrent writers of the host KRL cache are then only ordered by the
// anti-rollback check (see HostKRLStore.adopt).
func lockExclusive(*os.File) error { return nil }

func unlockFile(*os.File) {}
