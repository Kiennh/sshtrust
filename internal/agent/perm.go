package agent

import (
	"fmt"
	"os"
	"runtime"
)

// EnsurePrivateDir creates a state directory (0700) and tightens an existing
// one that other users can read or write. MkdirAll alone leaves an existing
// directory's mode as it is. Windows has no POSIX mode bits (the ACL of the
// user profile applies), so only the creation happens there.
func EnsurePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("không siết được quyền thư mục %s (cần 0700): %w", dir, err)
	}
	return nil
}

// tightenFile removes group and other access from an existing secret file
// (token, private key) that an older version or a manual copy left with a
// looser mode. Missing files are not an error. Windows is skipped as above.
func tightenFile(path string) error {
	if runtime.GOOS == "windows" {
		return nil
	}
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 == 0 {
		return nil
	}
	if err := os.Chmod(path, 0o600); err != nil {
		return fmt.Errorf("không siết được quyền %s (cần 0600): %w", path, err)
	}
	return nil
}
