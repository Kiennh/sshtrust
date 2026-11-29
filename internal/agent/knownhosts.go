package agent

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// knownHostsPattern is the pattern list for the @cert-authority line of the
// CA's host_pattern. OpenSSH looks a host up as "host" on port 22 and as
// "[host]:port" on any other port, and the plain pattern never matches the
// second form. So each element also gets its "[element]:*" form (a negated
// element gets both negated forms). Without this a certified host on another
// port would not be verified by the Host CA, and StrictHostKeyChecking=yes
// would refuse it. Checked with `ssh-keygen -F` (OpenSSH 10.3); see
// TestKnownHostsPatternMatchesPorts.
func knownHostsPattern(hostPattern string) string {
	var out []string
	for _, p := range strings.Split(hostPattern, ",") {
		neg := ""
		if strings.HasPrefix(p, "!") {
			neg, p = "!", p[1:]
		}
		if p == "" {
			continue
		}
		out = append(out, neg+p, neg+"["+p+"]:*")
	}
	return strings.Join(out, ",")
}

// WriteKnownHosts stores the host CA so clients trust host certificates.
//
// Both values end up in one line "@cert-authority <pattern> <key>": a pattern
// or key with a newline or control character could add lines of its own (e.g.
// trust another key for every host), so such values are refused.
//
// The file is replaced atomically, which never writes through a symlink. A file
// that is not sshtrust's own single line is moved aside to known_hosts.bak
// first, not deleted. Nothing is written into the user's real ~/.ssh (see
// refuseSSHDir).
func WriteKnownHosts(dir, hostPattern, hostCA string) (string, error) {
	if hostCA == "" {
		return "", nil
	}
	hostCA = strings.TrimSpace(hostCA)
	if err := ValidateHostPattern(hostPattern); err != nil {
		return "", err
	}
	for i := 0; i < len(hostCA); i++ {
		if c := hostCA[i]; c < ' ' || c == 0x7f {
			return "", errors.New("khóa host CA chứa xuống dòng hoặc ký tự điều khiển")
		}
	}
	pat := knownHostsPattern(hostPattern)
	if pat == "" {
		return "", fmt.Errorf("host_pattern không hợp lệ: %q", clip(hostPattern))
	}
	path := filepath.Join(dir, "known_hosts")
	if err := refuseSSHDir(path); err != nil {
		return "", err
	}
	raw, found, err := readKnownHostsFile(path)
	if err != nil {
		return "", err
	}
	if _, _, ours := caLine(raw); found && !ours {
		if err := setAside(path); err != nil {
			return "", err
		}
	}
	line := fmt.Sprintf("@cert-authority %s %s\n", pat, hostCA)
	return path, WriteFileAtomic(path, []byte(line), 0o644)
}

// SyncKnownHosts brings <dir>/known_hosts in line with the host_pattern the CA
// published. The client never substitutes a pattern of its own: "*" would make
// the Host CA trusted for every host (docs/keys.md mục 9).
//
//   - hostPattern "" (the CA publishes none): sshtrust's own line is removed, so
//     no Host CA is trusted. A file left by an older version, which fell back to
//     "*", is removed too. Any other content is moved to known_hosts.bak.
//   - hostCA "": the stored key is kept; only a stale pattern is corrected.
//     Content that is not sshtrust's line is moved to known_hosts.bak.
//   - otherwise the file is written with hostPattern and hostCA.
//
// A known_hosts that is a symlink, a directory or any other non-regular file is
// an error and is left alone. It returns the path when a known_hosts file
// remains, "" otherwise.
func SyncKnownHosts(dir, hostPattern, hostCA string) (string, error) {
	path := filepath.Join(dir, "known_hosts")
	raw, found, err := readKnownHostsFile(path)
	if err != nil {
		return "", err
	}
	if hostPattern == "" {
		if !found {
			return "", nil
		}
		if err := refuseSSHDir(path); err != nil {
			return "", err
		}
		if _, _, ours := caLine(raw); ours {
			return "", os.Remove(path)
		}
		return "", setAside(path)
	}
	if hostCA == "" {
		if !found {
			return "", nil
		}
		pattern, key, ours := caLine(raw)
		if !ours {
			if err := refuseSSHDir(path); err != nil {
				return "", err
			}
			return "", setAside(path)
		}
		if pattern == knownHostsPattern(hostPattern) {
			return path, nil
		}
		hostCA = key
	}
	return WriteKnownHosts(dir, hostPattern, hostCA)
}

// caLine parses the single line sshtrust writes: "@cert-authority <pattern>
// <key>". ours is false for anything else (empty, several lines, other markers).
func caLine(b []byte) (pattern, key string, ours bool) {
	line := strings.TrimSpace(string(b))
	f := strings.Fields(line)
	if strings.ContainsAny(line, "\r\n") || len(f) < 4 || f[0] != "@cert-authority" {
		return "", "", false
	}
	return f[1], strings.Join(f[2:], " "), true
}

// readKnownHostsFile reads path. found is false when there is no file. A
// symlink, a directory or any other non-regular file is an error: sshtrust
// neither writes through it nor removes it.
func readKnownHostsFile(path string) (raw []byte, found bool, err error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() {
		return nil, true, fmt.Errorf("%s không phải file thường (symlink hoặc thư mục): sshtrust không ghi và không xóa nó; hãy chuyển nó đi rồi chạy lại", path)
	}
	raw, err = os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil // removed since Lstat
	}
	if err != nil {
		return nil, false, err
	}
	return raw, true, nil
}

// maxSetAside bounds the numbered .bak names tried by setAside.
const maxSetAside = 100

// setAside moves a known_hosts that is not sshtrust's line to known_hosts.bak.
// It is renamed, never deleted: the file may hold something the user wrote.
// An existing .bak (a file or a directory) is never overwritten: the first free
// name of known_hosts.bak, known_hosts.bak.1, known_hosts.bak.2, ... is used
// (R3-02).
func setAside(path string) error {
	for i := 0; i < maxSetAside; i++ {
		bak := path + ".bak"
		if i > 0 {
			bak = fmt.Sprintf("%s.bak.%d", path, i)
		}
		_, err := os.Lstat(bak)
		if errors.Is(err, os.ErrNotExist) {
			return os.Rename(path, bak)
		}
		if err != nil {
			return err
		}
	}
	return fmt.Errorf("%s.bak… đã tồn tại đủ %d tên; hãy dọn các file .bak cũ rồi chạy lại", path, maxSetAside)
}

// refuseSSHDir refuses to write or remove <dir>/known_hosts when that file lies
// in the user's real ~/.ssh. A state dir pointed there (SSHTRUST_HOME), or a
// symlink to it, would make sshtrust replace or delete the user's own
// known_hosts. Directories are compared after resolving symlinks.
func refuseSSHDir(path string) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	if sameDir(filepath.Dir(path), filepath.Join(home, ".ssh")) {
		return fmt.Errorf("%s nằm trong ~/.ssh: sshtrust không ghi hay xóa known_hosts ở đó; đặt SSHTRUST_HOME sang thư mục khác", path)
	}
	return nil
}

// sameDir reports whether a and b are the same directory. When both exist the
// answer is the file identity (os.SameFile), so a case-insensitive file system
// (APFS on macOS: ~/.SSH is ~/.ssh) and symlinks are recognised. Only when a
// directory does not exist is the resolved path compared, case-insensitively
// on Windows (R3-02).
func sameDir(a, b string) bool {
	if fa, err := os.Stat(a); err == nil {
		if fb, err := os.Stat(b); err == nil {
			return os.SameFile(fa, fb)
		}
	}
	ra, rb := resolveDir(a), resolveDir(b)
	if runtime.GOOS == "windows" {
		return strings.EqualFold(ra, rb)
	}
	return ra == rb
}

// resolveDir is the absolute path of dir, with symlinks resolved when it exists.
func resolveDir(dir string) string {
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if r, err := filepath.EvalSymlinks(dir); err == nil {
		return r
	}
	return filepath.Clean(dir)
}
