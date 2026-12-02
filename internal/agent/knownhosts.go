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
// The file is replaced atomically, which never writes through a symlink. An
// existing file is checked first (takeOwnLine): foreign lines beside the CA line
// are moved to known_hosts.bak, and a file without exactly one CA line is moved
// aside as a whole. Nothing is deleted. Nothing is written into the user's real
// ~/.ssh (see refuseSSHDir).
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
	if found {
		if _, _, _, err := takeOwnLine(path, raw); err != nil {
			return "", err
		}
	}
	line := fmt.Sprintf("@cert-authority %s %s\n", pat, hostCA)
	return path, WriteFileAtomic(path, []byte(line), 0o644)
}

// SyncKnownHosts brings <dir>/known_hosts in line with the host_pattern the CA
// published. The client never substitutes a pattern of its own: "*" would make
// the Host CA trusted for every host (docs/vi/dev/keys.md mục 9).
//
//   - hostPattern "" (the CA publishes none): sshtrust's own line is removed, so
//     no Host CA is trusted. A file left by an older version, which fell back to
//     "*", is removed too. Any other content is moved to known_hosts.bak.
//   - hostCA "": the stored key is kept; only a stale pattern is corrected.
//     Foreign lines beside the CA line are moved to known_hosts.bak (takeOwnLine).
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
		if _, _, foreign, ok := parseKnownHosts(raw); ok && len(foreign) == 0 {
			return "", os.Remove(path)
		}
		return "", setAside(path)
	}
	if hostCA == "" {
		if !found {
			return "", nil
		}
		pattern, key, foreign, ok := parseKnownHosts(raw)
		if !ok {
			if err := refuseSSHDir(path); err != nil {
				return "", err
			}
			return "", setAside(path)
		}
		if pattern == knownHostsPattern(hostPattern) && len(foreign) == 0 {
			return path, nil
		}
		hostCA = key
	}
	return WriteKnownHosts(dir, hostPattern, hostCA)
}

// parseKnownHosts splits the content of sshtrust's known_hosts into its
// "@cert-authority <pattern> <key>" line and every other non-blank line
// (foreign). ok is false unless the file has exactly one @cert-authority line
// with a pattern and a key and no stray carriage return; then nothing in the
// file can be trusted as the Host CA.
//
// Foreign lines are never trusted: ssh would read a plain host key line as
// trust for that host, and a host certified by the CA must not be verified by
// anything but the CA line.
func parseKnownHosts(b []byte) (pattern, key string, foreign []string, ok bool) {
	var cas []string
	for _, l := range strings.Split(string(b), "\n") {
		t := strings.TrimSpace(l)
		if t == "" {
			continue
		}
		if f := strings.Fields(t); len(f) > 0 && f[0] == "@cert-authority" {
			cas = append(cas, t)
		} else {
			foreign = append(foreign, t)
		}
	}
	if len(cas) != 1 || strings.ContainsRune(cas[0], '\r') {
		return "", "", nil, false
	}
	f := strings.Fields(cas[0])
	if len(f) < 4 {
		return "", "", nil, false
	}
	return f[1], strings.Join(f[2:], " "), foreign, true
}

// takeOwnLine prepares an existing known_hosts for sshtrust to rewrite. When the
// file has no exactly-one CA line (parseKnownHosts), the whole file is moved to
// known_hosts.bak. Otherwise the foreign lines are moved to a new known_hosts.bak
// and the file is rewritten with the CA line alone, so that nothing foreign
// stays in the file ssh reads. Nothing is deleted.
func takeOwnLine(path string, raw []byte) (pattern, key string, ok bool, err error) {
	pattern, key, foreign, ok := parseKnownHosts(raw)
	if !ok {
		return "", "", false, setAside(path)
	}
	if len(foreign) == 0 {
		return pattern, key, true, nil
	}
	bak, err := reserveBakName(path)
	if err != nil {
		return "", "", false, err
	}
	if err := WriteFileAtomic(bak, []byte(strings.Join(foreign, "\n")+"\n"), 0o644); err != nil {
		_ = os.Remove(bak) // our empty placeholder
		return "", "", false, err
	}
	line := fmt.Sprintf("@cert-authority %s %s\n", pattern, key)
	return pattern, key, true, WriteFileAtomic(path, []byte(line), 0o644)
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
func setAside(path string) error {
	bak, err := reserveBakName(path)
	if err != nil {
		return err
	}
	if err := os.Rename(path, bak); err != nil {
		_ = os.Remove(bak) // our empty placeholder
		return err
	}
	return nil
}

// reserveBakName claims the first free name of known_hosts.bak,
// known_hosts.bak.1, known_hosts.bak.2, ... by creating it empty with O_EXCL.
// The create is one atomic step, so two writers never pick the same name (a
// check with Lstat followed by a write could race): the loser gets EEXIST and
// tries the next name. An existing .bak, a file, a directory or a dangling
// symlink, is never taken over (R3-02). The caller replaces the empty
// placeholder (rename or atomic write) and removes it if that fails.
func reserveBakName(path string) (string, error) {
	for i := 0; i < maxSetAside; i++ {
		bak := path + ".bak"
		if i > 0 {
			bak = fmt.Sprintf("%s.bak.%d", path, i)
		}
		f, err := os.OpenFile(bak, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		if err := f.Close(); err != nil {
			_ = os.Remove(bak)
			return "", err
		}
		return bak, nil
	}
	return "", fmt.Errorf("%s.bak… đã tồn tại đủ %d tên; hãy dọn các file .bak cũ rồi chạy lại", path, maxSetAside)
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
