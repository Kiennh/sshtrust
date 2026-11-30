package main

// Migration of the one-CA layout (state files directly in the state dir, from
// before profiles) into profiles/<name>/, and the recovery of an interrupted one.
//
// Only the state files this client knows are moved (legacyStateName). Anything
// else in the state root is left where it is.
//
// Steps, in order (all under the state lock, see withStateLock):
//  1. the legacy token is read into memory (a token that cannot be read stops
//     the migration: nothing has moved yet);
//  2. every known legacy entry is renamed into ~/.sshtrust/.migrating/; when
//     there is a token, a pending marker is written there too;
//  3. .migrating is renamed to profiles/<name>/ (one rename, same directory);
//  4. profiles.json is written: this is the commit point;
//  5. the token is saved in the profile's store (the Keychain item and the
//     DPAPI blob are bound to the directory path, so they are written again
//     there) and the legacy copy is deleted; the marker is removed.
//  6. the generated ssh_config of the old layout is removed (it names the old
//     key paths; sync-config writes a new one).
//
// Failures before step 4 are undone by moving the entries back. A crash
// between steps leaves .migrating/ or a single profiles/<name>/ without
// profiles.json; the next run moves the entries back before it tries again
// (recoverStaging). A crash between steps 4 and 5 leaves the marker in the
// profile; the next run saves the token again (resumeTokenMoves) while the
// legacy copy still exists.

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/oauth2"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// pendingTokenMarker is written into a profile while its token is being moved.
const pendingTokenMarker = ".token-pending"

// legacyStateNames are the entries of a one-CA state root that belong to the
// CA. known_hosts.bak* (files set aside by sshtrust) is matched by prefix.
var legacyStateNames = map[string]bool{
	"config.json": true, "token.json": true, "token.dpapi": true,
	"id_ecdsa": true, "id_ecdsa.pub": true, "id_ecdsa-cert.pub": true,
	"device_ecdsa": true, "device_ecdsa.pub": true,
	"device_se": true, "device_se-cert.pub": true,
	"id_se": true, "id_se.pub": true, "id_se-cert.pub": true,
	"discovery.json": true, "servers.json": true, "host_ca.json": true,
	"known_hosts": true, "host_krl": true, "host_krl.json": true, "host_krl.lock": true,
	"certs": true, ".refresh": true,
}

// legacyTokenFile names the token files of the one-CA layout.
func legacyTokenFile(name string) bool { return name == "token.json" || name == "token.dpapi" }

// legacyStateName reports whether an entry of the state root is state of the
// one-CA layout.
func legacyStateName(name string) bool {
	return legacyStateNames[name] || strings.HasPrefix(name, "known_hosts.bak")
}

// prepareProfiles brings home to the profile layout and returns its profiles
// (an empty set when there is no state at all). It holds the state lock.
func prepareProfiles(home string, warn io.Writer) (*profileFile, error) {
	var pf *profileFile
	err := withStateLock(home, func() error {
		var err error
		pf, err = prepareProfilesLocked(home, warn)
		return err
	})
	return pf, err
}

// prepareProfilesLocked is prepareProfiles for a caller that holds the lock.
func prepareProfilesLocked(home string, warn io.Writer) (*profileFile, error) {
	if err := recoverStaging(home); err != nil {
		return nil, err
	}
	pf, err := readProfiles(home)
	if err != nil {
		return nil, err
	}
	if pf == nil {
		if err := migrateLegacy(home, warn); err != nil {
			return nil, err
		}
		pf, err = readProfiles(home)
		if err != nil {
			return nil, err
		}
		if pf == nil {
			return &profileFile{Version: profilesVersion, Profiles: []profile{}}, nil
		}
	}
	resumeTokenMoves(home, pf, warn)
	return pf, nil
}

// pathExists reports whether path is present (a symlink counts).
func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return err == nil
}

// recoverStaging undoes an interrupted migration: without profiles.json, the
// legacy entries are back in the state root, or in .migrating/, or in a single
// profiles/<name>/ that the migration had created.
func recoverStaging(home string) error {
	if pathExists(profilesPath(home)) {
		return nil
	}
	staging := filepath.Join(home, stagingDirName)
	profilesRoot := filepath.Join(home, profilesDirName)
	entries, err := os.ReadDir(profilesRoot)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	switch {
	case len(entries) == 1 && entries[0].IsDir() && !pathExists(staging):
		if err := os.Rename(filepath.Join(profilesRoot, entries[0].Name()), staging); err != nil {
			return err
		}
	case len(entries) > 0 && !pathExists(staging):
		return fmt.Errorf("%s có nội dung nhưng không có %s: không biết trạng thái nào là đúng; xử lý thủ công rồi chạy lại", profilesRoot, profilesFile)
	}
	if !pathExists(staging) {
		return nil
	}
	return restoreStaging(home)
}

// restoreStaging moves every entry of .migrating/ back into home and removes
// the (now empty) staging dir and an empty profiles/ dir. The pending marker is
// dropped, not restored.
func restoreStaging(home string) error {
	staging := filepath.Join(home, stagingDirName)
	entries, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	for _, e := range entries {
		src := filepath.Join(staging, e.Name())
		if e.Name() == pendingTokenMarker {
			if err := os.Remove(src); err != nil {
				return err
			}
			continue
		}
		dst := filepath.Join(home, e.Name())
		if pathExists(dst) {
			return fmt.Errorf("không khôi phục được trạng thái cũ từ %s: %s đã tồn tại; xử lý thủ công rồi chạy lại", staging, dst)
		}
		if err := os.Rename(src, dst); err != nil {
			return err
		}
	}
	if err := os.Remove(staging); err != nil {
		return err
	}
	_ = os.Remove(filepath.Join(home, profilesDirName)) // only succeeds when empty
	return nil
}

// legacyCAURL is the ca_url of a one-CA state: config.json, else the
// environment variable that the old client read.
//
// Exception (F8): an old config.json without ca_url, with SSHTRUST_CA_URL set,
// takes the URL from the environment once, to migrate. Outside a migration the
// environment never creates a profile (L5).
func legacyCAURL(home string) (string, error) {
	raw := ""
	if b, err := os.ReadFile(filepath.Join(home, "config.json")); err == nil {
		var c struct {
			CAURL string `json:"ca_url"`
		}
		if json.Unmarshal(b, &c) == nil {
			raw = c.CAURL
		}
	}
	if strings.TrimSpace(raw) == "" {
		raw = os.Getenv(envCAURL)
	}
	if strings.TrimSpace(raw) == "" {
		return "", nil
	}
	if err := agent.CheckCAURL(raw); err != nil {
		return "", fmt.Errorf("trạng thái cũ có ca_url không hợp lệ: %w", err)
	}
	return raw, nil
}

// migrateLegacy turns a one-CA state into profile "<name>" (derived from the
// CA's host). It does nothing when no known legacy entry exists, or no CA is
// known for it (then the entries are left alone).
func migrateLegacy(home string, warn io.Writer) error {
	entries, err := os.ReadDir(home)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var legacy []string
	for _, e := range entries {
		// The token files stay in the root until the token is saved in the profile:
		// a DPAPI blob is bound to the root path and must be readable there (F2).
		if legacyStateName(e.Name()) && !legacyTokenFile(e.Name()) {
			legacy = append(legacy, e.Name())
		}
	}
	if len(legacy) == 0 {
		return nil
	}
	raw, err := legacyCAURL(home)
	if err != nil {
		return err
	}
	if raw == "" {
		return nil
	}
	canon, err := canonicalCAURL(raw)
	if err != nil {
		return err
	}
	legacyStore := tokenStoreFor(home)
	tok, err := legacyStore.Load()
	if err != nil && !errors.Is(err, agent.ErrNoToken) {
		return fmt.Errorf("không chuyển được trạng thái cũ sang profile: không đọc được token cũ (%s); mở khóa kho bảo mật rồi chạy lại", agent.Clean(err.Error()))
	}
	p := profile{Name: deriveProfileName(canon), CAURL: raw}
	target := profileDir(home, p.Name)

	// 2. Move every known legacy entry into .migrating/, with the marker.
	staging := filepath.Join(home, stagingDirName)
	if err := os.Mkdir(staging, 0o700); err != nil {
		return err
	}
	for _, name := range legacy {
		if err := os.Rename(filepath.Join(home, name), filepath.Join(staging, name)); err != nil {
			_ = restoreStaging(home)
			return fmt.Errorf("không chuyển được %s sang profile: %w", agent.Clean(name), err)
		}
	}
	if tok != nil {
		if err := os.WriteFile(filepath.Join(staging, pendingTokenMarker), nil, 0o600); err != nil {
			_ = restoreStaging(home)
			return err
		}
	}
	// 3. .migrating/ becomes profiles/<name>/.
	if err := os.MkdirAll(filepath.Join(home, profilesDirName), 0o700); err != nil {
		_ = restoreStaging(home)
		return err
	}
	if err := os.Rename(staging, target); err != nil {
		_ = restoreStaging(home)
		return err
	}
	// 4. Commit: profiles.json.
	pf := &profileFile{Version: profilesVersion, Default: p.Name, Profiles: []profile{p}}
	if err := writeProfiles(home, pf); err != nil {
		if rerr := os.Rename(target, staging); rerr == nil {
			_ = restoreStaging(home)
		}
		return fmt.Errorf("không ghi được %s, trạng thái cũ được giữ nguyên: %w", profilesFile, err)
	}
	// 5. The token follows the profile.
	if tok != nil {
		finishTokenMove(home, target, p.Name, tok, warn)
	}
	// 6. The generated ssh_config names the old key paths: drop it, sync-config
	// writes a new one. An Include of a missing file is ignored by ssh.
	if err := os.Remove(filepath.Join(home, "ssh_config")); err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(warn, "cảnh báo: không xóa được ssh_config cũ: %s\n", agent.Clean(err.Error()))
	}
	fmt.Fprintf(warn, "Đã chuyển trạng thái cũ sang CA %s (%s). Chạy `sshtrust sync-config` để tạo lại ssh_config.\n", agent.Clean(p.Name), agent.Clean(raw))
	return nil
}

// finishTokenMove saves tok in the profile's store, then deletes the legacy
// copy in the state root. The marker stays until both succeeded (F3): a failed
// save or delete is retried by the next run, which reads the legacy copy again
// (resumeTokenMoves). A login that stores a new token removes the marker (the
// new token is the right one) and the legacy copy (cmdLogin).
func finishTokenMove(home, target, name string, tok *oauth2.Token, warn io.Writer) {
	marker := filepath.Join(target, pendingTokenMarker)
	if err := tokenStoreFor(target).Save(tok); err != nil {
		fmt.Fprintf(warn, "cảnh báo: chưa chuyển được token sang CA %s (%s): sẽ thử lại lần chạy sau; để dùng ngay: `sshtrust login --ca %s`\n", agent.Clean(name), agent.Clean(err.Error()), agent.Clean(name))
		return
	}
	if err := tokenStoreFor(home).Delete(); err != nil {
		fmt.Fprintf(warn, "cảnh báo: chưa xóa được token cũ (sẽ thử lại lần chạy sau): %s\n", agent.Clean(err.Error()))
		return
	}
	_ = os.Remove(marker)
}

// resumeTokenMoves finishes a token move that a crash interrupted: a profile
// with the pending marker still has its legacy copy in the state root, and the
// token is saved again. A legacy copy that cannot be read keeps the marker for
// the next run.
func resumeTokenMoves(home string, pf *profileFile, warn io.Writer) {
	for _, p := range pf.Profiles {
		target := profileDir(home, p.Name)
		if !pathExists(filepath.Join(target, pendingTokenMarker)) {
			continue
		}
		tok, err := tokenStoreFor(home).Load()
		switch {
		case errors.Is(err, agent.ErrNoToken):
			_ = os.Remove(filepath.Join(target, pendingTokenMarker))
		case err != nil:
			fmt.Fprintf(warn, "cảnh báo: không đọc được token cũ của CA %s (%s); sẽ thử lại lần sau\n", agent.Clean(p.Name), agent.Clean(err.Error()))
		default:
			finishTokenMove(home, target, p.Name, tok, warn)
		}
	}
}
