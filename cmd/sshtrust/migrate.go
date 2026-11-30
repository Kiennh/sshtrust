package main

// Migration of the one-CA layout (files directly in the state dir, from before
// profiles) into profiles/<name>/, and the recovery of an interrupted one.
//
// Steps, in order:
//  1. the legacy token is read into memory (a token that cannot be read stops
//     the migration: nothing has moved yet);
//  2. every legacy entry is renamed into ~/.sshtrust/.migrating/;
//  3. .migrating is renamed to profiles/<name>/ (one rename, same directory);
//  4. profiles.json is written: this is the commit point;
//  5. the token is saved in the profile's store (the Keychain item and the
//     DPAPI blob are bound to the directory path, so they are written again
//     there) and the legacy copy is deleted.
//
// Failures before step 4 are undone by moving the entries back. A crash
// between steps leaves .migrating/ or a single profiles/<name>/ without
// profiles.json; the next run recognises that and moves the entries back
// before it tries again (recoverStaging). Step 5 runs after the commit: if it
// fails the layout is complete and only the token is missing (sshtrust --ca
// <name> login).

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// prepareProfiles brings home to the profile layout and returns its profiles
// (an empty set when there is no state at all).
func prepareProfiles(home string, warn io.Writer) (*profileFile, error) {
	if err := recoverStaging(home); err != nil {
		return nil, err
	}
	pf, err := readProfiles(home)
	if err != nil || pf != nil {
		return pf, err
	}
	if err := migrateLegacy(home, warn); err != nil {
		return nil, err
	}
	pf, err = readProfiles(home)
	if err != nil {
		return nil, err
	}
	if pf == nil {
		pf = &profileFile{Version: profilesVersion, Profiles: []profile{}}
	}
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
// the (now empty) staging dir and an empty profiles/ dir.
func restoreStaging(home string) error {
	staging := filepath.Join(home, stagingDirName)
	entries, err := os.ReadDir(staging)
	if err != nil {
		return err
	}
	for _, e := range entries {
		dst := filepath.Join(home, e.Name())
		if pathExists(dst) {
			return fmt.Errorf("không khôi phục được trạng thái cũ từ %s: %s đã tồn tại; xử lý thủ công rồi chạy lại", staging, dst)
		}
		if err := os.Rename(filepath.Join(staging, e.Name()), dst); err != nil {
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
// CA's host). It does nothing when there is no legacy entry, or no CA is known
// for it (then the entries are left alone).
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
		switch e.Name() {
		case profilesDirName, stagingDirName, profilesFile:
			continue
		}
		legacy = append(legacy, e.Name())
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

	// 2. Move every legacy entry into .migrating/.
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
	// 5. The token follows the profile (its store is keyed by the directory).
	if tok != nil {
		if err := tokenStoreFor(target).Save(tok); err != nil {
			fmt.Fprintf(warn, "cảnh báo: không chuyển được token sang CA %s (%s): chạy `sshtrust --ca %s login`\n", agent.Clean(p.Name), agent.Clean(err.Error()), agent.Clean(p.Name))
		} else if err := legacyStore.Delete(); err != nil {
			fmt.Fprintf(warn, "cảnh báo: không xóa được token cũ: %s\n", agent.Clean(err.Error()))
		}
	}
	fmt.Fprintf(warn, "Đã chuyển trạng thái cũ sang CA %s (%s). Chạy `sshtrust sync-config` để cập nhật ssh_config.\n", agent.Clean(p.Name), agent.Clean(raw))
	return nil
}
