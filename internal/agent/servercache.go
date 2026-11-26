package agent

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/evgcorp/sshtrust/internal/api"
)

// CacheTTL is how long the cached server list is considered fresh. Shell
// completion reads the cache without any network access; stale cache is
// refreshed in the background (see the hidden `__refresh` command).
const CacheTTL = 10 * time.Minute

const (
	serverCacheFile = "servers.json"
	adminCacheFile  = "admin_cache.json"
)

// ServerCache is ~/.sshtrust/servers.json: what GET /v1/servers returned for
// the logged-in user, so that `ssh`, `servers` and autocomplete need no
// network round trip.
type ServerCache struct {
	CAURL     string         `json:"ca_url"`
	FetchedAt time.Time      `json:"fetched_at"`
	Servers   []api.MyServer `json:"servers"`
}

// ErrNoCache means there is no usable server cache (never fetched, other CA).
var ErrNoCache = errors.New("chưa có danh sách server trong cache")

// Fresh reports whether the cache is younger than ttl.
func (c *ServerCache) Fresh(now time.Time, ttl time.Duration) bool {
	return c != nil && !c.FetchedAt.After(now.Add(time.Minute)) && now.Sub(c.FetchedAt) < ttl
}

// LoadServerCache reads the cache. A cache written for another CA URL is
// treated as absent so that switching environments never shows stale servers.
func LoadServerCache(dir, caURL string) (*ServerCache, error) {
	b, err := os.ReadFile(filepath.Join(dir, serverCacheFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrNoCache
	}
	if err != nil {
		return nil, err
	}
	var c ServerCache
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoCache, err)
	}
	if caURL != "" && c.CAURL != "" && c.CAURL != caURL {
		return nil, ErrNoCache
	}
	return &c, nil
}

// SaveServerCache writes the cache atomically with mode 0600.
func SaveServerCache(dir string, c *ServerCache) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, serverCacheFile), b, 0o600)
}

// RemoveCaches deletes the server and admin caches (on login/logout: they
// describe one particular user).
func RemoveCaches(dir string) {
	_ = os.Remove(filepath.Join(dir, serverCacheFile))
	_ = os.Remove(filepath.Join(dir, adminCacheFile))
}

// writeFileAtomic writes via a temp file in the same directory and renames it
// over path, so concurrent readers (shell completion) never see a torn file.
// The temp file is created 0600 and the final mode is set explicitly.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	cleanup := func() { _ = os.Remove(tmp) }
	if _, err := f.Write(data); err != nil {
		f.Close()
		cleanup()
		return err
	}
	if err := f.Chmod(mode); err != nil && !errors.Is(err, os.ErrInvalid) {
		// Windows does not support Chmod on handles in the same way; ignore there.
		f.Close()
		cleanup()
		return err
	}
	if err := f.Close(); err != nil {
		cleanup()
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		cleanup()
		return err
	}
	return nil
}

// WriteFileAtomic is exported for the CLI (ssh_config, backups).
func WriteFileAtomic(path string, data []byte, mode os.FileMode) error {
	return writeFileAtomic(path, data, mode)
}

// ---- admin cache: short-lived, only for autocomplete of the admin branch ----

// AdminCacheTTL keeps repeated <TAB> presses from hitting the CA each time.
const AdminCacheTTL = 60 * time.Second

type adminEntry struct {
	At   time.Time       `json:"at"`
	Data json.RawMessage `json:"data"`
}

// LoadAdminCache returns the cached JSON for kind ("servers", "devices", ...)
// if younger than AdminCacheTTL.
func LoadAdminCache(dir, kind string, now time.Time) (json.RawMessage, bool) {
	b, err := os.ReadFile(filepath.Join(dir, adminCacheFile))
	if err != nil {
		return nil, false
	}
	var m map[string]adminEntry
	if json.Unmarshal(b, &m) != nil {
		return nil, false
	}
	e, ok := m[kind]
	if !ok || e.At.After(now.Add(time.Minute)) || now.Sub(e.At) >= AdminCacheTTL {
		return nil, false
	}
	return e.Data, true
}

// SaveAdminCache stores data under kind, keeping the other kinds.
func SaveAdminCache(dir, kind string, data any, now time.Time) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return err
	}
	m := map[string]adminEntry{}
	if b, err := os.ReadFile(filepath.Join(dir, adminCacheFile)); err == nil {
		_ = json.Unmarshal(b, &m)
	}
	m[kind] = adminEntry{At: now, Data: raw}
	b, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, adminCacheFile), b, 0o600)
}
