package node

import (
	"os"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// CAKeyring answers "is this SHA256 fingerprint one of the user CA keys in the
// TrustedUserCAKeys file the node keeps in sync?". The file is re-read when its
// size or modification time changes (the sync loop replaces it atomically). If
// the file is missing or does not parse, the previous set stays in use; before
// the first successful load the set is empty (nothing is trusted).
type CAKeyring struct {
	Path string

	mu    sync.Mutex
	mtime time.Time
	size  int64
	have  bool
	fps   map[string]struct{}
}

func NewCAKeyring(path string) *CAKeyring { return &CAKeyring{Path: path} }

// Trusted reports whether fp ("SHA256:...") belongs to a trusted user CA.
func (k *CAKeyring) Trusted(fp string) bool {
	if fp == "" {
		return false
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reload()
	_, ok := k.fps[fp]
	return ok
}

func (k *CAKeyring) reload() {
	st, err := os.Stat(k.Path)
	if err != nil {
		return
	}
	if k.have && st.ModTime().Equal(k.mtime) && st.Size() == k.size {
		return
	}
	b, err := os.ReadFile(k.Path)
	if err != nil {
		return
	}
	keys, err := parseUserCAKeys(b)
	if err != nil {
		return
	}
	set := make(map[string]struct{}, len(keys))
	for _, key := range keys {
		set[ssh.FingerprintSHA256(key)] = struct{}{}
	}
	k.fps, k.mtime, k.size, k.have = set, st.ModTime(), st.Size(), true
}
