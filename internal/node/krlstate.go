package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// krlState is what the node remembers about the last KRL it applied. It is
// the anti-rollback anchor: a replayed old KRL (which would silently
// un-revoke certificates) is refused because its krl_version is lower.
type krlState struct {
	Version       uint64 `json:"krl_version"`
	GeneratedDate uint64 `json:"generated_date"`
	SHA256        string `json:"sha256"`
}

// KRLGuard enforces monotonic KRL versions, persisting the last applied
// version in StatePath (written atomically, mode 0600).
//
// Rules, with saved = the stored state and new = the downloaded KRL:
//   - no saved state (first run / upgrade): accept anything valid;
//   - new.version < saved.version: reject (rollback);
//   - new.version == saved.version: identical content is a no-op, different
//     content is rejected — except version 0, which legacy CAs emit for every
//     KRL, so it cannot be told apart and is accepted while saved.version is 0;
//   - new.version > saved.version: accept. An empty KRL is fine if newer.
//
// generated_date is recorded for diagnostics but not enforced: it is wall
// clock time on the CA and a skewed clock must not wedge revocation.
type KRLGuard struct {
	StatePath string
}

// Gate is a Target.Gate: it decides whether b may replace the current KRL and
// returns a commit func that persists the new state. Commit runs before the
// KRL file is replaced, so a failed state write leaves the old KRL in place.
func (g KRLGuard) Gate(b []byte) (func() error, error) {
	h, err := ParseKRL(b)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(b)
	next := krlState{Version: h.Version, GeneratedDate: h.GeneratedDate, SHA256: hex.EncodeToString(sum[:])}

	saved, have, err := g.load()
	if err != nil {
		// A corrupt state file must not silently disable protection, nor
		// block the node forever; failing keeps the old KRL and is loud.
		return nil, fmt.Errorf("KRL state %s: %w (fix or remove it)", g.StatePath, err)
	}
	if have {
		switch {
		case next.Version < saved.Version:
			return nil, fmt.Errorf("KRL rollback: krl_version %d < applied %d", next.Version, saved.Version)
		case next.Version == saved.Version && next.Version != 0 && next.SHA256 != saved.SHA256:
			return nil, fmt.Errorf("KRL conflict: krl_version %d already applied with different content", next.Version)
		case next == saved:
			return func() error { return nil }, nil // same KRL again: nothing to persist
		}
	}
	return func() error { return g.save(next) }, nil
}

func (g KRLGuard) load() (st krlState, have bool, err error) {
	raw, err := os.ReadFile(g.StatePath)
	if errors.Is(err, os.ErrNotExist) {
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	if err := json.Unmarshal(raw, &st); err != nil {
		return st, false, err
	}
	return st, true, nil
}

func (g KRLGuard) save(st krlState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	_, err = WriteFileAtomic(g.StatePath, append(raw, '\n'), 0o600)
	return err
}
