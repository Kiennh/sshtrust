package node

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"
)

// krlMaxFutureSkew bounds how far ahead of the node's own clock a stored
// krl_version may be. krl_version is the CA's wall clock (unix seconds), so a
// CA whose clock jumped forward would otherwise pin the anchor years ahead and
// refuse every legitimate KRL until then. See krlState clamping in Gate.
const krlMaxFutureSkew = 5 * time.Minute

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
//   - identical bytes (same SHA256): no-op;
//   - new.version == saved.version with different content: accept and apply.
//     The CA may issue several KRLs in the same second and the node must
//     accept an equal version (see ca internal/ca/krl.go);
//   - new.version > saved.version: accept.
//
// The stored version is clamped to now+krlMaxFutureSkew. A KRL whose
// krl_version lies further in the future is still applied (its content is
// the CA's current revocation list), but the anchor only moves to the clamp,
// so a CA clock skew cannot wedge revocation beyond that window. Until the
// node's clock reaches the clamp, KRLs generated before it are refused as
// rollbacks; this is logged and ends by itself.
//
// generated_date is recorded for diagnostics but not enforced.
type KRLGuard struct {
	StatePath string
	// Log receives a warning when a future krl_version is clamped. Nil discards.
	Log *slog.Logger
	// Now is the node's clock; nil means time.Now. Injected by tests.
	Now func() time.Time
}

func (g KRLGuard) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

func (g KRLGuard) log() *slog.Logger {
	if g.Log != nil {
		return g.Log
	}
	return slog.New(slog.DiscardHandler)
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
	sha := hex.EncodeToString(sum[:])

	saved, have, err := g.load()
	if err != nil {
		// A corrupt state file must not silently disable protection, nor
		// block the node forever; failing keeps the old KRL and is loud.
		return nil, fmt.Errorf("KRL state %s: %w (fix or remove it)", g.StatePath, err)
	}
	if have {
		switch {
		case h.Version < saved.Version:
			return nil, fmt.Errorf("KRL rollback: krl_version %d < applied %d", h.Version, saved.Version)
		case sha == saved.SHA256:
			return func() error { return nil }, nil // same bytes again: nothing to persist
		}
	}

	now := g.now()
	stored := h.Version
	clamped := false
	if limit := now.Add(krlMaxFutureSkew).Unix(); limit > 0 && h.Version > uint64(limit) {
		stored, clamped = uint64(limit), true
	}
	next := krlState{Version: stored, GeneratedDate: h.GeneratedDate, SHA256: sha}
	return func() error {
		if err := g.save(next); err != nil {
			return err
		}
		if clamped {
			g.log().Warn("KRL krl_version is in the future; anchor clamped to now+5m (CA clock skew?)",
				"krl_version", h.Version, "stored_version", stored, "node_time", now.UTC().Format(time.RFC3339))
		}
		return nil
	}, nil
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
