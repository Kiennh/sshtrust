package node

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// krlClock is a settable node clock for KRLGuard tests.
type krlClock struct{ t time.Time }

func (c *krlClock) now() time.Time { return c.t }

func newKRLTestGuard(t *testing.T, c *krlClock) (KRLGuard, *bytes.Buffer) {
	t.Helper()
	var logs bytes.Buffer
	g := KRLGuard{
		StatePath: filepath.Join(t.TempDir(), "krl.state"),
		Log:       slog.New(slog.NewTextHandler(&logs, nil)),
		Now:       c.now,
	}
	return g, &logs
}

func applyKRL(g KRLGuard, b []byte) error {
	commit, err := g.Gate(b)
	if err != nil {
		return err
	}
	return commit()
}

// M1: a CA clock that jumped into the future must not wedge revocation for
// years. The stored anchor is clamped to node now + 5 minutes.
func TestKRLGuard_FutureVersionClamped(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	c := &krlClock{t: base}
	g, logs := newKRLTestGuard(t, c)
	clampAt := base.Add(krlMaxFutureSkew).Unix()

	// The bogus KRL (a year ahead) is still applied: it is the CA's current list.
	future := uint64(base.Add(365 * 24 * time.Hour).Unix())
	if err := applyKRL(g, krlWith(future, 1, true)); err != nil {
		t.Fatalf("future KRL must be applied: %v", err)
	}
	st, have, err := g.load()
	if err != nil || !have {
		t.Fatalf("state: %+v %v %v", st, have, err)
	}
	if st.Version != uint64(clampAt) {
		t.Fatalf("stored version = %d, want clamp %d", st.Version, clampAt)
	}
	if !strings.Contains(logs.String(), "clamped") || !strings.Contains(logs.String(), "level=WARN") {
		t.Errorf("no clamp warning logged: %q", logs.String())
	}

	// Re-serving the same future bytes is a no-op: the anchor does not drift.
	if err := applyKRL(g, krlWith(future, 1, true)); err != nil {
		t.Fatalf("identical future KRL: %v", err)
	}
	if st2, _, _ := g.load(); st2 != st {
		t.Fatalf("identical KRL changed state: %+v -> %+v", st, st2)
	}

	// Inside the window a KRL below the clamp is still refused as rollback.
	// This is the bounded cost of the clamp; it ends once the clock reaches it.
	c.t = base.Add(time.Minute)
	if err := applyKRL(g, krlWith(uint64(base.Add(time.Minute).Unix()), 2, true)); err == nil {
		t.Fatal("KRL below the clamp accepted inside the window")
	}

	// Once the node clock passes the clamp, a normal KRL (version = now) is applied.
	c.t = base.Add(krlMaxFutureSkew + time.Second)
	normal := uint64(c.t.Unix())
	if err := applyKRL(g, krlWith(normal, 3, false)); err != nil {
		t.Fatalf("normal KRL after the window rejected: %v", err)
	}
	if st3, _, _ := g.load(); st3.Version != normal {
		t.Fatalf("anchor = %d, want %d", st3.Version, normal)
	}

	// A real rollback below the now-valid anchor is still refused.
	if err := applyKRL(g, krlWith(normal-1, 4, true)); err == nil {
		t.Fatal("real rollback accepted after clamp recovery")
	}
}

// A future version that is not clamped (within the window) is logged nothing.
func TestKRLGuard_NearFutureNotClamped(t *testing.T) {
	base := time.Unix(1_800_000_000, 0)
	c := &krlClock{t: base}
	g, logs := newKRLTestGuard(t, c)
	v := uint64(base.Add(krlMaxFutureSkew - time.Second).Unix())
	if err := applyKRL(g, krlWith(v, 1, false)); err != nil {
		t.Fatal(err)
	}
	if st, _, _ := g.load(); st.Version != v {
		t.Fatalf("stored = %d, want %d (not clamped)", st.Version, v)
	}
	if logs.Len() != 0 {
		t.Errorf("unexpected log: %q", logs.String())
	}
}

// L3: the CA contract is that equal krl_version is accepted. Different content
// at the same version is applied and becomes the new state.
func TestKRLGuard_EqualVersionDifferentContentApplied(t *testing.T) {
	c := &krlClock{t: time.Unix(1_800_000_000, 0)}
	g, _ := newKRLTestGuard(t, c)
	first, second := krlWith(100, 1000, false), krlWith(100, 1000, true)
	if err := applyKRL(g, first); err != nil {
		t.Fatal(err)
	}
	if err := applyKRL(g, second); err != nil {
		t.Fatalf("equal version, different content must be accepted: %v", err)
	}
	sum := sha256.Sum256(second)
	st, _, _ := g.load()
	if st.Version != 100 || st.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("state not updated to the new content: %+v", st)
	}
	// Still a rollback guard: lower version refused, even with new content.
	if err := applyKRL(g, krlWith(99, 2000, true)); err == nil {
		t.Fatal("lower version accepted after equal-version apply")
	}
}
