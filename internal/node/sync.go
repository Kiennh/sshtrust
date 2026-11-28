// Package node holds the logic of sshtrust-node: pulling the user CA key and
// the KRL from sshtrust-ca onto an SSH server, safely.
//
// Invariants: the node never holds a CA private key; downloaded content is
// validated before it is written; any failure (network, status, empty or
// corrupt data) leaves the previous file untouched.
package node

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"
)

// Target is one file kept in sync with a CA endpoint. Adding a new kind of
// artifact (for example a renewed host certificate from POST /v1/hosts/sign)
// means adding a Target-like step in Syncer.Run, not changing the callers.
type Target struct {
	Name     string // for logs
	URL      string
	Path     string
	Mode     os.FileMode
	Validate func([]byte) error
	// Transform, if set, runs after Validate and returns the bytes that are
	// actually written (for example the user CA file reduced to pinned keys).
	Transform func([]byte) ([]byte, error)
	// Gate, if set, runs after Validate and decides whether the content may
	// replace the current file (anti-rollback). It returns a commit func that
	// is called right before the file is replaced; if commit fails the file is
	// left untouched.
	Gate func([]byte) (commit func() error, err error)
}

// Syncer pulls Targets from the CA.
type Syncer struct {
	Client  *http.Client
	Log     *slog.Logger
	Targets []Target
	// OnChange, if set, is called after a file was actually replaced. sshd
	// re-reads TrustedUserCAKeys and RevokedKeys on each connection, so the
	// default (nil) means no sshd reload; future artifacts that do need one
	// (host certificates) hook in here.
	OnChange func(ctx context.Context, t Target)
}

// NewSyncer builds the standard syncer for the user CA key and the KRL. The
// KRL is guarded against version rollback; its state lives in krlPath+".state".
func NewSyncer(c *http.Client, log *slog.Logger, caURL, userCAPath, krlPath string) *Syncer {
	base := strings.TrimRight(caURL, "/")
	return &Syncer{
		Client: c,
		Log:    log,
		Targets: []Target{
			{Name: "user-ca", URL: base + "/v1/ca/user.pub", Path: userCAPath, Mode: 0o644, Validate: ValidateUserCA},
			{Name: "krl", URL: base + "/v1/krl", Path: krlPath, Mode: 0o644, Validate: ValidateKRL,
				Gate: KRLGuard{StatePath: krlPath + ".state", Log: log}.Gate},
		},
	}
}

// PinUserCA pins the user CA target: every key in each downloaded file must
// match one of the SHA256 fingerprints in pins (comma/space separated, several
// for a rotation), else the file is rejected and the old one stays; only the
// pinned keys are written (see UserCAPinFilter).
func (s *Syncer) PinUserCA(pins string) error {
	f, err := UserCAPinFilter(pins)
	if err != nil {
		return err
	}
	for i := range s.Targets {
		if s.Targets[i].Name == "user-ca" {
			s.Targets[i].Validate = func(b []byte) error { _, err := f(b); return err }
			s.Targets[i].Transform = f
			return nil
		}
	}
	return errors.New("no user-ca target")
}

// Run syncs every target once. A failing target never affects the others or
// its own existing file. It returns the number of failed targets.
func (s *Syncer) Run(ctx context.Context) (failed int) {
	for _, t := range s.Targets {
		changed, err := s.syncOne(ctx, t)
		if err != nil {
			// Keep the previous file: a stale KRL is safer than none, and
			// short cert TTLs bound the exposure.
			s.Log.Error("sync failed", "target", t.Name, "url", t.URL, "err", err)
			failed++
			continue
		}
		if changed {
			s.Log.Info("updated", "target", t.Name, "path", t.Path)
			if s.OnChange != nil {
				s.OnChange(ctx, t)
			}
		}
	}
	return failed
}

func (s *Syncer) syncOne(ctx context.Context, t Target) (bool, error) {
	b, err := Fetch(ctx, s.Client, t.URL)
	if err != nil {
		return false, err
	}
	if t.Validate != nil {
		if err := t.Validate(b); err != nil {
			return false, fmt.Errorf("invalid content: %w", err)
		}
	}
	if t.Transform != nil {
		if b, err = t.Transform(b); err != nil {
			return false, fmt.Errorf("invalid content: %w", err)
		}
	}
	if t.Gate != nil {
		commit, err := t.Gate(b)
		if err != nil {
			return false, fmt.Errorf("rejected: %w", err)
		}
		if err := commit(); err != nil {
			return false, fmt.Errorf("saving state: %w", err)
		}
	}
	return WriteFileAtomic(t.Path, b, t.Mode)
}
