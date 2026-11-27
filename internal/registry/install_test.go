package registry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func tokHash(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }

func mustServer(t *testing.T, s Store, n int, name, client string) *Server {
	t.Helper()
	sv := &Server{ID: hexID(n), Name: name, Hostname: name, Port: 22, Env: EnvDev, NodeClient: client, CreatedAt: t0, UpdatedAt: t0}
	if err := s.CreateServer(context.Background(), sv); err != nil {
		t.Fatal(err)
	}
	return sv
}

func newSession(n int, serverID, token string, created time.Time, ttl time.Duration) *InstallSession {
	return &InstallSession{ID: hexID(n), ServerID: serverID, NodeClient: "node-" + serverID[28:], TokenHash: tokHash(token),
		CreatedBy: "admin", CreatedAt: created, ExpiresAt: created.Add(ttl)}
}

func TestStoreInstallSessions(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a := mustServer(t, s, 500, "a1", "node-a")
			b := mustServer(t, s, 501, "b1", "node-b")

			if _, err := s.CreateInstallSession(ctx, newSession(600, hexID(999), "x", t0, time.Hour)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("session for unknown server: %v", err)
			}
			if n, err := s.CreateInstallSession(ctx, newSession(601, a.ID, "tok-a1", t0, 15*time.Minute)); err != nil || n != 0 {
				t.Fatalf("create: %d %v", n, err)
			}
			if _, err := s.CreateInstallSession(ctx, newSession(602, b.ID, "tok-b1", t0, 15*time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CreateInstallSession(ctx, newSession(603, b.ID, "tok-a1", t0, 15*time.Minute)); !errors.Is(err, ErrExists) {
				t.Fatalf("duplicate token hash: %v", err)
			}
			// A new session supersedes the server's unconsumed one only.
			if n, err := s.CreateInstallSession(ctx, newSession(604, a.ID, "tok-a2", t0, 15*time.Minute)); err != nil || n != 1 {
				t.Fatalf("supersede: %d %v", n, err)
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("tok-a1"), "198.51.100.1", t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("superseded session consumed: %v", err)
			}
			got, err := s.ConsumeInstallSession(ctx, tokHash("tok-a2"), "198.51.100.1", t0.Add(time.Minute))
			if err != nil || got.ServerID != a.ID || got.ID != hexID(604) || got.NodeClient != "node-"+a.ID[28:] ||
				got.ConsumedAt == nil || got.ConsumedIP != "198.51.100.1" {
				t.Fatalf("consume: %+v %v", got, err)
			}
			// Single use.
			if _, err := s.ConsumeInstallSession(ctx, tokHash("tok-a2"), "198.51.100.2", t0.Add(2*time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("second consume: %v", err)
			}
			// A consumed session is not superseded (kept for the record).
			if n, err := s.CreateInstallSession(ctx, newSession(605, a.ID, "tok-a3", t0, 15*time.Minute)); err != nil || n != 0 {
				t.Fatalf("create after consume: %d %v", n, err)
			}
			// Expired (expires_at == now counts as expired).
			if _, err := s.ConsumeInstallSession(ctx, tokHash("tok-b1"), "", t0.Add(15*time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("expired consume: %v", err)
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("nope"), "", t0); !errors.Is(err, ErrNotFound) {
				t.Fatalf("unknown token: %v", err)
			}
			// Purge: everything that expired before the cutoff, consumed or not.
			if n, err := s.PurgeInstallSessions(ctx, t0.Add(time.Hour)); err != nil || n != 3 {
				t.Fatalf("purge: %d %v", n, err)
			}
			if n, err := s.PurgeInstallSessions(ctx, t0.Add(time.Hour)); err != nil || n != 0 {
				t.Fatalf("purge again: %d %v", n, err)
			}
			// Deleting the server deletes its sessions.
			if _, err := s.CreateInstallSession(ctx, newSession(606, b.ID, "tok-b2", t0, time.Hour)); err != nil {
				t.Fatal(err)
			}
			if _, _, err := s.DeleteServer(ctx, b.ID, t0); err != nil {
				t.Fatal(err)
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("tok-b2"), "", t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("session of deleted server consumed: %v", err)
			}
		})
	}
}

// Concurrent consumers of one token: exactly one wins.
func TestStoreInstallSessionConsumeOnce(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a := mustServer(t, s, 510, "c1", "node-c")
			if _, err := s.CreateInstallSession(ctx, newSession(610, a.ID, "race", t0, time.Hour)); err != nil {
				t.Fatal(err)
			}
			var wins atomic.Int32
			var wg sync.WaitGroup
			for range 16 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					if _, err := s.ConsumeInstallSession(ctx, tokHash("race"), "", t0.Add(time.Minute)); err == nil {
						wins.Add(1)
					} else if !errors.Is(err, ErrNotFound) {
						t.Error(err)
					}
				}()
			}
			wg.Wait()
			if wins.Load() != 1 {
				t.Fatalf("%d consumers won", wins.Load())
			}
		})
	}
}

// The sealed secret is returned by the consume that clears it, exactly once,
// and expired sessions lose theirs.
func TestStoreInstallSessionCiphertext(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a := mustServer(t, s, 520, "e1", "node-e")
			b := mustServer(t, s, 521, "e2", "node-f")
			ct := bytes.Repeat([]byte{0xa5}, 64)
			sa := newSession(620, a.ID, "ct-a", t0, 15*time.Minute)
			sa.SecretCiphertext = bytes.Clone(ct)
			if _, err := s.CreateInstallSession(ctx, sa); err != nil {
				t.Fatal(err)
			}
			sa.SecretCiphertext[0] = 0 // the store keeps its own copy
			got, err := s.ConsumeInstallSession(ctx, tokHash("ct-a"), "198.51.100.9", t0.Add(time.Minute))
			if err != nil || !bytes.Equal(got.SecretCiphertext, ct) {
				t.Fatalf("consume: %x %v", got.SecretCiphertext, err)
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("ct-a"), "", t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("replay: %v", err)
			}
			if m, ok := s.(*MemoryStore); ok {
				for _, o := range m.InstallSessions() {
					if o.SecretCiphertext != nil {
						t.Fatalf("consumed session keeps its ciphertext: %+v", o)
					}
				}
			}
			// Expired sessions: ciphertext cleared, row kept until purge.
			sb := newSession(621, b.ID, "ct-b", t0, 15*time.Minute)
			sb.SecretCiphertext = bytes.Clone(ct)
			if _, err := s.CreateInstallSession(ctx, sb); err != nil {
				t.Fatal(err)
			}
			if n, err := s.ClearExpiredInstallSecrets(ctx, t0.Add(14*time.Minute)); err != nil || n != 0 {
				t.Fatalf("clear before expiry: %d %v", n, err)
			}
			if n, err := s.ClearExpiredInstallSecrets(ctx, t0.Add(15*time.Minute)); err != nil || n != 1 {
				t.Fatalf("clear at expiry: %d %v", n, err)
			}
			if m, ok := s.(*MemoryStore); ok {
				for _, o := range m.InstallSessions() {
					if o.SecretCiphertext != nil {
						t.Fatalf("expired session keeps its ciphertext: %+v", o)
					}
				}
			}
		})
	}
}

// CancelInstallSessions drops the unconsumed sessions of one server only.
func TestStoreCancelInstallSessions(t *testing.T) {
	for name, s := range stores(t) {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			a := mustServer(t, s, 530, "g1", "node-g")
			b := mustServer(t, s, 531, "g2", "node-h")
			for i, sess := range []*InstallSession{newSession(630, a.ID, "cx-a1", t0, time.Hour), newSession(631, b.ID, "cx-b", t0, time.Hour)} {
				if _, err := s.CreateInstallSession(ctx, sess); err != nil {
					t.Fatal(i, err)
				}
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("cx-a1"), "", t0.Add(time.Minute)); err != nil {
				t.Fatal(err)
			}
			if _, err := s.CreateInstallSession(ctx, newSession(632, a.ID, "cx-a2", t0, time.Hour)); err != nil {
				t.Fatal(err)
			}
			if n, err := s.CancelInstallSessions(ctx, a.ID); err != nil || n != 1 {
				t.Fatalf("cancel: %d %v", n, err)
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("cx-a2"), "", t0.Add(time.Minute)); !errors.Is(err, ErrNotFound) {
				t.Fatalf("cancelled session consumed: %v", err)
			}
			if _, err := s.ConsumeInstallSession(ctx, tokHash("cx-b"), "", t0.Add(time.Minute)); err != nil {
				t.Fatalf("other server's session: %v", err)
			}
		})
	}
}
