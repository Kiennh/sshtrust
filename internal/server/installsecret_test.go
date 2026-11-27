package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/evgcorp/sshtrust/internal/registry"
)

// assertStoreHasNoClear fails if the install session rows (the "database
// dump") contain the token or the secret in clear, in any field or encoding.
func (f *sessFixture) assertStoreHasNoClear(t *testing.T, tok, secret string) {
	t.Helper()
	rows := f.store.InstallSessions()
	b, _ := json.Marshal(rows)
	dump := string(b) + fmt.Sprintf("%#v", rows)
	for _, o := range rows {
		dump += string(o.SecretCiphertext) + string(o.TokenHash) + o.CreatedBy + o.NodeClient + o.ID
	}
	for what, v := range map[string]string{"token": tok, "secret": secret} {
		if v != "" && strings.Contains(dump, v) {
			t.Errorf("%s found in clear in the install session rows", what)
		}
	}
}

func TestInstallSecretSealRoundTrip(t *testing.T) {
	tok, _ := newInstallToken()
	other, _ := newInstallToken()
	sess := &registry.InstallSession{ID: registry.NewID(), ServerID: registry.NewID(), NodeClient: "sshtrust-node-db1"}
	const secret = "0123456789abcdefABCDEF._~+=-"
	ct, err := sealInstallSecret(tok, sess, secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(ct, []byte(secret)) || bytes.Contains(ct, []byte(tok)) {
		t.Fatal("ciphertext contains the secret or the token")
	}
	got, err := openInstallSecret(tok, sess, ct)
	if err != nil || got != secret {
		t.Fatalf("open: %q %v", got, err)
	}
	// Random nonce: sealing twice differs.
	if ct2, _ := sealInstallSecret(tok, sess, secret); bytes.Equal(ct, ct2) {
		t.Error("nonce reused")
	}
	// Wrong token, other row, tampering, truncation: refused, nothing leaks.
	moved := *sess
	moved.ServerID = registry.NewID()
	otherClient := *sess
	otherClient.NodeClient = "sshtrust-node-db2"
	flipped := bytes.Clone(ct)
	flipped[len(flipped)-1] ^= 1
	for name, c := range map[string]struct {
		tok  string
		sess *registry.InstallSession
		ct   []byte
	}{
		"wrong token":     {other, sess, ct},
		"other server":    {tok, &moved, ct},
		"other client":    {tok, &otherClient, ct},
		"tampered":        {tok, sess, flipped},
		"truncated":       {tok, sess, ct[:10]},
		"empty":           {tok, sess, nil},
		"malformed token": {"not-a-token", sess, ct},
	} {
		got, err := openInstallSecret(c.tok, c.sess, c.ct)
		if err == nil || got != "" {
			t.Errorf("%s: opened (%q)", name, got)
			continue
		}
		if strings.Contains(err.Error(), secret) || strings.Contains(err.Error(), tok) {
			t.Errorf("%s: error leaks: %v", name, err)
		}
	}
	// The sealing key is not the lookup hash.
	key, _ := installSecretKey(tok)
	if bytes.Equal(key, installTokenHash(tok)) {
		t.Fatal("sealing key equals the lookup hash")
	}
}

// Consume hands out the sealed secret once and clears it from the store; a
// replay is the same 404 as an unknown token.
func TestInstallSessionConsumeClearsSealedSecret(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, tok := f.newSession(t, sv.ID, nil)
	secret := f.kc.ByClientID("sshtrust-node-db1").Secret
	f.assertStoreHasNoClear(t, tok, secret)
	rows := f.store.InstallSessions()
	if len(rows) != 1 || len(rows[0].SecretCiphertext) == 0 {
		t.Fatalf("rows = %+v", rows)
	}
	if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("consume: %d %s", rec.Code, rec.Body)
	}
	rows = f.store.InstallSessions()
	if len(rows) != 1 || rows[0].ConsumedAt == nil || rows[0].SecretCiphertext != nil {
		t.Fatalf("consumed row keeps its sealed secret: %+v", rows)
	}
	replay := do(t, f.h, "GET", "/i/"+tok, "", nil)
	unknown := do(t, f.h, "GET", "/i/"+strings.Repeat("B", 43), "", nil)
	if replay.Code != http.StatusNotFound || replay.Body.String() != unknown.Body.String() {
		t.Fatalf("replay: %d %q", replay.Code, replay.Body)
	}
	f.assertNoSecret(t, secret)
	f.assertNoSecret(t, tok)
}

// A superseded session breaks nothing: both sessions carry the same,
// unchanged secret; only the latest URL works.
func TestInstallSessionSupersedeKeepsSecret(t *testing.T) {
	f := newSessFixture(t)
	sv := f.provisioned(t, "db1")
	_, first := f.newSession(t, sv.ID, nil)
	_, second := f.newSession(t, sv.ID, nil)
	secret := f.kc.ByClientID("sshtrust-node-db1").Secret
	if secret != sv.NodeClientSecret || f.kc.RotateCalls != 0 {
		t.Fatal("creating sessions changed the node's secret")
	}
	if rows := f.store.InstallSessions(); len(rows) != 1 {
		t.Fatalf("superseded row kept: %+v", rows)
	}
	if rec := do(t, f.h, "GET", "/i/"+first, "", nil); rec.Code != http.StatusNotFound {
		t.Fatalf("superseded session: %d", rec.Code)
	}
	rec := do(t, f.h, "GET", "/i/"+second, "", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), secret) {
		t.Fatalf("live session: %d %s", rec.Code, rec.Body)
	}
}

// A session row holding a ciphertext sealed for another row (or another
// token) is spent without serving anything.
func TestInstallSessionForeignCiphertext(t *testing.T) {
	f := newSessFixture(t)
	a := f.provisioned(t, "db1")
	b := f.provisioned(t, "db2")
	const secret = "0123456789abcdefABCDEF"
	mk := func(sv string, client string) (*registry.InstallSession, string) {
		tok, hash := newInstallToken()
		return &registry.InstallSession{ID: registry.NewID(), ServerID: sv, NodeClient: client, TokenHash: hash,
			CreatedBy: "admin", CreatedAt: f.now, ExpiresAt: f.now.Add(time.Hour)}, tok
	}
	sessA, tokA := mk(a.ID, "sshtrust-node-db1")
	sessB, tokB := mk(b.ID, "sshtrust-node-db2")
	// B's row gets a ciphertext sealed with B's token but bound to A's row.
	sessB.SecretCiphertext, _ = sealInstallSecret(tokB, sessA, secret)
	// A's row gets a ciphertext sealed for A's row with another token.
	other, _ := newInstallToken()
	sessA.SecretCiphertext, _ = sealInstallSecret(other, sessA, secret)
	for _, s := range []*registry.InstallSession{sessA, sessB} {
		if _, err := f.store.CreateInstallSession(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	for _, tok := range []string{tokA, tokB} {
		rec := do(t, f.h, "GET", "/i/"+tok, "", nil)
		if rec.Code != http.StatusInternalServerError || strings.Contains(rec.Body.String(), secret) || strings.Contains(rec.Body.String(), "#!") {
			t.Fatalf("foreign ciphertext served: %d %s", rec.Code, rec.Body)
		}
		if rec := do(t, f.h, "GET", "/i/"+tok, "", nil); rec.Code != http.StatusNotFound {
			t.Fatalf("session reusable: %d", rec.Code)
		}
	}
	f.assertNoSecret(t, secret)
}
