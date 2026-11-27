package server

import (
	"bytes"
	"errors"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/policy"
)

const (
	// maxPublicKeyLen bounds an authorized_keys line (device_public_key,
	// ssh_public_key): an ecdsa-sha2-nistp256 key is ~180 bytes; a little
	// room for a comment.
	maxPublicKeyLen = 1024
	// maxSignBody bounds a POST /v1/ssh/sign body (principals: 32 x 128 B).
	maxSignBody = 64 << 10
)

// parseP256Key parses exactly one authorized_keys line holding a plain
// ecdsa-sha2-nistp256 public key (policy.CheckKeyType: no certificate, no
// other algorithm), bounded in size before parsing (security review M1).
func parseP256Key(line string) (ssh.PublicKey, error) {
	if len(line) > maxPublicKeyLen {
		return nil, errors.New("key too long")
	}
	k, _, _, rest, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("more than one key")
	}
	if err := policy.CheckKeyType(k); err != nil {
		return nil, err
	}
	return k, nil
}
