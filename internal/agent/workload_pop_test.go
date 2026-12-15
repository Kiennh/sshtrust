package agent

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"os"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

// wlVector is one entry of api/testdata/pop_vectors_workload.json. The private
// key in it is a test key (see the notice of that file).
type wlVector struct {
	Name             string   `json:"name"`
	Kind             string   `json:"kind"`
	Expect           string   `json:"expect"`
	Now              int64    `json:"now"`
	Ts               int64    `json:"ts"`
	Access           string   `json:"access"`
	Servers          []string `json:"servers"`
	VerifyPublicKey  string   `json:"verify_public_key"`
	SubjectPublicKey string   `json:"subject_public_key"`
	PrivateKeyPEM    string   `json:"proof_private_key_pem"`
	MessageHex       string   `json:"message_hex"`
	Proof            string   `json:"proof"`
}

func wlParseAuthorizedKey(t *testing.T, s string) ssh.PublicKey {
	t.Helper()
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(s))
	if err != nil {
		t.Fatalf("parse key: %v", err)
	}
	return pk
}

// wlSignerFromPEM loads the PKCS#8 P-256 key of a vector.
func wlSignerFromPEM(t *testing.T, pemText string) ssh.Signer {
	t.Helper()
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		t.Fatal("vector key is not PEM")
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse PKCS#8: %v", err)
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatalf("vector key is %T, want ECDSA", k)
	}
	s, err := ssh.NewSignerFromKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestWorkloadPoPVectors checks the shared vectors of the workload proof: the
// message is the one api.WorkloadSignMessage builds, accepted proofs verify and
// rejected ones do not. A proof made by this client (WorkloadKey.Proof) with the
// vector key must verify too, so the client and the CA agree on the message.
func TestWorkloadPoPVectors(t *testing.T) {
	raw, err := os.ReadFile("../api/testdata/pop_vectors_workload.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Vectors []wlVector `json:"vectors"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, v := range doc.Vectors {
		if v.Kind != "workload_sign" {
			continue
		}
		checked++
		t.Run(v.Name, func(t *testing.T) {
			verifyKey := wlParseAuthorizedKey(t, v.VerifyPublicKey)
			subject := wlParseAuthorizedKey(t, v.SubjectPublicKey)
			built := api.WorkloadSignMessage(v.Ts, v.Access, v.Servers, subject)
			// A reject vector carries the message it is checked against in
			// message_hex (its other fields keep the original values).
			msg := built
			if v.MessageHex != "" {
				if msg, err = hex.DecodeString(v.MessageHex); err != nil {
					t.Fatal(err)
				}
			}
			err = api.VerifyProof(verifyKey, msg, v.Ts, v.Proof, time.Unix(v.Now, 0))
			switch v.Expect {
			case "accept":
				if err != nil {
					t.Fatalf("accepted vector rejected: %v", err)
				}
				if !bytes.Equal(built, msg) {
					t.Fatalf("message_hex = %x, WorkloadSignMessage = %x", msg, built)
				}
				key := &WorkloadKey{signer: wlSignerFromPEM(t, v.PrivateKeyPEM)}
				if string(key.PublicKey().Marshal()) != string(subject.Marshal()) {
					t.Fatal("vector key does not match its subject key")
				}
				proof, err := key.Proof(v.Ts, v.Access, v.Servers)
				if err != nil {
					t.Fatal(err)
				}
				if err := api.VerifyProof(subject, built, v.Ts, proof, time.Unix(v.Now, 0)); err != nil {
					t.Fatalf("client proof does not verify: %v", err)
				}
			case "reject":
				if err == nil {
					t.Fatal("rejected vector accepted")
				}
			default:
				t.Fatalf("unknown expect %q", v.Expect)
			}
		})
	}
	if checked == 0 {
		t.Fatal("no workload_sign vector found")
	}
}

// TestWorkloadKeyProofCoversServersAndAccess: the proof of a run binds the access
// entry, the servers (order does not matter) and the key.
func TestWorkloadKeyProofCoversServersAndAccess(t *testing.T) {
	key, err := NewWorkloadKey()
	if err != nil {
		t.Fatal(err)
	}
	ts := time.Now().Unix()
	now := time.Unix(ts, 0)
	proof, err := key.Proof(ts, "web-deploy-staging", []string{"web-stg-2", "web-stg-1"})
	if err != nil {
		t.Fatal(err)
	}
	pub := key.PublicKey()
	ok := api.WorkloadSignMessage(ts, "web-deploy-staging", []string{"web-stg-1", "web-stg-2"}, pub)
	if err := api.VerifyProof(pub, ok, ts, proof, now); err != nil {
		t.Fatalf("server order must not matter: %v", err)
	}
	for name, msg := range map[string][]byte{
		"other access":  api.WorkloadSignMessage(ts, "web-deploy-prod", []string{"web-stg-1", "web-stg-2"}, pub),
		"other servers": api.WorkloadSignMessage(ts, "web-deploy-staging", []string{"web-stg-1"}, pub),
	} {
		if err := api.VerifyProof(pub, msg, ts, proof, now); err == nil {
			t.Fatalf("proof accepted for %s", name)
		}
	}
}
