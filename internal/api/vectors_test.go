package api_test

// Test vectors for proof-of-possession, consumed by the Swift client (apple/)
// to check that its EnrollMessage / SignMessage / HostSignMessage bytes and
// its proof verification match Go byte for byte.
//
// Layout: testdata/pop_vectors.json (schema described in the "notice" and in
// the vectorFile/popVector types below).
//
// Regenerate after an intentional change of the message format (which also
// means bumping the "-v1" suffix in types.go):
//
//	go test ./internal/api -run TestPoPVectors -update
//
// Keys are derived from fixed labels, so they never change. ECDSA signatures
// are randomized, so -update keeps an existing proof whenever it still
// verifies, and only signs again when it does not. A normal run never signs;
// it checks that the file matches what Go builds and that every stored proof
// gets the expected verdict.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

const (
	popVectorsPath   = "testdata/pop_vectors.json"
	popVectorsFormat = "sshtrust-pop-vectors-v1"
	popVectorsNotice = "KHOA TEST, KHONG DUNG O NOI KHAC. Moi private key trong file nay chi dung cho test " +
		"proof-of-possession. Sinh lai: go test ./internal/api -run TestPoPVectors -update"
	popVectorTS = int64(1767225600) // 2026-01-01T00:00:00Z

	popAccept = "accept"
	popReject = "reject"
)

var updatePoPVectors = flag.Bool("update", false, "regenerate testdata/pop_vectors.json (TestPoPVectors)")

// vectorFile is the top-level JSON document.
type vectorFile struct {
	Format  string      `json:"format"`
	Notice  string      `json:"notice"`
	Vectors []popVector `json:"vectors"`
}

// popVector is one case. Swift must do, for each vector:
//  1. Build the message from fields (or check message_hex matches) and compare bytes.
//  2. base64-decode proof, parse it as an SSH wire signature, and verify it with
//     verify_public_key over message_hex bytes, with ts and now (unix seconds).
//     Accept iff |now - ts| <= 120 s and the signature is valid and the expect
//     field says "accept".
type popVector struct {
	Name   string `json:"name"`
	Kind   string `json:"kind"`   // enroll | sign | host_sign | workload_sign
	Expect string `json:"expect"` // accept | reject
	Note   string `json:"note,omitempty"`
	// DerivedFrom names the vector whose message and proof this one reuses.
	DerivedFrom string `json:"derived_from,omitempty"`
	// MutatedOffset is the byte index (into the base message) that was incremented by 1.
	MutatedOffset *int `json:"mutated_offset,omitempty"`

	Now int64 `json:"now"` // unix seconds passed to VerifyProof
	TS  int64 `json:"ts"`  // timestamp that is part of the signed message

	DeviceID  string   `json:"device_id,omitempty"` // sign only
	Hostnames []string `json:"hostnames,omitempty"` // host_sign only
	// workload_sign only (pop_vectors_workload.json): the access entry name and
	// the server names exactly as the client lists them (the message sorts them).
	Access  string   `json:"access,omitempty"`
	Servers []string `json:"servers,omitempty"`

	// VerifyPublicKey is the key given to VerifyProof, authorized_keys format.
	VerifyPublicKey string `json:"verify_public_key"`
	// SubjectPublicKey is the SSH key being certified (sign only), authorized_keys format.
	SubjectPublicKey string `json:"subject_public_key,omitempty"`
	// ProofPrivateKeyPEM is TEST KEY ONLY. It is the key that produced the proof.
	ProofPrivateKeyPEM string `json:"proof_private_key_pem"`

	MessageHex string `json:"message_hex"` // exact bytes of EnrollMessage / SignMessage / HostSignMessage
	Proof      string `json:"proof"`       // base64(ssh.Marshal(*ssh.Signature))
}

// popTestKey derives a fixed ECDSA P-256 key from a label. Test use only.
func popTestKey(t testing.TB, label string) *ecdsa.PrivateKey {
	t.Helper()
	seed := sha256.Sum256([]byte("sshtrust-pop-vectors-v1/" + label))
	k, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), seed[:])
	if err != nil {
		t.Fatalf("derive key %q: %v", label, err)
	}
	return k
}

func popKeyPEM(t testing.TB, k *ecdsa.PrivateKey) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func popPub(t testing.TB, k *ecdsa.PrivateKey) ssh.PublicKey {
	t.Helper()
	s, err := ssh.NewSignerFromKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return s.PublicKey()
}

func authLine(pub ssh.PublicKey) string {
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
}

// popSpec describes one vector. Positive specs (derivedFrom == "") build a
// message and sign it. Derived specs reuse another vector's message and proof
// and change one thing: time, verify key, one message byte, or the proof text.
type popSpec struct {
	name, kind, expect, note string

	// Positive specs.
	now       int64
	deviceID  string
	hostnames []string
	access    string   // workload_sign
	servers   []string // workload_sign
	verify    ssh.PublicKey
	subject   ssh.PublicKey
	signer    *ecdsa.PrivateKey

	// Derived specs.
	derivedFrom string
	mutateOn    string                    // increment the last byte of the first occurrence of this text
	overrideNow int64                     // 0 = keep base
	overrideKey ssh.PublicKey             // nil = keep base verify key
	proofOf     func(proof string) string // nil = keep base proof
}

func popSpecs(t testing.TB) []popSpec {
	t.Helper()
	device := popTestKey(t, "device")
	host := popTestKey(t, "host")
	other := popTestKey(t, "other-device")
	subject := popTestKey(t, "ssh-subject")

	devPub := popPub(t, device)
	hostPub := popPub(t, host)
	otherPub := popPub(t, other)
	subPub := popPub(t, subject)

	ts := popVectorTS
	fresh := ts + 30
	skew := int64(api.MaxClockSkew / time.Second) // 120
	hostnames := []string{"db1.prod.evg.internal", "10.0.0.5"}

	return []popSpec{
		// ---- positive ----
		{name: "enroll-accept", kind: "enroll", expect: popAccept, now: fresh,
			verify: devPub, signer: device,
			note: "EnrollMessage signed by the device key"},
		{name: "sign-accept", kind: "sign", expect: popAccept, now: fresh,
			deviceID: "d-7f3a", verify: devPub, subject: subPub, signer: device,
			note: "SignMessage: device key signs the SSH key to certify"},
		{name: "host-sign-accept", kind: "host_sign", expect: popAccept, now: fresh,
			hostnames: hostnames, verify: hostPub, signer: host,
			note: "HostSignMessage: host key signs the hostnames and its own public key"},

		// ---- time boundaries (same message and proof as sign-accept) ----
		{name: "sign-accept-skew-edge", derivedFrom: "sign-accept", expect: popAccept,
			overrideNow: ts + skew,
			note:        "now = ts + MaxClockSkew exactly: still accepted"},
		{name: "sign-reject-stale", derivedFrom: "sign-accept", expect: popReject,
			overrideNow: ts + skew + 1,
			note:        "now = ts + MaxClockSkew + 1s: rejected"},
		{name: "sign-reject-future", derivedFrom: "sign-accept", expect: popReject,
			overrideNow: ts - skew - 1,
			note:        "ts is more than MaxClockSkew ahead of now: rejected"},

		// ---- one byte changed in the message ----
		{name: "sign-reject-device-id-byte", derivedFrom: "sign-accept", expect: popReject,
			mutateOn: "d-7f3a",
			note:     "device id changed from d-7f3a to d-7f3b (1 byte)"},
		{name: "enroll-reject-ts-byte", derivedFrom: "enroll-accept", expect: popReject,
			mutateOn: strconv.FormatInt(ts, 10),
			note:     "ts field changed from ...600 to ...601 (1 byte); proof no longer matches"},
		{name: "host-sign-reject-hostname-byte", derivedFrom: "host-sign-accept", expect: popReject,
			mutateOn: "db1",
			note:     "first hostname changed from db1 to db2 (1 byte)"},

		// ---- wrong key ----
		{name: "sign-reject-wrong-key", derivedFrom: "sign-accept", expect: popReject,
			overrideKey: otherPub,
			note:        "same message and proof, verified with another device key"},

		// ---- malformed proof ----
		{name: "sign-reject-proof-not-base64", derivedFrom: "sign-accept", expect: popReject,
			proofOf: func(p string) string { return "!!" + p },
			note:    "proof text is not base64"},
		{name: "sign-reject-proof-trailing-byte", derivedFrom: "sign-accept", expect: popReject,
			proofOf: func(p string) string {
				raw, err := base64.StdEncoding.DecodeString(p)
				if err != nil {
					panic(err) // the base proof is always valid base64
				}
				return base64.StdEncoding.EncodeToString(append(raw, 0))
			},
			note: "one extra trailing byte after the SSH signature"},
	}
}

// popMessage builds the message for a positive spec.
func popMessage(s popSpec) []byte {
	switch s.kind {
	case "enroll":
		return api.EnrollMessage(popVectorTS, s.verify)
	case "sign":
		return api.SignMessage(popVectorTS, s.deviceID, s.subject)
	case "host_sign":
		return api.HostSignMessage(popVectorTS, s.hostnames, s.verify)
	case "workload_sign":
		return api.WorkloadSignMessage(popVectorTS, s.access, s.servers, s.subject)
	}
	panic("unknown kind " + s.kind)
}

// buildPoPVectors returns the vectors Go produces. When sign is false, proofs
// are copied from existing and never created.
func buildPoPVectors(t testing.TB, existing map[string]string, sign bool) []popVector {
	t.Helper()
	return buildVectorsFor(t, popSpecs(t), existing, sign)
}

// buildVectorsFor is buildPoPVectors for an explicit spec list.
func buildVectorsFor(t testing.TB, specs []popSpec, existing map[string]string, sign bool) []popVector {
	t.Helper()
	byName := map[string]popVector{}
	var out []popVector

	for _, s := range specs {
		var v popVector
		if s.derivedFrom == "" {
			msg := popMessage(s)
			proof := existing[s.name]
			if sign && api.VerifyProof(s.verify, msg, popVectorTS, proof, time.Unix(s.now, 0)) != nil {
				signer, err := ssh.NewSignerFromKey(s.signer)
				if err != nil {
					t.Fatal(err)
				}
				proof, err = api.Prove(signer, msg)
				if err != nil {
					t.Fatal(err)
				}
			}
			v = popVector{
				Name:               s.name,
				Kind:               s.kind,
				Expect:             s.expect,
				Note:               s.note,
				Now:                s.now,
				TS:                 popVectorTS,
				DeviceID:           s.deviceID,
				Hostnames:          s.hostnames,
				Access:             s.access,
				Servers:            s.servers,
				VerifyPublicKey:    authLine(s.verify),
				ProofPrivateKeyPEM: popKeyPEM(t, s.signer),
				MessageHex:         hex.EncodeToString(msg),
				Proof:              proof,
			}
			if s.subject != nil {
				v.SubjectPublicKey = authLine(s.subject)
			}
		} else {
			base, ok := byName[s.derivedFrom]
			if !ok {
				t.Fatalf("%s: unknown base %q", s.name, s.derivedFrom)
			}
			msg, err := hex.DecodeString(base.MessageHex)
			if err != nil {
				t.Fatal(err)
			}
			var off *int
			if s.mutateOn != "" {
				i := bytes.Index(msg, []byte(s.mutateOn))
				if i < 0 {
					t.Fatalf("%s: %q not found in base message", s.name, s.mutateOn)
				}
				idx := i + len(s.mutateOn) - 1
				msg[idx]++
				off = &idx
			}
			v = base
			v.Name = s.name
			v.Expect = s.expect
			v.Note = s.note
			v.DerivedFrom = s.derivedFrom
			v.MutatedOffset = off
			v.MessageHex = hex.EncodeToString(msg)
			if s.overrideNow != 0 {
				v.Now = s.overrideNow
			}
			if s.overrideKey != nil {
				v.VerifyPublicKey = authLine(s.overrideKey)
			}
			if s.proofOf != nil {
				v.Proof = s.proofOf(base.Proof)
			}
		}
		byName[v.Name] = v
		out = append(out, v)
	}
	return out
}

// withoutProof returns a copy with the signature cleared, for comparison.
// Signatures are randomized, so they are checked by VerifyProof instead.
func withoutProof(v popVector) popVector {
	v.Proof = ""
	return v
}

func loadPoPFile(t testing.TB, path string) (vectorFile, bool) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return vectorFile{}, false
	}
	if err != nil {
		t.Fatal(err)
	}
	var f vectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return f, true
}

func TestPoPVectors(t *testing.T) {
	checkVectorFile(t, popVectorsPath, popSpecs(t))
}

// checkVectorFile verifies (or, with -update, regenerates) one vector file
// against its specs.
func checkVectorFile(t *testing.T, path string, specs []popSpec) {
	t.Helper()
	existing := map[string]string{}
	if f, ok := loadPoPFile(t, path); ok {
		for _, v := range f.Vectors {
			existing[v.Name] = v.Proof
		}
	} else if !*updatePoPVectors {
		t.Fatalf("%s missing; run: go test ./internal/api -run TestPoPVectors -update", path)
	}

	want := buildVectorsFor(t, specs, existing, *updatePoPVectors)

	if *updatePoPVectors {
		doc := vectorFile{Format: popVectorsFormat, Notice: popVectorsNotice, Vectors: want}
		raw, err := json.MarshalIndent(doc, "", "  ")
		if err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, append(raw, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s (%d vectors)", path, len(want))
	}

	got, ok := loadPoPFile(t, path)
	if !ok {
		t.Fatalf("%s not found", path)
	}
	if got.Format != popVectorsFormat {
		t.Fatalf("format = %q, want %q", got.Format, popVectorsFormat)
	}
	if got.Notice != popVectorsNotice {
		t.Errorf("notice differs from the generator; regenerate with -update")
	}
	if len(got.Vectors) != len(want) {
		t.Fatalf("file has %d vectors, generator has %d; regenerate with -update", len(got.Vectors), len(want))
	}

	rejects := 0
	for i := range want {
		w, g := withoutProof(want[i]), withoutProof(got.Vectors[i])
		if !reflect.DeepEqual(w, g) {
			t.Errorf("vector %q differs from generator output; regenerate with -update\n got: %+v\nwant: %+v", g.Name, g, w)
		}
		v := got.Vectors[i]
		if v.Expect == popReject {
			rejects++
		}
		verify := parseKey(t, v.VerifyPublicKey)
		msg, err := hex.DecodeString(v.MessageHex)
		if err != nil {
			t.Errorf("%s: message_hex: %v", v.Name, err)
			continue
		}
		err = api.VerifyProof(verify, msg, v.TS, v.Proof, time.Unix(v.Now, 0))
		switch v.Expect {
		case popAccept:
			if err != nil {
				t.Errorf("%s: expected accept, got %v", v.Name, err)
			}
		case popReject:
			if err == nil {
				t.Errorf("%s: expected reject, got accept", v.Name)
			}
		default:
			t.Errorf("%s: unknown expect %q", v.Name, v.Expect)
		}
	}
	if rejects == 0 {
		t.Error("vector file has no negative vector")
	}
}
