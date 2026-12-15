package api_test

// Test vectors for WorkloadSignMessage (sshtrust-workload-sign-v1), kept in
// their own file, testdata/pop_vectors_workload.json, so the Swift package that
// consumes pop_vectors.json (mobile does not call the workload endpoints) and
// the Makefile check that keeps its copy identical are not affected.
//
// Regenerate: go test ./internal/api -run 'TestPoPVectors|TestWorkloadPoPVectors' -update
// (the same rules as pop_vectors.json: fixed keys, proofs kept while they still verify).

import (
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/evgcorp/sshtrust/internal/api"
)

const workloadVectorsPath = "testdata/pop_vectors_workload.json"

func workloadPoPSpecs(t testing.TB) []popSpec {
	t.Helper()
	eph := popTestKey(t, "workload-ephemeral")
	other := popTestKey(t, "workload-other")
	ephPub := popPub(t, eph)
	otherPub := popPub(t, other)
	ts := popVectorTS
	fresh := ts + 30
	skew := int64(api.MaxClockSkew / time.Second)
	access := "web-deploy-staging"
	// Deliberately NOT sorted: the message sorts the servers itself.
	servers := []string{"web-stg-2", "web-stg-1"}
	return []popSpec{
		{name: "workload-sign-accept", kind: "workload_sign", expect: popAccept, now: fresh,
			access: access, servers: servers, verify: ephPub, subject: ephPub, signer: eph,
			note: "WorkloadSignMessage: the ephemeral key signs access, sorted servers and its own fingerprint; servers are listed unsorted on purpose"},
		{name: "workload-sign-accept-skew-edge", derivedFrom: "workload-sign-accept", expect: popAccept,
			overrideNow: ts + skew, note: "now = ts + MaxClockSkew exactly: still accepted"},
		{name: "workload-sign-reject-stale", derivedFrom: "workload-sign-accept", expect: popReject,
			overrideNow: ts + skew + 1, note: "now = ts + MaxClockSkew + 1s: rejected"},
		{name: "workload-sign-reject-future", derivedFrom: "workload-sign-accept", expect: popReject,
			overrideNow: ts - skew - 1, note: "ts is more than MaxClockSkew ahead of now: rejected"},
		{name: "workload-sign-reject-access-byte", derivedFrom: "workload-sign-accept", expect: popReject,
			mutateOn: access, note: "access changed from web-deploy-staging to web-deploy-staginh (1 byte)"},
		{name: "workload-sign-reject-server-byte", derivedFrom: "workload-sign-accept", expect: popReject,
			mutateOn: "web-stg-1", note: "a server changed from web-stg-1 to web-stg-2 (1 byte): a server swapped after signing"},
		{name: "workload-sign-reject-fingerprint-byte", derivedFrom: "workload-sign-accept", expect: popReject,
			mutateOn: ssh.FingerprintSHA256(ephPub)[:12], note: "one byte of the key fingerprint changed"},
		{name: "workload-sign-reject-wrong-key", derivedFrom: "workload-sign-accept", expect: popReject,
			overrideKey: otherPub, note: "same message and proof, verified with another key"},
	}
}

func TestWorkloadPoPVectors(t *testing.T) {
	checkVectorFile(t, workloadVectorsPath, workloadPoPSpecs(t))
}

// The message is independent of the order servers are listed, and cannot be
// confused with the human sign message or another workload's message.
func TestWorkloadSignMessageProperties(t *testing.T) {
	pub := popPub(t, popTestKey(t, "workload-ephemeral"))
	other := popPub(t, popTestKey(t, "workload-other"))
	a := api.WorkloadSignMessage(1, "acc", []string{"b", "a"}, pub)
	if string(a) != string(api.WorkloadSignMessage(1, "acc", []string{"a", "b"}, pub)) {
		t.Fatal("server order changes the message")
	}
	want := "sshtrust-workload-sign-v1\n1\nacc\na,b\n" + ssh.FingerprintSHA256(pub)
	if string(a) != want {
		t.Fatalf("message %q, want %q", a, want)
	}
	for name, m := range map[string][]byte{
		"other access":  api.WorkloadSignMessage(1, "acd", []string{"a", "b"}, pub),
		"other server":  api.WorkloadSignMessage(1, "acc", []string{"a", "c"}, pub),
		"fewer servers": api.WorkloadSignMessage(1, "acc", []string{"a"}, pub),
		"other ts":      api.WorkloadSignMessage(2, "acc", []string{"a", "b"}, pub),
		"other key":     api.WorkloadSignMessage(1, "acc", []string{"a", "b"}, other),
		"human sign":    api.SignMessage(1, "acc", pub),
	} {
		if string(m) == string(a) {
			t.Errorf("%s yields the same message", name)
		}
	}
	// The caller's slice is not reordered.
	in := []string{"b", "a"}
	api.WorkloadSignMessage(1, "acc", in, pub)
	if in[0] != "b" {
		t.Fatal("WorkloadSignMessage sorted the caller's slice")
	}
}

func TestWorkloadKeyIDAndFingerprint(t *testing.T) {
	pub := popPub(t, popTestKey(t, "workload-ephemeral"))
	fp := api.WorkloadKeyFP16(pub)
	if len(fp) != 16 {
		t.Fatalf("fp16 %q", fp)
	}
	if got := api.WorkloadKeyID("web-deploy", pub); got != "wl-web-deploy@"+fp {
		t.Fatalf("key id %q", got)
	}
	if got := api.WorkloadForceCommand("deploy-web", 3); got != "/usr/local/bin/sshtrust-node exec deploy-web@3" {
		t.Fatalf("force command %q", got)
	}
}
