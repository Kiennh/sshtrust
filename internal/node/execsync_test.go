package node

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// With workload access off the CA answers 404 workload_disabled: the profiles
// already on disk are removed (no exec may run), and the sync counts as done so
// the installer's trial sync does not fail on every server where the feature is off.
func TestExecProfilesSyncerWorkloadDisabledRemovesProfiles(t *testing.T) {
	dir := t.TempDir()
	ca, url := execTestCA(t, http.StatusOK, oneProfileBody)
	if err := (&ExecProfilesSyncer{CA: ca, Log: quiet(), URL: url, Dir: dir}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	ca2, url2 := execTestCA(t, http.StatusNotFound, `{"error":"workload_disabled"}`)
	if err := (&ExecProfilesSyncer{CA: ca2, Log: quiet(), URL: url2, Dir: dir}).Run(context.Background()); err != nil {
		t.Fatalf("404 must be a clean sync: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "deploy-web@1.json")); !os.IsNotExist(err) {
		t.Fatalf("profile still on disk after workload_disabled: %v", err)
	}
}

// Any other HTTP failure (here 503 from an outage) keeps the files: the node
// keeps its last state when the CA is down.
func TestExecProfilesSyncerOutageKeepsFiles(t *testing.T) {
	dir := t.TempDir()
	ca, url := execTestCA(t, http.StatusOK, oneProfileBody)
	if err := (&ExecProfilesSyncer{CA: ca, Log: quiet(), URL: url, Dir: dir}).Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	ca2, url2 := execTestCA(t, http.StatusServiceUnavailable, "down")
	if err := (&ExecProfilesSyncer{CA: ca2, Log: quiet(), URL: url2, Dir: dir}).Run(context.Background()); err == nil {
		t.Fatal("503 must be reported")
	}
	if _, err := os.Stat(filepath.Join(dir, "deploy-web@1.json")); err != nil {
		t.Fatalf("profile removed during an outage: %v", err)
	}
}
