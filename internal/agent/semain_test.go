package agent

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/evgcorp/sshtrust/internal/agent/sefake"
	"github.com/evgcorp/sshtrust/internal/i18n"
)

// TestMain lets this test binary double as the `sshtrust-se` helper: when
// SSHTRUST_FAKE_SE=1 it speaks the helper protocol (see package sefake)
// instead of running tests. fakeSE points SSHTRUST_SE_HELPER at the binary.
func TestMain(m *testing.M) {
	// Existing tests assert the Vietnamese compatibility catalog explicitly.
	i18n.SetLanguage("vi")
	if os.Getenv("SSHTRUST_FAKE_SE") == "1" {
		os.Exit(sefake.Run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	os.Exit(m.Run())
}

// fakeSE installs the fake helper for this test and returns the file that
// logs every helper invocation (one line each).
func fakeSE(t *testing.T) (logFile string) {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	logFile = filepath.Join(t.TempDir(), "se.log")
	t.Setenv("SSHTRUST_FAKE_SE", "1")
	t.Setenv("SSHTRUST_FAKE_SE_LOG", logFile)
	t.Setenv(SEHelperEnv, exe)
	for _, k := range []string{"SSHTRUST_FAKE_SE_AVAILABLE", "SSHTRUST_FAKE_SE_FAIL", "SSHTRUST_FAKE_SE_BAD", "SSHTRUST_FAKE_SE_SLEEP", KeyProtectionEnv} {
		t.Setenv(k, "")
	}
	return logFile
}

func readLog(t *testing.T, p string) string {
	t.Helper()
	b, _ := os.ReadFile(p)
	return string(b)
}
