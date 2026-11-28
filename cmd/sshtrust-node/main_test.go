package main

import (
	"strings"
	"testing"
)

// L6: the env secret warning must say that Unsetenv does not hide the secret
// and point to the file option.
func TestEnvSecretWarning(t *testing.T) {
	msg := envSecretWarning()
	for _, want := range []string{"/proc/<pid>/environ", "-client-secret-file", "0600"} {
		if !strings.Contains(msg, want) {
			t.Errorf("warning %q does not mention %q", msg, want)
		}
	}
}
