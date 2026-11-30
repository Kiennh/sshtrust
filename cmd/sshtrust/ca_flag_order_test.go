package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// --ca is a flag of the command: it is accepted after the command name. A
// leading --ca is refused with the right form in the message.
func TestCAFlagComesAfterTheCommand(t *testing.T) {
	root, _ := twoProfilesRoot(t)
	if code, _, errw := runIn(t, root, "status", "--ca", "nope"); code != 2 || !strings.Contains(errw, "không có CA") {
		t.Fatalf("--ca after the command must be parsed: %d %s", code, errw)
	}
	var out, errw bytes.Buffer
	t.Setenv("SSHTRUST_HOME", root)
	if code := run(context.Background(), []string{"--ca", "a", "status"}, &out, &errw); code != 2 || !strings.Contains(errw.String(), "sshtrust <lệnh> --ca <tên>") {
		t.Fatalf("leading --ca must be refused with the right form: %d %s", code, errw.String())
	}
}
