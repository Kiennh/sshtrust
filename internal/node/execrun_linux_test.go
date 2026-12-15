//go:build linux

package node

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"
)

// helperNodeEnv marks the re-executed test binary that plays sshtrust-node.
const helperNodeEnv = "SSHTRUST_TEST_NODE_HELPER"

// TestChildDiesWithNode: a child started by runChild is killed by the kernel
// when the node dies without any chance to clean up (SIGKILL here). The helper is
// this test binary; it runs `sh -c 'echo $$; exec sleep 30'` through runChild and
// prints the child's pid.
func TestChildDiesWithNode(t *testing.T) {
	if os.Getenv(helperNodeEnv) == "1" {
		argv := []string{"/bin/sh", "-c", "echo $$; exec sleep 30"}
		_, _, _ = runChild(context.Background(), argv, DefaultChildEnv(), nil, os.Stdout, os.Stderr, -1)
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestChildDiesWithNode$")
	cmd.Env = append(os.Environ(), helperNodeEnv+"=1")
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Kill(); _ = cmd.Wait() })

	line, err := bufio.NewReader(stdout).ReadString('\n')
	if err != nil {
		t.Fatalf("helper printed no pid: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(line))
	if err != nil {
		t.Fatalf("pid line %q: %v", line, err)
	}
	if !processAlive(pid) {
		t.Fatalf("child %d is not running before the node dies", pid)
	}
	// The node dies without running any of its code.
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()

	deadline := time.Now().Add(5 * time.Second)
	for processAlive(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("child %d outlived its node (no Pdeathsig)", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// processAlive is false for a process that is gone or a zombie (it has exited and will not run again).
func processAlive(pid int) bool {
	b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return false
	}
	// The state is the first field after the ")" that closes the command name.
	s := string(b)
	i := strings.LastIndexByte(s, ')')
	if i < 0 || i+2 >= len(s) {
		return false
	}
	return s[i+2] != 'Z'
}
