package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
)

// cmdCompletion prints the completion script for a shell.
func cmdCompletion(out io.Writer, p *agent.Parsed) error {
	if len(p.Pos) != 1 {
		return errUsage{"dùng: sshtrust completion bash|zsh|fish|powershell (xem `sshtrust completion --help` để biết cách cài)"}
	}
	s, err := agent.CompletionScript(p.Pos[0], commandTree(), progName)
	if err != nil {
		return errUsage{err.Error()}
	}
	_, err = io.WriteString(out, s)
	return err
}

// spawnRefresh is an indirection so tests never spawn real processes.
var spawnRefresh = spawnBackgroundRefresh

// runComplete is the hidden `__complete <words...>`. It reads only local
// files (the server cache), never prints an error, never panics out, and
// always exits 0 so that a broken setup can never hang or spam the user's shell.
func runComplete(dir string, args []string, out io.Writer) {
	defer func() { _ = recover() }()
	cfg := readConfig(dir)
	data := agent.CompleteData{Now: time.Now()}
	cache, _ := agent.LoadServerCache(dir, cfg.CAURL)
	if cache != nil {
		data.Servers = cache.Servers
	}
	if !cache.Fresh(data.Now, agent.CacheTTL) && cfg.CAURL != "" {
		spawnRefresh(dir)
	}
	for _, c := range agent.Complete(commandTree(), args, data) {
		if c.Desc != "" {
			fmt.Fprintf(out, "%s\t%s\n", c.Value, c.Desc)
		} else {
			fmt.Fprintln(out, c.Value)
		}
	}
}

// spawnBackgroundRefresh starts `sshtrust __refresh` detached, at most once per
// minute, so the next <TAB> sees fresh data. It waits for nothing and reports
// nothing.
func spawnBackgroundRefresh(dir string) {
	marker := filepath.Join(dir, ".refresh")
	if st, err := os.Stat(marker); err == nil && time.Since(st.ModTime()) < time.Minute {
		return
	}
	exe, err := os.Executable()
	if err != nil {
		return
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		return
	}
	_ = os.Chtimes(marker, time.Now(), time.Now())
	cmd := exec.Command(exe, "__refresh")
	cmd.Env = os.Environ()
	detach(cmd)
	if cmd.Start() == nil {
		_ = cmd.Process.Release()
	}
}
