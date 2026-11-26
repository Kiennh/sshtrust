package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/evgcorp/sshtrust/internal/agent"
	"github.com/evgcorp/sshtrust/internal/api"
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

// Indirections so tests never touch the OS keychain or spawn real processes.
var (
	newTokenStore = agent.DefaultTokenStore
	spawnRefresh  = spawnBackgroundRefresh
)

// runComplete is the hidden `__complete <words...>`. It reads only local
// files (server cache; for the admin branch a cached or short-timeout lookup),
// never prints an error, never panics out, and always exits 0 so that a broken
// setup can never hang or spam the user's shell.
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
	if cfg.CAURL != "" && cfg.Issuer != "" {
		ad := adminLookup{dir: dir, cfg: cfg}
		data.AdminServers = func() []api.ServerResponse {
			return adminGet(ad, "servers", func(ctx context.Context, c *agent.CAClient, t string) ([]api.ServerResponse, error) {
				return c.AdminServers(ctx, t)
			})
		}
		data.AdminDevices = func() []api.DeviceResponse {
			return adminGet(ad, "devices", func(ctx context.Context, c *agent.CAClient, t string) ([]api.DeviceResponse, error) {
				return c.AdminDevices(ctx, t, "", "")
			})
		}
		data.AdminGrants = func() []api.GrantResponse {
			return adminGet(ad, "grants", func(ctx context.Context, c *agent.CAClient, t string) ([]api.GrantResponse, error) {
				return c.AdminGrants(ctx, t, "", "", "")
			})
		}
		data.AdminUsers = func() []api.UserSummary {
			return adminGet(ad, "users", func(ctx context.Context, c *agent.CAClient, t string) ([]api.UserSummary, error) {
				return c.AdminUsers(ctx, t)
			})
		}
	}
	for _, c := range agent.Complete(commandTree(), args, data) {
		if c.Desc != "" {
			fmt.Fprintf(out, "%s\t%s\n", c.Value, c.Desc)
		} else {
			fmt.Fprintln(out, c.Value)
		}
	}
}

// adminLookup fetches admin lists for completion: from a 60-second cache, or
// from the CA with a 1-second timeout using the stored access token only (no
// refresh, no login). Any failure (not an admin, token expired, offline)
// simply yields no suggestions.
type adminLookup struct {
	dir string
	cfg *clientConfig
}

func adminGet[T any](l adminLookup, kind string, fetch func(context.Context, *agent.CAClient, string) (T, error)) T {
	var v T
	now := time.Now()
	if raw, ok := agent.LoadAdminCache(l.dir, kind, now); ok && json.Unmarshal(raw, &v) == nil {
		return v
	}
	login := &agent.Login{Issuer: l.cfg.Issuer, ClientID: l.cfg.ClientID, Dir: l.dir, Store: newTokenStore(l.dir)}
	tok, err := login.CachedToken()
	if err != nil {
		return v
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	got, err := fetch(ctx, &agent.CAClient{BaseURL: strings.TrimRight(l.cfg.CAURL, "/")}, tok)
	if err != nil {
		return v
	}
	_ = agent.SaveAdminCache(l.dir, kind, got, now)
	return got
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
