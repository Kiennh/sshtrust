// sshtrust-node: runs on each SSH server. Keeps the user CA key and the KRL
// in sync with sshtrust-ca so sshd can reject revoked certificates.
//
// TODO(phase 1): host certificate renewal (POST /v1/hosts/sign with a host
// bootstrap token), principals file sync from config management.
package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	caURL := flag.String("ca", os.Getenv("SSHTRUST_CA_URL"), "sshtrust-ca base URL")
	krlPath := flag.String("krl", "/etc/ssh/sshtrust.krl", "RevokedKeys path")
	caPath := flag.String("user-ca", "/etc/ssh/sshtrust_user_ca.pub", "TrustedUserCAKeys path")
	every := flag.Duration("interval", time.Minute, "sync interval")
	once := flag.Bool("once", false, "sync once and exit")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if *caURL == "" {
		log.Error("missing -ca / SSHTRUST_CA_URL")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := &http.Client{Timeout: 20 * time.Second}
	sync := func() {
		for path, url := range map[string]string{
			*caPath:  *caURL + "/v1/ca/user.pub",
			*krlPath: *caURL + "/v1/krl",
		} {
			changed, err := fetchAtomic(ctx, client, url, path)
			if err != nil {
				// Keep the previous file: a stale KRL is safer than none, and
				// short cert TTLs bound the exposure.
				log.Error("sync failed", "url", url, "err", err)
				continue
			}
			if changed {
				log.Info("updated", "path", path)
			}
		}
	}

	sync()
	if *once {
		return
	}
	t := time.NewTicker(*every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sync()
		}
	}
}

// fetchAtomic downloads url and replaces path via rename if content changed.
// sshd re-reads RevokedKeys/TrustedUserCAKeys on each connection: no reload needed.
func fetchAtomic(ctx context.Context, c *http.Client, url, path string) (bool, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	resp, err := c.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false, fmt.Errorf("status %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		return false, err
	}
	if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, b) {
		return false, nil
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".sshtrust-*")
	if err != nil {
		return false, err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return false, err
	}
	if err := tmp.Close(); err != nil {
		return false, err
	}
	return true, os.Rename(tmp.Name(), path)
}
