// sshtrust-node: runs on each SSH server. Keeps the user CA key and the KRL
// in sync with sshtrust-ca so sshd can reject revoked certificates.
//
// The sync logic lives in internal/node (validated downloads, atomic writes).
//
// TODO(phase 1): host certificate renewal (POST /v1/hosts/sign with a host
// bootstrap token) as an additional step of node.Syncer once ca-backend
// defines the endpoint; principals file sync from config management.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"github.com/evgcorp/sshtrust/internal/node"
)

var version = "dev"

func main() {
	caURL := flag.String("ca", os.Getenv("SSHTRUST_CA_URL"), "sshtrust-ca base URL (https; env SSHTRUST_CA_URL)")
	dir := flag.String("dir", "/etc/ssh/sshtrust", "directory for the node's files; the defaults of -krl and -user-ca live here")
	krlPath := flag.String("krl", "", "RevokedKeys path (default <dir>/revoked.krl; version state in <path>.state)")
	caPath := flag.String("user-ca", "", "TrustedUserCAKeys path (default <dir>/user_ca.pub)")
	pin := flag.String("user-ca-fingerprint", os.Getenv("SSHTRUST_USER_CA_FINGERPRINT"),
		"pin: the downloaded user CA file must contain a key with this fingerprint, SHA256:... (env SSHTRUST_USER_CA_FINGERPRINT)")
	insecure := flag.Bool("insecure-dev", envBool("SSHTRUST_INSECURE_DEV"), "DEV ONLY: allow an http:// CA URL (env SSHTRUST_INSECURE_DEV=1)")
	every := flag.Duration("interval", time.Minute, "sync interval")
	once := flag.Bool("once", false, "sync once and exit (non-zero if any sync failed)")
	flag.Parse()
	if *krlPath == "" {
		*krlPath = filepath.Join(*dir, "revoked.krl")
	}
	if *caPath == "" {
		*caPath = filepath.Join(*dir, "user_ca.pub")
	}

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	u, err := node.ParseCAURL(*caURL, *insecure)
	if err != nil {
		log.Error("invalid -ca / SSHTRUST_CA_URL", "err", err)
		os.Exit(2)
	}
	if u.Scheme != "https" {
		log.Warn("DEV ONLY: CA URL is not https (-insecure-dev); the user CA key and KRL are fetched without transport protection", "url", *caURL)
	}
	if *every <= 0 {
		log.Error("-interval must be positive")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	log.Info("starting", "version", version, "ca", *caURL, "interval", every.String())
	s := node.NewSyncer(node.NewHTTPClient(20*time.Second), log, *caURL, *caPath, *krlPath)
	if *pin != "" {
		if err := s.PinUserCA(*pin); err != nil {
			log.Error("invalid -user-ca-fingerprint", "err", err)
			os.Exit(2)
		}
		log.Info("user CA pinned", "fingerprint", *pin)
	} else {
		log.Warn("user CA not pinned: trusting whatever the CA URL returns; set -user-ca-fingerprint SHA256:... (ssh-keygen -l -f user_ca.pub)")
	}
	if err := os.MkdirAll(filepath.Dir(*caPath), 0o755); err != nil {
		log.Error("cannot create directory", "path", filepath.Dir(*caPath), "err", err)
		os.Exit(2)
	}
	if err := os.MkdirAll(filepath.Dir(*krlPath), 0o755); err != nil {
		log.Error("cannot create directory", "path", filepath.Dir(*krlPath), "err", err)
		os.Exit(2)
	}

	failed := s.Run(ctx)
	if *once {
		if failed > 0 {
			os.Exit(1)
		}
		return
	}
	t := time.NewTicker(*every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s.Run(ctx)
		}
	}
}

func envBool(k string) bool {
	v, _ := strconv.ParseBool(os.Getenv(k))
	return v
}
