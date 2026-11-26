// sshtrust-node: runs on each SSH server. Keeps the user CA key and the KRL
// in sync with sshtrust-ca so sshd can reject revoked certificates.
//
// The sync logic lives in internal/node (validated downloads, atomic writes).
//
// Optional, enabled by configuring the node's Keycloak service account
// (client credentials): sync of AuthorizedPrincipalsFile content from
// GET /v1/node/principals, and shipping of sshd login events to
// POST /v1/node/events (-ship-logins).
//
// TODO(phase 1): host certificate renewal (POST /v1/hosts/sign) as an
// additional step using the same token source.
package main

import (
	"context"
	"flag"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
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
		"pin: every key in the downloaded user CA file must match one of these SHA256:... fingerprints (comma/space separated, several for CA rotation), else the file is rejected (env SSHTRUST_USER_CA_FINGERPRINT)")
	insecure := flag.Bool("insecure-dev", envBool("SSHTRUST_INSECURE_DEV"), "DEV ONLY: allow an http:// CA URL (env SSHTRUST_INSECURE_DEV=1)")
	every := flag.Duration("interval", time.Minute, "sync interval")
	once := flag.Bool("once", false, "sync once and exit (non-zero if any sync failed)")

	tokenURL := flag.String("token-url", os.Getenv("SSHTRUST_TOKEN_URL"),
		"Keycloak token endpoint for the node's service account, https://.../realms/<realm>/protocol/openid-connect/token (env SSHTRUST_TOKEN_URL)")
	clientID := flag.String("client-id", os.Getenv("SSHTRUST_CLIENT_ID"), "Keycloak client ID of this node, e.g. sshtrust-node-db1-prod (env SSHTRUST_CLIENT_ID)")
	secretFile := flag.String("client-secret-file", os.Getenv("SSHTRUST_CLIENT_SECRET_FILE"),
		"file holding the client secret (env SSHTRUST_CLIENT_SECRET_FILE); alternatively env SSHTRUST_CLIENT_SECRET. There is deliberately no flag for the secret itself")
	principalsDir := flag.String("principals-dir", "", "directory for AuthorizedPrincipalsFile files (default <dir>/principals); synced only when the client credentials are configured")
	server := flag.String("server", os.Getenv("SSHTRUST_SERVER"), "name of the server this host is (env SSHTRUST_SERVER). Principals of different servers are never merged: if the CA lists several servers for this client this flag is required (the CA normally binds a client to one server); a name the CA does not list is an error and leaves the files untouched")
	ship := flag.Bool("ship-logins", envBool("SSHTRUST_SHIP_LOGINS"), "send sshd login events to the CA (env SSHTRUST_SHIP_LOGINS=1); needs the client credentials and sshd LogLevel VERBOSE")
	authLog := flag.String("auth-log", os.Getenv("SSHTRUST_AUTH_LOG"), "read login events from this syslog file, e.g. /var/log/auth.log (env SSHTRUST_AUTH_LOG); default: journald")
	journalUnit := flag.String("journal-unit", envDefault("SSHTRUST_JOURNAL_UNIT", "ssh"), "systemd unit of sshd for journald (ssh on Debian/Ubuntu, sshd on RHEL; env SSHTRUST_JOURNAL_UNIT)")
	shipState := flag.String("ship-state", "", "file remembering how far the log was shipped (default <dir>/ship.state)")
	flag.Parse()
	if *principalsDir == "" {
		*principalsDir = filepath.Join(*dir, "principals")
	}
	if *shipState == "" {
		*shipState = filepath.Join(*dir, "ship.state")
	}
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

	// Optional service-account features (principals, login events).
	var ca *node.CAClient
	secret := os.Getenv("SSHTRUST_CLIENT_SECRET")
	_ = os.Unsetenv("SSHTRUST_CLIENT_SECRET")
	if *tokenURL != "" || *clientID != "" || *secretFile != "" || secret != "" {
		var secretFn node.SecretFunc
		switch {
		case *secretFile != "":
			secretFn = node.SecretFromFile(*secretFile)
			if fi, err := os.Stat(*secretFile); err == nil && fi.Mode().Perm()&0o077 != 0 {
				log.Warn("client secret file is readable by group/others; chmod 0600", "path", *secretFile, "mode", fi.Mode().Perm().String())
			}
		case secret != "":
			secretFn = node.SecretFromValue(secret)
		}
		if *tokenURL == "" || *clientID == "" || secretFn == nil {
			log.Error("incomplete client credentials: need -token-url, -client-id and a secret (-client-secret-file or env SSHTRUST_CLIENT_SECRET)")
			os.Exit(2)
		}
		tu, err := node.ParseTokenURL(*tokenURL, *insecure)
		if err != nil {
			log.Error("invalid -token-url", "err", err)
			os.Exit(2)
		}
		hc := node.NewHTTPClient(20 * time.Second)
		ca = &node.CAClient{HTTP: hc, Tokens: &node.TokenSource{Client: hc, TokenURL: tu.String(), ClientID: *clientID, Secret: secretFn}}
		log.Info("service account configured: syncing principals", "client_id", *clientID, "principals_dir", *principalsDir)
	} else {
		log.Info("no client credentials configured: principals are not synced and logins are not shipped")
	}
	if *ship && ca == nil {
		log.Error("-ship-logins needs the client credentials (-token-url, -client-id, secret)")
		os.Exit(2)
	}
	var ps *node.PrincipalsSyncer
	if ca != nil {
		ps = &node.PrincipalsSyncer{CA: ca, Log: log, URL: strings.TrimRight(*caURL, "/") + "/v1/node/principals", Dir: *principalsDir, Server: *server}
	}
	runAll := func() (failed int) {
		failed = s.Run(ctx)
		if ps != nil {
			if err := ps.Run(ctx); err != nil {
				// Existing principals files stay as they are.
				log.Error("principals sync failed", "err", err)
				failed++
			}
		}
		return failed
	}

	failed := runAll()
	if *once {
		if *ship {
			log.Warn("-ship-logins is ignored with -once")
		}
		if failed > 0 {
			os.Exit(1)
		}
		return
	}
	if *ship {
		go runShipper(ctx, log, ca, strings.TrimRight(*caURL, "/")+"/v1/node/events", *server, *authLog, *journalUnit, *shipState, *caPath)
	}
	t := time.NewTicker(*every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			runAll()
		}
	}
}

// runShipper delivers sshd login events. It is independent of the sync loop:
// whatever happens here (CA down, journalctl missing) never blocks sshd, the
// KRL or the principals.
func runShipper(ctx context.Context, log *slog.Logger, ca *node.CAClient, url, server, authLog, unit, statePath, userCAPath string) {
	var src node.Source
	if authLog != "" {
		src = &node.FileSource{Path: authLog, Log: log}
		log.Info("shipping logins from file", "path", authLog)
	} else {
		src = &node.JournalSource{Unit: unit, Log: log}
		log.Info("shipping logins from journald", "unit", unit)
	}
	sh := &node.Shipper{Src: src, Poster: &node.EventPoster{CA: ca, URL: url, Log: log}, StatePath: statePath, Server: server, Log: log,
		// Failures with a cert of a CA in this file are never rate limited (see node.FailedLimiter).
		TrustedCAs: node.NewCAKeyring(userCAPath).Trusted}
	for ctx.Err() == nil {
		if err := sh.Run(ctx); err != nil && ctx.Err() == nil {
			log.Error("login shipper stopped, restarting in 30s", "err", err)
			select {
			case <-ctx.Done():
			case <-time.After(30 * time.Second):
			}
		}
	}
}

func envDefault(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

func envBool(k string) bool {
	v, _ := strconv.ParseBool(os.Getenv(k))
	return v
}
