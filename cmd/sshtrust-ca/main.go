// sshtrust-ca: SSH certificate authority + device registry API.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/evgcorp/sshtrust/internal/authn"
	"github.com/evgcorp/sshtrust/internal/ca"
	"github.com/evgcorp/sshtrust/internal/config"
	"github.com/evgcorp/sshtrust/internal/keycloakadmin"
	"github.com/evgcorp/sshtrust/internal/registry"
	"github.com/evgcorp/sshtrust/internal/server"
)

func main() {
	cfgPath := flag.String("config", "/etc/sshtrust/ca.yaml", "config file")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		fatal(log, "config", err)
	}
	// Same secret file for directory and provisioner (symlink/hard link):
	// a configuration error, refused like every other invalid config.
	if err := cfg.CheckSecretFilesDistinct(); err != nil {
		fatal(log, "config", err)
	}
	// Risky but permitted settings (e.g. wildcard host rules shared by nodes).
	cfg.LogWarnings(log)

	tokens, err := authn.NewVerifier(ctx, cfg.Keycloak.Issuer, cfg.Keycloak.Audience)
	if err != nil {
		fatal(log, "keycloak discovery", err)
	}

	var issuer ca.Issuer
	switch cfg.Signer.Type {
	case "vault":
		v := &ca.VaultIssuer{
			Addr: cfg.Signer.Vault.Addr, Token: os.Getenv("SSHTRUST_VAULT_TOKEN"),
			UserMount: cfg.Signer.Vault.UserMount, UserRole: cfg.Signer.Vault.UserRole,
			HostMount: cfg.Signer.Vault.HostMount, HostRole: cfg.Signer.Vault.HostRole,
		}
		if err := v.Init(ctx); err != nil {
			fatal(log, "vault", err)
		}
		issuer = v
	default:
		log.Warn("using local CA key files — development only")
		l, err := ca.NewLocalIssuer(cfg.Signer.Local.UserCAKey, cfg.Signer.Local.HostCAKey)
		if err != nil {
			fatal(log, "local signer", err)
		}
		issuer = l
	}

	var store registry.Store
	if cfg.Database.DSN == "" {
		log.Warn("using in-memory store — development only")
		store = registry.NewMemoryStore()
	} else {
		pg, err := registry.NewPostgresStore(ctx, cfg.Database.DSN)
		if err != nil {
			fatal(log, "postgres", err)
		}
		defer pg.Close()
		store = pg
	}

	srv := &server.Server{
		Tokens: tokens, Issuer: issuer, Store: store, Policy: &cfg.Policy,
		AdminGroup: cfg.AdminGroup, AutoApprove: cfg.AutoApprove, CORSOrigins: cfg.CORSOrigins, Log: log,
		AuditRetention: cfg.AuditRetention(),
		Limits: server.Limits{
			InstallPerMinute: cfg.RateLimits.InstallPerMinute,
			BinaryPerMinute:  cfg.RateLimits.NodeBinaryPerMinute,
		},
	}
	if cfg.PublicURL != "" {
		srv.NodeInstall = server.NodeInstall{PublicURL: cfg.PublicURL, TokenURL: cfg.TokenURL(), DistDir: cfg.NodeDistDir}
		if st, err := os.Stat(cfg.NodeDistDir); err != nil || !st.IsDir() {
			log.Warn("node_dist_dir unavailable: /dl/* will answer 404 until it exists", "dir", cfg.NodeDistDir)
		}
		log.Info("node install enabled", "script", cfg.PublicURL+"/install.sh")
	}
	if cfg.NodeClientProvisioning() {
		p := cfg.Keycloak.Provisioner
		kc, err := keycloakadmin.New(keycloakadmin.Config{
			Issuer: cfg.Keycloak.Issuer, TokenURL: cfg.TokenURL(), ClientID: p.ClientID,
			ClientSecretFile: p.ClientSecretFile, Audience: cfg.Keycloak.Audience, Log: log,
		})
		if err != nil {
			fatal(log, "keycloak provisioner", err)
		}
		srv.NodeClients = kc
		// Loose permissions only warn (also on every token fetch): Kubernetes
		// secret volumes default to 0644 and Docker bind mounts keep host modes.
		if warn, err := keycloakadmin.CheckSecretFile(p.ClientSecretFile); err != nil {
			log.Warn("creating node clients will fail until the provisioner secret file is readable", "file", p.ClientSecretFile, "err", err)
		} else if warn != "" {
			log.Warn("keycloak provisioner: "+warn, "file", p.ClientSecretFile)
		}
		log.Info("node client provisioning enabled", "provisioner", p.ClientID)
	}
	if cfg.UserDirectory() {
		d := cfg.Keycloak.Directory
		dir, err := keycloakadmin.New(keycloakadmin.Config{
			Issuer: cfg.Keycloak.Issuer, TokenURL: cfg.TokenURL(), ClientID: d.ClientID,
			ClientSecretFile: d.ClientSecretFile, Audience: cfg.Keycloak.Audience,
			Label: keycloakadmin.LabelDirectory, Log: log,
		})
		if err != nil {
			fatal(log, "keycloak directory", err)
		}
		srv.Directory = dir
		// Fail-closed at request time: while the secret is unreadable, user
		// grants are refused (502), so only warn here.
		if warn, err := dir.CheckSecretFile(); err != nil {
			log.Warn("user grants and directory search will fail until the directory secret file is readable", "file", d.ClientSecretFile, "err", err)
		} else if warn != "" {
			log.Warn("keycloak directory: "+warn, "file", d.ClientSecretFile)
		}
		log.Info("user directory enabled", "client", d.ClientID)
	}
	if err := srv.ApplySeed(ctx, cfg.Seed); err != nil {
		fatal(log, "seed", err)
	}
	// Every replica runs it; each run is a time-bounded DELETE, so overlap is harmless.
	go server.RunAuditRetention(ctx, store, cfg.AuditRetention(), time.Hour, log)
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: srv.Handler(), ReadHeaderTimeout: 10 * time.Second}

	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpSrv.Shutdown(sctx)
	}()

	log.Info("sshtrust-ca listening", "addr", cfg.Listen, "signer", cfg.Signer.Type)
	if cfg.TLS.Cert != "" {
		err = httpSrv.ListenAndServeTLS(cfg.TLS.Cert, cfg.TLS.Key)
	} else {
		log.Warn("TLS disabled — put a TLS-terminating proxy in front")
		err = httpSrv.ListenAndServe()
	}
	if err != nil && err != http.ErrServerClosed {
		fatal(log, "http", err)
	}
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "err", err)
	os.Exit(1)
}
