// sshtrust-ca: SSH certificate authority + device registry API.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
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
	// Risky but permitted settings (e.g. wildcard host rules shared by nodes).
	cfg.LogWarnings(log)
	// Secrets read from the environment are taken once and removed, so a
	// child process (ssh-keygen) can never inherit them (R4-03). Config
	// expansion has already used the DSN variable; the Vault token is read
	// here and only when the vault signer is configured.
	unsetEnv(cfg.DSNEnvVars()...)
	var vaultToken string
	if cfg.Signer.Type == "vault" {
		if vaultToken, err = takeVaultToken(); err != nil {
			fatal(log, "vault", err)
		}
	}

	// Fail closed (R5-01): if a KRL cannot be built (read-only temp dir, no
	// ssh-keygen) every /v1/krl answers 500 and revocations never reach nodes.
	if err := ca.CheckKRLBuild(ctx); err != nil {
		fatal(log, "krl", err)
	}

	tokens, err := authn.NewVerifier(ctx, cfg.Keycloak.Issuer, cfg.Keycloak.Audience)
	if err != nil {
		fatal(log, "keycloak discovery", err)
	}
	tokens.SetLogger(log)

	var issuer ca.Issuer
	switch cfg.Signer.Type {
	case "vault":
		v := &ca.VaultIssuer{
			Addr: cfg.Signer.Vault.Addr, Token: vaultToken,
			UserMount: cfg.Signer.Vault.UserMount, UserRole: cfg.Signer.Vault.UserRole,
			HostMount: cfg.Signer.Vault.HostMount, HostRole: cfg.Signer.Vault.HostRole,
			Log: log,
		}
		if err := v.Init(ctx); err != nil {
			fatal(log, "vault", err)
		}
		// Keeps the (periodic) token alive; stops with ctx. Never exits the
		// process: failures are logged and retried.
		go v.RunTokenRenewal(ctx)
		issuer = v
	case "local":
		log.Warn("using local CA key files — development only")
		l, err := ca.NewLocalIssuer(cfg.Signer.Local.UserCAKey, cfg.Signer.Local.HostCAKey)
		if err != nil {
			fatal(log, "local signer", err)
		}
		issuer = l
	default:
		// config.Validate rejects it earlier; never fall back to a signer
		// the operator did not ask for.
		fatal(log, "config", fmt.Errorf("signer.type %q không hợp lệ (local | vault)", cfg.Signer.Type))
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
		AuditRetention: cfg.AuditRetention(), AdminReauthMaxAge: cfg.AdminReauthMaxAge,
		AdminPortalClient: cfg.Keycloak.AdminPortalClient, AdminElevatedClient: cfg.Keycloak.AdminElevatedClient,
		// Served at GET /v1/client-config (public, no secrets).
		OIDCIssuer: cfg.Keycloak.Issuer, ClientID: cfg.EffectiveClientID(), IOSClientID: cfg.EffectiveIOSClientID(),
		HideHostPattern: !cfg.HostPatternExposed(),
		TrustedProxies:  cfg.TrustedProxyPrefixes(),
		Limits: server.Limits{
			InstallPerMinute:      cfg.RateLimits.InstallPerMinute,
			ClientConfigPerMinute: cfg.RateLimits.ClientConfigPerMinute,
			BinaryPerMinute:       cfg.RateLimits.NodeBinaryPerMinute,
			KRLPerMinute:          cfg.RateLimits.KRLPerMinute,
		},
	}
	// Returned in SignResponse.host_ca so clients can pin @cert-authority.
	if hk := issuer.HostCAPublicKey(); hk != nil {
		srv.HostCA = hk
	} else {
		log.Warn("no host CA public key: sign responses will omit host_ca")
	}
	if cfg.PublicURL != "" {
		srv.NodeInstall = server.NodeInstall{PublicURL: cfg.PublicURL, TokenURL: cfg.TokenURL(), DistDir: cfg.NodeDistDir}
		if st, err := os.Stat(cfg.NodeDistDir); err != nil || !st.IsDir() {
			log.Warn("node_dist_dir unavailable: /dl/* will answer 404 until it exists", "dir", cfg.NodeDistDir)
		}
		log.Info("node install enabled", "script", cfg.PublicURL+"/install.sh")
	}
	if cfg.Keycloak.AdminAPI {
		// No credential of its own: every Keycloak Admin API call uses the
		// token of the admin whose request is being served.
		kc, err := keycloakadmin.New(keycloakadmin.Config{
			Issuer: cfg.Keycloak.Issuer, Audience: cfg.Keycloak.Audience, Log: log,
		})
		if err != nil {
			fatal(log, "keycloak admin api", err)
		}
		srv.NodeClients, srv.Directory = kc, kc
		log.Info("keycloak admin api enabled (admin's own token): node client provisioning and user directory")
	}
	log.Info("dangerous admin operations need a recent login", "admin_reauth_max_age", cfg.AdminReauthMaxAge.String(),
		"admin_portal_client", cfg.Keycloak.AdminPortalClient, "admin_elevated_client", cfg.Keycloak.AdminElevatedClient)
	// Workload access (SSH for CI runners and AI agents). Off unless
	// workload.enabled; issuers are only ever read from this file. The sweep
	// only closes things (overdue review, expired entries, stale pending).
	srv.Workload = &cfg.Workload
	if cfg.Workload.Enabled {
		wv, err := authn.NewWorkloadVerifier(cfg.Workload.AuthnIssuers(), cfg.Workload.MaxTokenAge)
		if err != nil {
			fatal(log, "workload token verifier", err)
		}
		srv.WorkloadTokens = wv
		go srv.RunWorkloadSweep(ctx, 5*time.Minute)
		log.Info("workload access enabled", "issuers", wv.Issuers(), "sensitive_approvals", cfg.Workload.SensitiveApprovals,
			"review_days", cfg.Workload.ReviewDays)
	}
	if err := srv.ApplySeed(ctx, cfg.Seed); err != nil {
		fatal(log, "seed", err)
	}
	// policy.admin_attestation off is a kill switch: certificates issued
	// under an admin attestation must not outlive it (idempotent, every
	// replica may run it). Fail closed: no serving if it cannot run.
	if _, _, err := srv.RevokeAdminAttestedCerts(ctx); err != nil {
		fatal(log, "revoke certs of admin-attested devices", err)
	}
	// Every replica runs it; each run is a time-bounded DELETE, so overlap is harmless.
	go server.RunAuditRetention(ctx, store, cfg.AuditRetention(), time.Hour, log)
	// Expired install sessions lose their sealed secret within 10 minutes.
	go server.RunInstallSessionCleanup(ctx, store, server.InstallSessionCleanupInterval, time.Now, log)
	httpSrv := newHTTPServer(cfg.Listen, srv.Handler())

	log.Info("sshtrust-ca listening", "addr", cfg.Listen, "signer", cfg.Signer.Type)
	listen := func() error { return httpSrv.ListenAndServe() }
	if cfg.TLS.Cert != "" {
		listen = func() error { return httpSrv.ListenAndServeTLS(cfg.TLS.Cert, cfg.TLS.Key) }
	} else {
		log.Warn("TLS disabled — put a TLS-terminating proxy in front")
	}
	// Returns only after in-flight requests finished (or shutdownTimeout):
	// the deferred pg.Close below runs after them (R6-02).
	if err := serve(ctx, httpSrv, listen, shutdownTimeout, log); err != nil {
		fatal(log, "http", err)
	}
}

// shutdownTimeout bounds the wait for in-flight requests after SIGTERM/SIGINT.
// The compose service needs stop_grace_period above it (docs/vi/dev/keys.md section 8).
const shutdownTimeout = 15 * time.Second

// serve runs listen (a blocking ListenAndServe*) until it fails or ctx is
// done. On ctx.Done it calls srv.Shutdown and WAITS for it to return before
// returning itself, so in-flight requests (e.g. a node secret rotation that
// already rotated at Keycloak but has not yet recorded the rotation time,
// revoked certs or returned the secret) complete before the process exits.
// ListenAndServe returns ErrServerClosed as soon as Shutdown is called, so
// waiting for it alone does not wait for requests (R6-02). If Shutdown runs
// past timeout the remaining connections are closed and an error returned.
func serve(ctx context.Context, srv *http.Server, listen func() error, timeout time.Duration, log *slog.Logger) error {
	errc := make(chan error, 1)
	go func() { errc <- listen() }()
	select {
	case err := <-errc:
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return err
	case <-ctx.Done():
	}
	log.Info("shutting down: waiting for in-flight requests", "timeout", timeout.String())
	sctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := srv.Shutdown(sctx)
	if err != nil {
		_ = srv.Close()
	}
	<-errc // ListenAndServe has returned ErrServerClosed
	if err != nil {
		return fmt.Errorf("tắt máy: request đang chạy chưa xong sau %s, đã đóng cưỡng bức: %w", timeout, err)
	}
	log.Info("shutdown complete")
	return nil
}

// HTTP server timeouts. No WriteTimeout on purpose: /dl/{name} streams
// multi-megabyte binaries and admin exports can be large, and a fixed write
// deadline would cut slow downloads; ReadTimeout bounds slow request bodies
// (all bodies are small JSON, at most 1 MiB), IdleTimeout reaps idle
// keep-alive connections.
const (
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	idleTimeout       = 120 * time.Second
)

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: readHeaderTimeout, ReadTimeout: readTimeout, IdleTimeout: idleTimeout}
}

// vaultTokenEnv is the environment variable holding the CA's Vault token.
const vaultTokenEnv = "SSHTRUST_VAULT_TOKEN"

// takeEnv returns the value of name (whitespace trimmed: a token file piped
// into the variable often ends in a newline) and removes it from the process
// environment.
func takeEnv(name string) string {
	v := strings.TrimSpace(os.Getenv(name))
	_ = os.Unsetenv(name)
	return v
}

// takeVaultToken reads (and removes from the environment) the Vault token; an
// empty one is an error: the CA must not start and fail at its first signing.
func takeVaultToken() (string, error) {
	t := takeEnv(vaultTokenEnv)
	if t == "" {
		return "", fmt.Errorf("%s rỗng hoặc chưa đặt: signer.type là vault nên CA cần token Vault (periodic, policy sshtrust-ca) để ký; đặt biến này rồi khởi động lại", vaultTokenEnv)
	}
	return t, nil
}

func unsetEnv(names ...string) {
	for _, n := range names {
		_ = os.Unsetenv(n)
	}
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "err", err)
	os.Exit(1)
}
