package ca

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"
)

// Token renewal. The CA authenticates to Vault with one long-lived token
// (normally orphan + periodic, policies "default" and "sshtrust-ca"). A
// periodic token dies unless renewed within each period; once dead every
// signing call gets 403 while the CA itself looks healthy. RunTokenRenewal
// renews it with auth/token/renew-self, which every token may call through
// Vault's "default" policy (as are lookup-self and revoke-self).
//
// Schedule: renew when about half of the token's full TTL (period, else
// creation TTL) is left; after each renewal the next one is due after half of
// the returned lease_duration, never sooner than tokenRetryFloor. No
// "increment" is sent: periodic tokens ignore it and Vault then grants the
// full period.
//
// A lease shorter than the full TTL may mean the token hit its explicit max
// TTL, or only that a mount/system max_ttl (or a transient Vault state)
// shortened it. lookup-self decides: renewal stops (WARN) only when the token
// has an explicit max TTL whose real cap (issue_time+explicit_max_ttl) the new
// expiry reaches; anything else, including an explicit max that is still far
// away or cannot be computed, keeps renewing (WARN once per streak). A
// lease of 0 backs off like a failure instead of looping.
//
// The process never exits because of a renewal failure: failures are retried
// with backoff (tokenRetryMin doubling to tokenRetryMax, but never more than
// half of the token's remaining lifetime) and logged at ERROR
// with the estimated time the token has left. Every replica renews the same
// token independently; concurrent renewals are harmless.

const (
	tokenRetryMin = 30 * time.Second
	tokenRetryMax = 5 * time.Minute
	// tokenRetryFloor: shortest renewal retry delay when the token is close
	// to expiry.
	tokenRetryFloor = 5 * time.Second
	// tokenMaxTTLWarn: warn when the token's hard maximum (explicit_max_ttl)
	// is closer than this.
	tokenMaxTTLWarn = 7 * 24 * time.Hour
	// tokenCapTolerance: a renewal granting less than the full TTL by more
	// than this means the token hit its maximum TTL.
	tokenCapTolerance = time.Minute
	// maxVaultSeconds bounds every duration Vault reports in seconds (ttl,
	// period, lease_duration, ...) so that converting to time.Duration can
	// neither overflow nor go negative (review V3).
	maxVaultSeconds = 10 * 365 * 24 * 60 * 60
)

// vaultTokenInfo is the subset of auth/token/lookup-self "data" we use. The
// response also carries the token itself ("id"); it is deliberately not
// decoded.
type vaultTokenInfo struct {
	TTL            int64    `json:"ttl"`
	Renewable      bool     `json:"renewable"`
	Period         int64    `json:"period"`
	ExplicitMaxTTL int64    `json:"explicit_max_ttl"`
	CreationTTL    int64    `json:"creation_ttl"`
	IssueTime      string   `json:"issue_time"`
	Policies       []string `json:"policies"`
	DisplayName    string   `json:"display_name"`
}

// RunTokenRenewal keeps v.Token alive until ctx is cancelled. Call it in its
// own goroutine after Init. It returns early, after a WARN, when the token
// cannot or need not be renewed (root token, ttl 0, renewable=false, or
// maximum TTL reached).
func (v *VaultIssuer) RunTokenRenewal(ctx context.Context) {
	log := v.logger()
	var info *vaultTokenInfo
	for attempt := 1; ; attempt++ {
		i, err := v.lookupSelf(ctx)
		if err == nil {
			info = i
			break
		}
		if ctx.Err() != nil {
			return
		}
		d := retryDelay(attempt)
		log.Error("vault token lookup-self failed; token renewal not started yet, retrying "+
			"(403: token expired/revoked or created with -no-default-policy)",
			"err", err, "attempt", attempt, "retry_in", d.String())
		if !v.wait(ctx, d) {
			return
		}
	}

	now := v.now()
	ttl := seconds(info.TTL)
	expires := now.Add(ttl)
	switch {
	case slices.Contains(info.Policies, "root"):
		log.Warn("vault token is a root token: not renewing it; do not run the CA with a root token, "+
			"create an orphan periodic token with policy sshtrust-ca (deploy/vault/README.md)",
			"ttl", ttl.String())
		return
	case info.TTL <= 0:
		log.Warn("vault token never expires (ttl 0): token renewal disabled; prefer an orphan periodic token with policy sshtrust-ca",
			"policies", info.Policies)
		return
	case !info.Renewable:
		log.Warn("vault token is not renewable: token renewal disabled; signing will fail once it expires, "+
			"rotate SSHTRUST_VAULT_TOKEN before then",
			"expires_at", expires.UTC().Format(time.RFC3339), "ttl", ttl.String())
		return
	}

	full := seconds(info.Period)
	if full <= 0 {
		full = seconds(info.CreationTTL)
	}
	if full <= 0 {
		full = ttl
	}
	maxExpires := maxExpiry(info)
	next := expires.Add(-full / 2)
	attrs := []any{"display_name", info.DisplayName, "periodic", info.Period > 0, "full_ttl", full.String(),
		"ttl", ttl.String(), "expires_at", expires.UTC().Format(time.RFC3339), "next_renewal_at", next.UTC().Format(time.RFC3339)}
	if !maxExpires.IsZero() {
		attrs = append(attrs, "max_expires_at", maxExpires.UTC().Format(time.RFC3339))
	}
	log.Info("vault token renewal enabled", attrs...)
	v.warnNearMax(maxExpires, now)

	shortLeases := 0 // consecutive renewals granting a short lease
	for {
		if !v.wait(ctx, next.Sub(v.now())) {
			return
		}
		var lease time.Duration
		for attempt := 1; ; attempt++ {
			l, err := v.renewSelf(ctx)
			if err == nil {
				lease = l
				if attempt > 1 {
					log.Info("vault token renewal recovered", "failed_attempts", attempt-1)
				}
				break
			}
			if ctx.Err() != nil {
				return
			}
			left := expires.Sub(v.now())
			d := retryDelay(attempt)
			if left > 0 {
				// Never back off past the token's death: retry within
				// half of what is left (at least tokenRetryFloor).
				d = min(d, max(left/2, tokenRetryFloor))
			}
			log.Error("vault token renewal failed; retrying (signing fails once the token expires)",
				"err", err, "attempt", attempt, "retry_in", d.Round(time.Second).String(),
				"token_remaining_estimate", max(left, 0).Round(time.Second).String(),
				"token_expires_at", expires.UTC().Format(time.RFC3339))
			if !v.wait(ctx, d) {
				return
			}
		}
		now = v.now()
		expires = now.Add(lease)
		next = now.Add(max(lease/2, tokenRetryFloor))
		suspect := lease <= 0 || lease < full-tokenCapTolerance ||
			(!maxExpires.IsZero() && !expires.Before(maxExpires.Add(-tokenCapTolerance)))
		if !suspect {
			shortLeases = 0
			log.Info("vault token renewed", "lease", lease.String(),
				"expires_at", expires.UTC().Format(time.RFC3339), "next_renewal_at", next.UTC().Format(time.RFC3339))
			v.warnNearMax(maxExpires, now)
			continue
		}
		// Short lease: only a confirmed, actually reached explicit max TTL
		// (lookup-self: explicit_max_ttl > 0, issue_time known, new expiry at
		// the real cap issue_time+explicit_max_ttl) ends renewal. A mount/system
		// max_ttl, a transient state, or a far-away cap must not stop it for
		// good (reviews V4, W1). Unknown cap (lookup failed, no issue_time):
		// keep renewing, which is the safer failure mode.
		mx, lerr := v.explicitMaxExpiry(ctx)
		if ctx.Err() != nil {
			return
		}
		if lerr == nil {
			maxExpires = mx
			if !mx.IsZero() && !expires.Before(mx.Add(-tokenCapTolerance)) {
				log.Warn("vault token reached its maximum TTL: renewal can no longer extend it; token renewal stops, "+
					"rotate SSHTRUST_VAULT_TOKEN before it expires",
					"expires_at", expires.UTC().Format(time.RFC3339), "max_expires_at", mx.UTC().Format(time.RFC3339),
					"lease", lease.String())
				return
			}
		}
		shortLeases++
		if lease <= 0 {
			// Never a busy loop: back off as after a failure.
			next = now.Add(retryDelay(shortLeases))
		}
		attrs := []any{"lease", lease.String(), "full_ttl", full.String(),
			"expires_at", expires.UTC().Format(time.RFC3339), "next_renewal_at", next.UTC().Format(time.RFC3339)}
		if !maxExpires.IsZero() {
			attrs = append(attrs, "max_expires_at", maxExpires.UTC().Format(time.RFC3339))
		}
		if shortLeases == 1 {
			if lerr != nil {
				attrs = append(attrs, "lookup_err", lerr)
			}
			log.Warn("vault granted a shorter lease than the token's full TTL but the token's explicit max TTL is "+
				"absent, unknown or not reached (mount/system max_ttl or a transient Vault state?); renewal continues, check the token and Vault's max_ttl",
				attrs...)
		} else {
			log.Info("vault token renewed (short lease)", attrs...)
		}
		v.warnNearMax(maxExpires, now)
	}
}

// explicitMaxExpiry re-reads the token (lookup-self) and returns its hard
// expiry issue_time+explicit_max_ttl. The zero time means no explicit max TTL
// or an unknown issue_time (missing/unparsable), i.e. the cap cannot be
// established. On error the caller assumes no known cap (renewal continues).
func (v *VaultIssuer) explicitMaxExpiry(ctx context.Context) (time.Time, error) {
	info, err := v.lookupSelf(ctx)
	if err != nil {
		return time.Time{}, err
	}
	return maxExpiry(info), nil
}

func maxExpiry(info *vaultTokenInfo) time.Time {
	if info.ExplicitMaxTTL <= 0 {
		return time.Time{}
	}
	it, err := time.Parse(time.RFC3339Nano, info.IssueTime)
	if err != nil {
		return time.Time{}
	}
	return it.Add(seconds(info.ExplicitMaxTTL))
}

func (v *VaultIssuer) warnNearMax(maxExpires, now time.Time) {
	if maxExpires.IsZero() || maxExpires.Sub(now) >= tokenMaxTTLWarn {
		return
	}
	v.logger().Warn("vault token approaches its explicit max TTL and cannot be renewed past it; rotate SSHTRUST_VAULT_TOKEN",
		"max_expires_at", maxExpires.UTC().Format(time.RFC3339),
		"remaining", max(maxExpires.Sub(now), 0).Round(time.Second).String())
}

func (v *VaultIssuer) lookupSelf(ctx context.Context) (*vaultTokenInfo, error) {
	status, raw, err := v.do(ctx, http.MethodGet, "auth/token/lookup-self", nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data   *vaultTokenInfo `json:"data"`
		Errors []string        `json:"errors"`
	}
	decErr := json.Unmarshal(raw, &out)
	if status != http.StatusOK {
		return nil, vaultStatusErr("auth/token/lookup-self", status, out.Errors)
	}
	if decErr != nil {
		return nil, fmt.Errorf("vault auth/token/lookup-self: decode: %w", decErr)
	}
	if out.Data == nil {
		return nil, errors.New("vault auth/token/lookup-self: no data")
	}
	return out.Data, nil
}

// renewSelf returns the granted lease duration.
func (v *VaultIssuer) renewSelf(ctx context.Context) (time.Duration, error) {
	status, raw, err := v.do(ctx, http.MethodPost, "auth/token/renew-self", []byte("{}"))
	if err != nil {
		return 0, err
	}
	var out struct {
		Auth *struct {
			LeaseDuration int64 `json:"lease_duration"`
		} `json:"auth"`
		Errors []string `json:"errors"`
	}
	decErr := json.Unmarshal(raw, &out)
	if status != http.StatusOK {
		return 0, vaultStatusErr("auth/token/renew-self", status, out.Errors)
	}
	if decErr != nil {
		return 0, fmt.Errorf("vault auth/token/renew-self: decode: %w", decErr)
	}
	if out.Auth == nil {
		return 0, errors.New("vault auth/token/renew-self: no auth in response")
	}
	return seconds(out.Auth.LeaseDuration), nil
}

func vaultStatusErr(path string, status int, vaultErrors []string) error {
	err := fmt.Errorf("vault %s: HTTP %d %v", path, status, vaultErrors)
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return fmt.Errorf("%w: %w", ErrVaultTokenRejected, err)
	}
	return err
}

func retryDelay(attempt int) time.Duration {
	d := tokenRetryMin
	for i := 1; i < attempt && d < tokenRetryMax; i++ {
		d *= 2
	}
	return min(d, tokenRetryMax)
}

// seconds converts a Vault duration in seconds, clamped to
// [0, maxVaultSeconds]: a negative or huge value (e.g. lease_duration
// 20211507185753197, which would wrap to 512ns) cannot overflow.
func seconds(s int64) time.Duration {
	return time.Duration(min(max(s, 0), maxVaultSeconds)) * time.Second
}

// wait sleeps d (returning at once when d <= 0) and reports whether ctx is
// still live.
func (v *VaultIssuer) wait(ctx context.Context, d time.Duration) bool {
	if v.sleep != nil {
		return v.sleep(ctx, d)
	}
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}
