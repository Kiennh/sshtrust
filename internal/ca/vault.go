package ca

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// VaultIssuer delegates signing to HashiCorp Vault's SSH secrets engine, so the
// CA private key never leaves Vault. SSHTrust still decides *what* to sign
// (principals, TTL, key ID); Vault roles must allow those values
// (allow_user_key_ids=true, allowed_users="*", max_ttl >= policy max).
//
// Vault layout (see deploy/vault/setup.sh):
//
//	<mount>/sign/<userRole>   -> user certificates
//	<mount>/sign/<hostRole>   -> host certificates (separate mount recommended)
type VaultIssuer struct {
	Addr      string // https://vault.evg.internal:8200
	Token     string // short-lived token from AppRole/Kubernetes auth
	UserMount string // e.g. "ssh-user"
	UserRole  string // e.g. "sshtrust-user"
	HostMount string // e.g. "ssh-host"
	HostRole  string // e.g. "sshtrust-host"
	HTTP      *http.Client

	userCA ssh.PublicKey
	hostCA ssh.PublicKey
}

// Init fetches the user CA public key, and the host CA public key when a host
// mount is configured, from Vault. A configured host mount whose public key
// cannot be read is an error: host signing through it would fail too.
func (v *VaultIssuer) Init(ctx context.Context) error {
	if v.HTTP == nil {
		v.HTTP = &http.Client{Timeout: 10 * time.Second}
	}
	pk, err := v.publicKey(ctx, v.UserMount)
	if err != nil {
		return fmt.Errorf("user CA: %w", err)
	}
	v.userCA = pk
	if v.HostMount != "" {
		hk, err := v.publicKey(ctx, v.HostMount)
		if err != nil {
			return fmt.Errorf("host CA: %w", err)
		}
		v.hostCA = hk
	}
	return nil
}

// publicKey reads <mount>/public_key (unauthenticated in Vault's SSH engine).
func (v *VaultIssuer) publicKey(ctx context.Context, mount string) (ssh.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.Addr+"/v1/"+mount+"/public_key", nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	if _, err := buf.ReadFrom(io.LimitReader(resp.Body, 64<<10)); err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("vault %s/public_key: %s", mount, resp.Status)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey(buf.Bytes())
	if err != nil {
		return nil, err
	}
	return pk, nil
}

func (v *VaultIssuer) UserCAPublicKey() ssh.PublicKey { return v.userCA }

// HostCAPublicKey is nil when no host mount is configured.
func (v *VaultIssuer) HostCAPublicKey() ssh.PublicKey { return v.hostCA }

func (v *VaultIssuer) IssueUser(ctx context.Context, r UserCertRequest) (*ssh.Certificate, error) {
	ext := r.Extensions
	if ext == nil {
		ext = DefaultUserExtensions()
	}
	body := map[string]any{
		"public_key":       string(ssh.MarshalAuthorizedKey(r.PublicKey)),
		"cert_type":        "user",
		"valid_principals": strings.Join(r.Principals, ","),
		"ttl":              r.TTL.String(),
		"key_id":           r.KeyID,
		"extensions":       ext,
	}
	if r.SourceAddress != "" {
		body["critical_options"] = map[string]string{"source-address": r.SourceAddress}
	}
	return v.sign(ctx, v.UserMount, v.UserRole, body)
}

func (v *VaultIssuer) IssueHost(ctx context.Context, r HostCertRequest) (*ssh.Certificate, error) {
	body := map[string]any{
		"public_key":       string(ssh.MarshalAuthorizedKey(r.PublicKey)),
		"cert_type":        "host",
		"valid_principals": strings.Join(r.Hostnames, ","),
		"ttl":              r.TTL.String(),
	}
	return v.sign(ctx, v.HostMount, v.HostRole, body)
}

func (v *VaultIssuer) sign(ctx context.Context, mount, role string, body map[string]any) (*ssh.Certificate, error) {
	b, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/v1/%s/sign/%s", v.Addr, mount, role), bytes.NewReader(b))
	req.Header.Set("X-Vault-Token", v.Token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := v.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var out struct {
		Data struct {
			SignedKey string `json:"signed_key"`
		} `json:"data"`
		Errors []string `json:"errors"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, err
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("vault sign: %s %v", resp.Status, out.Errors)
	}
	pk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(out.Data.SignedKey))
	if err != nil {
		return nil, err
	}
	cert, ok := pk.(*ssh.Certificate)
	if !ok {
		return nil, errors.New("vault returned a non-certificate key")
	}
	return cert, nil
}
