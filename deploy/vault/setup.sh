#!/usr/bin/env bash
# Cấu hình Vault SSH secrets engine cho SSHTrust (chạy 1 lần bởi admin Vault).
# Khóa CA được Vault sinh và giữ — không bao giờ ra khỏi Vault.
set -euo pipefail

vault secrets enable -path=ssh-user ssh
vault write ssh-user/config/ca generate_signing_key=true key_type=ec key_bits=256
vault write ssh-user/roles/sshtrust-user - <<JSON
{
  "key_type": "ca",
  "allow_user_certificates": true,
  "allowed_users": "*",
  "allow_user_key_ids": true,
  "allowed_extensions": "permit-pty,permit-agent-forwarding,permit-port-forwarding,permit-X11-forwarding",
  "allowed_critical_options": "source-address",
  "default_extensions": {"permit-pty": ""},
  "ttl": "8h",
  "max_ttl": "12h",
  "algorithm_signer": "default"
}
JSON

vault secrets enable -path=ssh-host ssh
vault write ssh-host/config/ca generate_signing_key=true key_type=ec key_bits=256
vault write ssh-host/roles/sshtrust-host \
  key_type=ca allow_host_certificates=true allowed_domains="evg.internal,evgcorp.net" \
  allow_subdomains=true ttl=720h max_ttl=720h

# Policy cho sshtrust-ca: chỉ được ký, không đọc/ghi khóa
vault policy write sshtrust-ca - <<HCL
path "ssh-user/sign/sshtrust-user" { capabilities = ["update"] }
path "ssh-host/sign/sshtrust-host" { capabilities = ["update"] }
path "ssh-user/public_key"         { capabilities = ["read"] }
path "ssh-host/public_key"         { capabilities = ["read"] }
HCL

echo "User CA: $(vault read -field=public_key ssh-user/config/ca)"
echo "Host CA: $(vault read -field=public_key ssh-host/config/ca)"
