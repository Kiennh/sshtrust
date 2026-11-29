# Vault cho SSHTrust PRODUCTION (mount vào container ở /vault/config/vault.hcl, chỉ đọc).
# Hướng dẫn cài đặt, init/unseal, backup: deploy/vault/README.md.

ui = false

# mlock is disabled on purpose. HashiCorp recommends this for integrated storage (raft), which
# memory-maps its database, and mlock fails with "cannot allocate memory" whenever the container's
# RLIMIT_MEMLOCK is low (Docker defaults, LXC, VMs). Without mlock, nothing keeps Vault's memory
# (including the unsealed CA keys) out of swap, so the HOST MUST run without swap (swapoff -a, remove
# it from /etc/fstab) or with encrypted swap. See deploy/vault/README.md.
disable_mlock = true

storage "raft" {
  path    = "/vault/file"
  node_id = "vault-1"
}

# TRADE-OFF: the listener is plain HTTP (tls_disable). It is safe only because port 8200 is reachable
# solely inside the compose network (CA -> vault) and from inside the vault container (admin runs
# `docker compose exec vault ...`). The compose prod file does NOT publish 8200 to the host (R6-03).
# The CA has no option for a private CA bundle: it uses Go's default http client, which trusts the
# system roots only. To enable TLS, either:
#   - use a certificate from a publicly trusted CA for a hostname the CA container can resolve, set
#     tls_cert_file/tls_key_file here and put "https://<hostname>:8200" in ca.yaml; or
#   - run Vault outside compose (see README "Dùng Vault bên ngoài").
# Do NOT point SSL_CERT_FILE at a private bundle in the CA container: it replaces ALL system roots
# (Keycloak/OIDC over public TLS would break), so it is not recommended.
listener "tcp" {
  address         = "0.0.0.0:8200"
  cluster_address = "0.0.0.0:8201"
  tls_disable     = true
}

api_addr     = "http://vault:8200"
cluster_addr = "https://vault:8201"
