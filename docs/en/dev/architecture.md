# Architecture and source code structure

Documentation for developers. Language: [Tiếng Việt](../../vi/dev/architecture.md) · English

## 1. Components

```
 User ──► Client (CLI / macOS app / iOS app) ──► CA (sshtrust-ca) ──► Vault (CA key)
                    │  OIDC login                         │  Registry (PostgreSQL)
                    ▼                                     ▼
                Keycloak  ◄──── Admin portal ────────────┘
                                                          ▲
 SSH server: sshd + sshtrust-node ─────────────────────────┘ (User CA, KRL, principals, host cert, login log)
```

- **CA (`sshtrust-ca`)**: verifies the Keycloak access token, checks the device (proof-of-possession), applies policy, then asks Vault (or `LocalIssuer` in dev) to sign a short-lived OpenSSH certificate. The CA is stateless and runs as multiple replicas behind a load balancer.
- **Device Registry**: devices, grants, servers, certificate history, audit (Memory for tests, PostgreSQL for real use).
- **Client**: holds the device key, signs in to Keycloak (PKCE or Device Grant), requests a certificate, loads it into ssh-agent.
- **`sshtrust-node`**: runs on the SSH server, syncs the User CA, KRL (revocation) and principals for `sshd`; requests a host certificate; optionally sends the login log back to the CA.
- **Admin portal**: administration UI; only calls `/v1/admin/*` using the admin portal client's token.

Detailed flow diagrams for each operation: [flows/ (Vietnamese)](../../vi/dev/flows/README.md).

## 2. Directory structure

| Directory | Contents |
| --- | --- |
| `cmd/sshtrust-ca` | SSH CA + Device Registry API |
| `cmd/sshtrust` | Desktop client (Windows/macOS/Linux): `login`, `enroll`, `cert`, `ssh`, `connect`, `status`... |
| `cmd/sshtrust-node` | Agent on the server: syncs the User CA, KRL and principals for `sshd`; optionally sends the login log back to the CA (see [`deploy/README-node.md` (Vietnamese)](../../../deploy/README-node.md)) |
| `internal/ca` | Certificate signing (LocalIssuer dev, VaultIssuer prod), KRL generation |
| `internal/authn` | Keycloak access token verification |
| `internal/policy` | Keycloak groups → principal, TTL, step-up MFA, software key restrictions |
| `internal/registry` | Devices + cert history (Memory, PostgreSQL) |
| `internal/server` | HTTP API |
| `internal/api` | Shared data types + proof-of-possession |
| `internal/agent` | Client logic: keystore, OIDC login (PKCE / Device Grant), ssh-agent |
| `migrations` | PostgreSQL schema |
| `configs` | Sample CA configuration (dev, prod) |
| `deploy` | dev docker-compose, dev Keycloak realm, Vault, sshd, systemd |
| `api/openapi.yaml` | API specification (the contract between the CA and every client) |
| `apple` | Swift package `SSHTrustKit`, macOS app, iOS app ([`apple/README.md` (Vietnamese)](../../../apple/README.md)) |
| `mobile/ios`, `mobile/android` | Mobile app design (Android has no code yet) |
| `gateway` | SSH gateway that records sessions (not implemented yet; [`gateway/README.md` (Vietnamese)](../../../gateway/README.md)) |
| `web/admin` | Admin portal ([`web/admin/README.md` (Vietnamese)](../../../web/admin/README.md)) |
| `docs` | This documentation |

## 3. Important conventions

The full list is in `CLAUDE.md`; the ones you run into most often:

- Unified key type ECDSA P-256 (`ecdsa-sha2-nistp256`); Secure Enclave does not support Ed25519. See [keys.md](keys.md).
- The certificate `KeyID` is always `<preferred_username>@<device-id>`; `sshd` logs rely on this format.
- Every change to the grant policy lives in `internal/policy` and must have tests.
- Proof-of-possession: the signed message is defined in `internal/api/types.go` (`EnrollMessage`, `SignMessage`); changing the format means bumping the `-v1` suffix. The Swift app must match `internal/api/testdata/pop_vectors.json`.
- Never put the CA key in the repo; dev uses `make dev-keys` (the `deploy/dev-secrets/` directory is ignored).
- When behavior changes, update the source-of-truth documents first ([keys.md](keys.md), [access.md](access.md)), then update the diagrams in `flows/`.

## 4. Developer document map

Note: the documents under `flows/` and `plans/` are available in Vietnamese only.

| Document | Contents |
| --- | --- |
| [dev-setup.md](dev-setup.md) | Setting up the dev stack, Keycloak prerequisites, verification commands |
| [client-config.md](client-config.md) | How the client gets its configuration from the CA (`/v1/client-config`) |
| [decisions.md](decisions.md) | Architecture decisions that have been finalized |
| [keys.md](keys.md) | Key types, attestation, `prod` rules (source-of-truth document) |
| [access.md](access.md) | Granting access by server group, tag, `everyone` |
| [flows/ (Vietnamese)](../../vi/dev/flows/README.md) | Data flow diagrams for the whole system (Vietnamese only) |
| [plans/ (Vietnamese)](../../vi/dev/plans/) | Plans (Vietnamese only): [multiple CAs (Vietnamese)](../../vi/dev/plans/multi-ca.md), [workload access for CI/agents (Vietnamese)](../../vi/dev/plans/agent-clients.md), [bilingual (Vietnamese)](../../vi/dev/plans/i18n.md) |
| [`../../i18n-glossary.md`](../../i18n-glossary.md) | The vi/en glossary used by every translation catalog |
| [`deploy/README-node.md`](../../../deploy/README-node.md), [`deploy/README-prod.md` (Vietnamese)](../../../deploy/README-prod.md), [`deploy/README-tunnel.md` (Vietnamese)](../../../deploy/README-tunnel.md), [`deploy/vault/README.md` (Vietnamese)](../../../deploy/vault/README.md) | Operating nodes, production, tunnel, Vault |
