# Finalized decisions

Language: [Tiếng Việt](../../vi/dev/decisions.md) · English

- **Keycloak:** use the **company realm**, adding the clients `sshtrust-client` (public, PKCE, Device Grant) and `sshtrust-ca`.
- **Host certificate** (`POST /v1/hosts/sign`): **one dedicated Keycloak client per `sshtrust-node`** (confidential, only Service accounts enabled; Standard flow and Direct access grants disabled). Each `policy.hosts` entry lists only that node's **exact** hostname and pins `subject` = the service account's sub. Proof-of-possession does not prove ownership of a hostname, so a shared glob means that if one node is compromised the whole zone is compromised; the CA still allows wildcards (dev) but logs a WARN at startup. Sample: `configs/ca.prod.example.yaml`.
- **KRL** (`GET /v1/krl`): `krl_version` in the header increases monotonically (unix seconds at generation time); a node rejects a KRL whose version is lower than the one currently installed.
- **Host certificate revocation** (API 0.13.0): a host cert that is still valid is marked revoked (the `host_certs.revoked` flag) when a server is deleted, its `hostname` is changed, its `node_client` is changed or removed, or the node client's secret is rotated. The CA publishes the Host CA's KRL at `GET /v1/krl/host` (public, 5-second cache, rate-limited per IP). **The client side does not use this KRL yet** (the CLI and apps do not yet download and apply `RevokedHostKeys`): in progress, not finished. Until it is finished, host cert revocation only takes effect for parties that use the host KRL themselves. Details and the contract for clients: [keys.md](keys.md) section 9.
- **CA key:** kept in **HashiCorp Vault** (SSH secrets engine); the CA only decides what to sign.
- **Device key:** ECDSA P-256 only; `prod` accepts only attested hardware-backed keys; the CA does not trust a self-declared `key_protection`. Details and implementation status: [keys.md](keys.md).
- **No MDM yet** → new devices are in the `pending` state and an **administrator approves** them.
- **Session recording for prod is a requirement, but does not exist yet:** the SSH gateway (phase 4) has not been implemented (`gateway/` only has a README, no code). The prod zone currently has NO session recording and no mechanism to force prod sessions through the gateway (the policy does not set `source-address`). This is a blocking condition before opening prod if the session recording requirement still stands. What needs to be done: implement a fail-closed gateway and a policy rule that sets `source-address` = the gateway IP for prod principals, together with tests. See [`gateway/README.md` (Vietnamese)](../../../gateway/README.md).
- **Mobile:** a dedicated app is the main path; a Termius/JuiceSSH compatibility mode (software key, restricted permissions) is optional.
- **Audit log:** the retention period is configurable (`audit.retention_days`).
- **Scaling:** the CA is stateless and runs as multiple replicas behind a load balancer.
