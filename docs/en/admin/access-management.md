# Managing servers, accounts and access

Documentation for administrators. Language: [Tiếng Việt](../../vi/admin/access-management.md) · English

SSH access is managed in the CA, not edited by hand on the server.

## 1. Concepts

- **Server**: a name, a hostname (the host certificate name), an optional `address` (an IP or DNS name used to connect; empty = connect directly to the hostname; it is not a principal and is not subject to `host_allow`), a port, an environment (`dev|staging|prod`), the **accounts** that can sign in on the server, and `node_client` (the Keycloak client of `sshtrust-node` on that machine).
- **Permission (grant)**: lets a **user**, a **group** (Keycloak role `/ssh/<role>`) or **one specific device** into an account on a server, optionally with an expiry and a reason. The certificate carries the principal `<server>:<account>`.
  - A device grant (`subject_type=device`, `subject` = device ID) only puts the principal into the certificate when signing from that exact device (owned by the caller, `active`), in addition to user/group grants; other devices of the same user do not receive it. Granting to a `pending` device is allowed and takes effect once the device is approved; a `revoked` device is rejected (409).
  - `GET /v1/admin/grants` supports pagination via `limit` (1-500) and `cursor`, with the headers `X-Next-Cursor` and `X-Total-Count`; without `limit` it returns everything.
  - Grants by server group, tag and the `everyone` subject: [access.md](../dev/access.md).
- **Removing access**: deleting a grant (or removing an account, or deleting a server) puts unexpired certificates carrying that principal into the KRL; a user who requests a certificate again will no longer get that principal. `sshtrust-node` syncs the principals file (`/etc/ssh/sshtrust/principals/<account>`) from the CA every minute.

## 2. Environment (`env`)

`env` is a property of **each server**, stored in the CA's `servers` table (there is no separate environment configuration and no "space" that groups several servers). Set it when creating the server and change it in the admin portal (Servers → edit; `PUT /v1/admin/servers/{id}`). The policy reads `env` in `internal/policy/access.go`:

| env | Step-up MFA | Certificate TTL | Software key |
| --- | --- | --- | --- |
| `dev` | no (except the `root` account) | `policy.default_ttl` | allowed, maximum TTL `policy.software_key_ttl` |
| `staging` | same as `dev` (no dedicated rule yet; used to distinguish/filter) | same as `dev` | same as `dev` |
| `prod` | required, for every account | short: `policy.sensitive_ttl` | denied; only hardware-backed keys whose attestation the CA has verified (see [keys.md](../dev/keys.md)) |

- Changing `env` (in any direction) is a dangerous operation: it requires re-authentication with the elevated client and **revokes all unexpired certificates** of the accounts on that server.
- Besides `env`, `policy.sensitive` / `policy.software_key_denied` (globs on the principal, default `prod-*` and `root`) still apply independently based on the server *name*: a server named `prod-*` is treated as sensitive even if `env=dev`.
- The `root` account is sensitive in every environment: short TTL, MFA (step-up) required.

## 3. Admin portal

Admins (group `/sshtrust/admins`) manage **only through the admin portal** (`web/admin`). Screens: Servers, Permissions, Users, Devices, Certificates, **Access log**. Details of each screen: [`web/admin/README.md`](../../../web/admin/README.md) (Vietnamese).

The `sshtrust` CLI has no `admin` command group. The CA only accepts `/v1/admin/*` from tokens of the admin portal client (`keycloak.admin_portal_client`, required in every configuration, and `admin_elevated_client` if present); tokens of the CLI client (`sshtrust-client`) are always rejected with 403 even if the admin is signed in to the CLI, so a leaked CLI token cannot be used for administration. What to do in the portal: approve devices, create servers and grants, look up the audit log.

### Approving a new device

A newly enrolled device is in the `pending` state (it cannot request certificates yet). The admin goes to **Devices**, cross-checks the information (name, platform, serial, key fingerprint), then clicks **Approve**. Approving is a dangerous operation: it requires a recent sign-in (see section 4).

## 4. Self-service creation of Keycloak clients for nodes (optional, off by default)

Enable it with `keycloak.admin_api: true` (dev: `ADMIN_API=true`). The CA has **no service account** and stores no secret file: creating, deleting and rotating node clients calls the Keycloak Admin API using the access token of the admin currently signed in to the portal (not stored). `keycloak.admin_portal_client` (the regular portal, only `view-users`) is always required; when `admin_api` is enabled you must also declare `keycloak.admin_elevated_client` (the elevated client, whose short-lived token carries `manage-clients`), and the two clients must be different; `admin_reauth_max_age` (default `5m`) is the maximum age of the sign-in for dangerous operations.

Eight dangerous operations (creating a server that provisions a node client, changing `node_client`, changing env, deleting a server, creating an install session, rotating a node secret, creating a grant, approving a device) require re-authentication with the elevated client; if it is too old or the client is wrong, the result is 401 `reauth_required` and nothing is written. If the token lacks the role, Keycloak refuses and the CA returns 403 `keycloak_forbidden`.

- The node client secret is shown only once (the create-server response, or `POST /v1/admin/servers/{id}/node-client/rotate-secret`).
- The install session `/i/<token>` **reads** the node's current secret (it does not rotate it), and the CA keeps the ciphertext encrypted with the install token. The `/i/` link is a credential: **do not paste it into chat/email/tickets that preview links** (a link unfurler sends a GET to the link and may take the secret without the real node knowing; the portal warns at the point of copying). If you suspect it has leaked, rotate the secret with the "Regenerate secret" button.
- If the client ID already exists, the result is 409 (the CA does not adopt existing clients). Deleting a server or changing `node_client` only deletes clients created by SSHTrust (attribute `sshtrust_server_id`), and never deletes manually created clients.
- If Keycloak fails, the operation returns an error (fail-closed); running nodes are not affected.
- Reverse proxies/WAFs/logs must not record the response body of `POST /v1/admin/servers`, `/i/*` and the user search endpoint.

Keycloak configuration and how to upgrade from an older version: [`deploy/README-node.md`](../../../deploy/README-node.md) (Vietnamese), sections "Keycloak Admin API bằng token của admin" and "Thao tác nguy hiểm: client nâng quyền" (4 conditions: role by group, scope mapping + turning off "Full scope allowed", the `auth_time` claim, redirect URI).

## 5. Keycloak user directory (comes with `admin_api`)

When `admin_api` is enabled, the portal searches for users when adding a grant using the regular token of `admin_portal_client` (only `view-users` is needed), and `POST /v1/admin/grants` rejects a username that does not exist or is disabled in Keycloak (if Keycloak fails, the result is 502 and no grant is created).

- `view-users` can list the users of the whole realm, so a dedicated realm is advisable; the CA limits searches (at least 2 characters, at most 20 results, 60 requests per minute per admin).
- The check only runs when the grant is created: a grant is bound to the username, so if a user is deleted and then recreated with the same username, it still inherits the old grants.

## 6. Access log

The CA records audit entries for certificate issuance/denial, administrative operations and devices. If `sshtrust-node` runs with `-ship-logins` (see [`deploy/README-node.md`](../../../deploy/README-node.md)), **real SSH sign-ins** are also sent back; the CA marks them `verified` when the serial and `KeyID` match an issued certificate.

- Admins: the **Access log** screen in the portal (filter by user, server, account, device, serial, time; export CSV).
- Users view their own log: `sshtrust log`.
- Retention: `audit.retention_days`.
