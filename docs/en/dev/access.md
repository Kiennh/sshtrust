# Granting access by server group, tag and to all users

Language: English translation of the Vietnamese original [`docs/vi/dev/access.md`](../../vi/dev/access.md); the Vietnamese file is the source of truth, update it first.

This document describes the behavior of API 0.10.0 (migration `0015_server_groups_tags.sql`). The rules on key types, attestation, step-up and `prod` remain in [`keys.md`](keys.md); here we only describe *who* gets which `<server>:<account>` principal.

## 1. Model

A grant consists of a **subject** (who), a **target** (which server) and an **account**.

| Target (`target_type`) | Field | Servers covered |
| --- | --- | --- |
| `server` (default, as before) | `server_id` | exactly that server |
| `server_group` | `server_group_id` | every server that is currently a member of the group |
| `tag` | `tag` | every server that currently carries the tag |

| Subject (`subject_type`) | `subject` |
| --- | --- |
| `user` | `preferred_username` |
| `group` | name of the Keycloak group directly under `policy.group_prefix` |
| `role` | Keycloak realm role ([`keys.md`](keys.md) section 7) |
| `device` | device ID (that device only) |
| `everyone` (new) | empty or `everyone` — every authenticated user |

A group/tag grant gives the `<server>:<account>` principal of **each** server in the target that **has** that account. A server without the account gets nothing (no error). Example: grant `role:ops` → `tag:web`, account `deploy`; server `web1` (account `deploy`, tag `web`) and `web2` (account `app`, tag `web`) ⇒ a user with role `ops` gets `web1:deploy` and nothing on `web2`.

**Dynamic evaluation.** Access is computed **when a certificate is requested** (and on `GET /v1/servers`), not duplicated into per-server grants:

- add a server to a group / attach a tag ⇒ access takes effect at the next certificate request;
- remove a server from a group / remove a tag / delete a grant / delete a group ⇒ access is lost and certificates are **revoked** (section 4).

Group/tag grants are **unioned** with direct grants and with each other. All other rules are evaluated per server/account, not per grant source: sensitive (prod, `root`, `policy.sensitive`) ⇒ step-up MFA and TTL `sensitive_ttl`; prod and `software_key_denied` ⇒ not issued to software keys; the grant expiry caps the TTL; `KeyID` = `<preferred_username>@<device-id>` is unchanged. The proof-of-possession message format is unchanged.

## 2. Server groups and tags

- **Group name:** `^[a-z0-9][a-z0-9.-]{0,62}$`, unique. Renaming is allowed: grants and members are bound by `id`, so a rename changes no access and revokes nothing (later via/audit entries show the new name).
- **Tag:** `^[a-z0-9][a-z0-9-]{0,31}$`, at most 16 tags per server, matched **exactly** (no glob, case-sensitive — uppercase letters are rejected). A tag is only a label; a tag named `prod` does **not** make a server prod (only `env` decides that).
- A server can belong to multiple groups and carry multiple tags. Deleting a server ⇒ its memberships and tags disappear with it (certificates are already revoked, as when deleting a server).
- `PUT /v1/admin/servers/{id}` does **not** touch tags/memberships; tags are set separately with `PUT /v1/admin/servers/{id}/tags` (replaces the whole tag set).

## 3. The `everyone` subject

Matches every authenticated **user** token (has `sub` and `preferred_username`, not a service account). Safety constraints:

- **Never** for sensitive principals: server `env=prod`, account `root` (on any server), or a principal matching `policy.sensitive`.
- Blocked at the **API** (400): for the `server` target, env/pattern are checked as well; for every target, account `root`. The DB has a CHECK that blocks `root`.
- Blocked at the **policy** layer (defense in depth): at certificate issuance, `everyone` grants are ignored for every sensitive principal — including a prod server inside a group/tag, a server switched to prod after the grant was created, or a newly added `policy.sensitive` pattern.
- Named users still receive the prod principals of the same group through `user`/`group`/`role` grants (subject to all step-up rules and hardware keys).
- Configuration seeding cannot create `everyone` grants (admin portal only, with re-authentication and audit).

Scope notes (behavior unchanged; awaiting a user decision):

- `everyone` = **every valid user token in the realm** with `aud: sshtrust-ca`, not only employees on some list. If the realm allows **self-registration** (user registration) or **IdP brokering** (sign-in via Google, Azure AD, SAML… that auto-creates accounts), anyone who can create an account becomes "everyone" — broader than intended. Disable self-registration / restrict IdPs before using `everyone`.
- Changing `policy.sensitive` or `policy.software_key_denied` (edit the configuration and restart the CA) does **not revoke** unexpired `everyone` certificates: a principal that has just become sensitive is only blocked from the next issuance; old certificates live until they expire (short TTL). To cut access immediately, delete the grant (revokes) or revoke by user.
- `everyone` still applies to `staging` servers (only `prod`, `root`, `policy.sensitive` are excluded).

Recommendation: set `expires_at` on `everyone` grants, and use them only for unprivileged accounts (e.g. a log-read-only account). A `staging` server still receives `everyone` grants if it does not match `policy.sensitive`: to block staging as well, add a pattern to `policy.sensitive`.

## 4. Revocation

Each operation below puts the serial of every unexpired certificate carrying an affected principal into the KRL **in the same transaction** as the change, and writes an audit entry:

| Operation | Revoked principals |
| --- | --- |
| Delete a group/tag grant | `<server>:<account>` of every server currently in the target (that has the account) |
| Remove a server from a group | `<server>:<account>` of every grant targeting the group |
| Remove a tag from a server | `<server>:<account>` of every grant targeting the removed tag |
| Delete a group | same as deleting each of the group's grants (the grants are deleted with it) |

Scope by subject as before: a `user` grant revokes only that user's certificates, `device` only certificates issued to that device, `group`/`role`/`everyone` revoke certificates of **every** user carrying the principal (the CA does not know which grant a certificate came from; users who still have other access just request a new certificate). Adding members, attaching tags and renaming a group revoke nothing.

Concurrency (PostgreSQL, multiple CA instances): operations take locks in a fixed order — the `server_groups` row (`FOR UPDATE`) or the global tag lock, then the per-server advisory locks in id order. The member list is always read with a **fresh statement after the locks are held** (READ COMMITTED: a statement that waited for a lock still uses the snapshot from when it started), so a member added concurrently is not missed during revocation. The post-issuance re-check (`AccessForRecheck`) takes shared locks on the servers in the certificate, so a concurrent revocation either sees the new certificate, or that certificate is revoked by the re-check itself.

## 5. Re-authentication (dangerous operations)

Granting access requires a recent sign-in (`admin_reauth_max_age`): creating a grant (any type), **adding a server to a group**, **setting tags with at least one new tag**, **`PUT /v1/admin/servers/{id}` adding a new account** (a group/tag/everyone grant may already target that account, so adding an account grants access immediately). Not required: creating a group (a new group has no grants yet), renaming/deleting a group, removing a server from a group, only removing tags, removing accounts, deleting a grant — revocation is never slowed down.

Whether there is "at least one new tag" is re-checked **inside** the transaction: if the server's tags change between the CA's read and write so that a "removal only" request becomes an "addition", the CA aborts the transaction and requires re-authentication.

## 6. Display and audit

- `via` (in `GET /v1/servers` and `/v1/admin/users/{username}/access`): the subject (`user`, `device`, `group:<g>`, `role:<r>`, `everyone`), with the suffix `@server-group:<name>` or `@tag:<tag>` when the grant targets a group/tag, e.g. `role:ops@tag:web`. Multiple grants for the same principal: priority by subject (`user` > `device` > `group` > `role` > `everyone`), then direct grant > group > tag, then lexicographic order.
- `/v1/admin/users/{username}/access` expands `user`/`device` grants targeting a group/tag into one row per server currently in the target; `group`/`role`/`everyone` grants do not appear here (as before).
- Audit `cert.issue`: `grant_ids`, `via`, `matched_server_groups` (names), `matched_server_group_ids` (ids — a name can be reused after a rename), `matched_tags`. `grant.create`/`grant.delete`: `target_type` along with `server_group_id`/`server_group` or `tag` (the `server` field is then empty); `grant.delete` additionally records `revoked_principals`. Group/tag operation audits are written from data read before the write, so a read failure after commit does not lose the audit. New events: `server_group.create|update|delete|add_members|remove_member`, `server.tags` (details in `api/openapi.yaml`, `AuditEvent.detail`).
- Filtering grants: `GET /v1/admin/grants?target_type=…&server_group_id=…&tag=…&subject_type=everyone`. `server_id` filters only grants targeting exactly that server (not group/tag grants that cover the server).

## 7. Endpoints

| Method | Path | Notes |
| --- | --- | --- |
| GET | `/v1/admin/server-groups` | list, with members and grant count |
| POST | `/v1/admin/server-groups` | `{name, description?, server_ids?}` |
| GET/PUT/DELETE | `/v1/admin/server-groups/{id}` | PUT changes only `name`/`description`; DELETE deletes the group's grants and revokes |
| POST | `/v1/admin/server-groups/{id}/members` | `{server_ids}` — requires re-authentication |
| DELETE | `/v1/admin/server-groups/{id}/members/{server_id}` | revokes |
| PUT | `/v1/admin/servers/{id}/tags` | `{tags}` replaces the whole set — re-authentication when there is a new tag |
| GET | `/v1/admin/tags` | tags in use (on a server or in a grant) |
| POST | `/v1/admin/grants` | adds `target_type`, `server_group_id`, `tag`; `subject_type=everyone` |

## 8. Deployment and compatibility

- Apply migration `0015` first, then run the new CA. Existing grants get `target_type = 'server'`, with unchanged meaning.
- **Old CA on a DB that already has the new grant types:** signing certificates is still safe — the old CA ignores group/tag grants (it cannot join them to a server) and `everyone` grants (not among the subject types it looks for), so it grants no extra access. But listing/deleting grants on the old CA fails with a 500 when it meets a group/tag grant (`server_id` NULL). Do not run the old CA in parallel for long after new-type grants have been created; for rollback, delete group/tag/everyone grants first.
- Old clients (CLI, apps) need no change: `via` is still a string, with only new values added. The old admin portal shows group/tag grants with empty `server`/`principal` until updated.
