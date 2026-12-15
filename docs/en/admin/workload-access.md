# Workload access: SSH for CI/CD runners and AI agents

For administrators. Full design and rationale: [plans/agent-clients.md](../../vi/dev/plans/agent-clients.md) (Vietnamese). Keys, attestation, `prod` rules: [dev/keys.md](../dev/keys.md).

A **workload** is a non-interactive party that needs SSH to another server to run commands: a CI/CD runner (GitHub, GitLab) or an AI agent. A workload holds no long-term key: on each run it obtains a short-lived platform token, generates a temporary P-256 key in memory, and requests an SSH certificate valid for at most 15 minutes.

## 1. Principles to remember

- **Every decision is the admin's, made by hand on the portal.** There is no self-approval path (no config flag, no rule-based approval, no approval by a bot or another workload). A workload (including an AI agent) only *requests*; what it sends (name, description, `owner`, `reason`) is untrusted data.
- **Operating rule:** do not let an AI agent hold an admin token or drive a signed-in browser to approve on your behalf. The CA cannot tell this apart; it can only enforce a human token, a fresh sign-in, and a record of who approved.
- **One grant = server + account + command profile + TTL + source IP.** The certificate carries `force-command` and `source-address`, which sshd enforces itself.
- **Expired review means closed, not auto-renewed.** When a workload passes `review_due` (default 90 days), all its approved grants return to `pending`; they must be approved again (new request, new digest).

## 2. CA configuration (`workload:`)

Disabled by default (`enabled: false`). A commented example is in `configs/ca.dev.yaml`. Configuration loading is strict: unknown keys (including `auto_approve`) are rejected.

```yaml
workload:
  enabled: true
  max_ttl: 15m
  max_token_age: 10m
  max_servers: 20
  sensitive_approvals: 1     # 1 = one admin approves, identity recorded; set 2+ for stricter control
  review_days: 90
  max_pending: 50
  pending_ttl: 168h
  requests_per_minute: 30    # per workload, per replica
  issuers:
    - name: github
      kind: github           # github | gitlab | kubernetes | oidc | keycloak
      issuer: https://token.actions.githubusercontent.com
      audience: sshtrust-ca
      require_claims: { repository_owner: evgcorp }
```

Load-time constraints: `issuer` must be `https`; multi-tenant kinds (`github`, `gitlab`, `oidc`) require `require_claims`; a `keycloak` issuer must be a service account and its `audience` must differ from `keycloak.audience`; `sensitive_approvals >= 1`. Issuers can only be added in YAML, not from the portal.

Vault: the role that signs user certificates must allow `force-command,source-address` and have empty `default_extensions` (see `deploy/vault/README.md`, Vietnamese).

## 3. Enrollment and approval

1. **The workload enrolls itself:** `sshtrust workload enroll --name web-deploy --kind ci --owner <user> --request "server=web-stg-1 account=deploy profile=deploy-web ttl=5m reason='...'"`. The CA verifies the token (issuer, signature, `aud`, `exp`, `iat` age, `require_claims`) and creates a `pending` record. Error responses for invalid requests are deliberately generic (`access_request_invalid`); details go to the audit log. Alternatively, **an admin registers the workload in advance** on the portal (Workloads → Register workload).
2. **Approval** on the portal (requires a fresh sign-in). The screen separates the *Verified by CA* block (issuer, `sub`, pinned claims, claim snapshot) from the *Workload's statement* block (shown as plain text, sanitized). Review the profile carefully (argv, parameters, regex), the server (marked prod/root), TTL and source IP.
3. An admin can **only narrow** when approving (fewer servers, shorter TTL, set an expiry, tighten CIDRs), never widen.
4. **Sensitive grants** (server `prod`, account `root`, `policy.sensitive` patterns; computed by the CA): must target an explicit `server`, require a fixed profile (no shell), pin the workflow in the claims, include an explanatory note of at least 10 characters, and carry `sensitive_approvals` approvals. Approving without `source_cidrs` is allowed, but the certificate is not locked to an IP; the portal warns. For prod, prefer a self-hosted runner or a fixed outbound IP.
5. Each approval records the admin's name, time, digest of the content reviewed, and note. Self-approval (by the requester or the `owner`) is flagged `self_approved`; with `sensitive_approvals >= 2`, self-approvals do not count and the two approvals must come from two different admins.

## 4. Command profiles

A grant only allows running a **profile** (`/v1/admin/exec-profiles`): a fixed `argv` with `{param}` placeholders, parameters constrained by `enum` or `regex` (anchored to the full string), and `max_runtime`. Profiles are immutable: to change one, create a new version. A grant pins `profile_version`, so moving to a new version is a new approval. An overly broad regex (`.*`) is equivalent to a remote shell; the portal warns. The node rejects parameter values starting with `-`.

On the server: `sshtrust-node exec <profile>@<version>` reads `/etc/sshtrust/exec.d/` (the node syncs it from the CA, only profiles for that server), runs `execve` without a shell, enforces `max_runtime`, and writes JSON to journald: an `outcome=start` line BEFORE running (if it cannot be written the command does not run) and a closing line (`ran`, `interrupted` when the node receives SIGHUP/SIGINT/SIGTERM, or a refusal). Log filters must accept both `start` and `interrupted`. That line can be correlated with sshd's `Accepted publickey ... ID wl-<name>@<fp16> (serial N)` entry.

**Warning:** `ForceCommand` in `sshd_config` (including inside a `Match` block) overrides the certificate's `force-command`. Check with `sshtrust-node check-sshd` (the daemon also warns at startup; it detects but does not block). `check-sshd [-accounts deploy,ops]` resolves `Include` relative to `/etc/ssh`, uses `sshd -T` when it can run, and also warns about `PermitUserRC yes`, `PermitUserEnvironment yes`, and `AcceptEnv` beyond `LANG`/`LC_*` (the installer sets `PermitUserRC no`). The `deploy`/`ops` accounts are created with `deploy/workload/setup-accounts.sh`.

**pty:** only profiles declaring `pty: true` get `permit-pty`; the node refuses a terminal if the profile does not declare pty. A command with a terminal can be interactive, so the CA does not allow pty on sensitive entries. The certificate's `force-command` is `/usr/local/bin/sshtrust-node exec <profile>@<version>` (absolute path; certificates issued earlier keep the old form until they expire).

## 5. Workload side

```
sshtrust workload enroll|status|ssh|cert
sshtrust workload ssh --access web-deploy-staging web-stg-1 -- web v1.2.3
```

The token source is detected automatically: GitHub (`ACTIONS_ID_TOKEN_*`, audience `sshtrust-ca`), GitLab (`SSHTRUST_ID_TOKEN`), file (`SSHTRUST_ID_TOKEN_FILE`, Kubernetes projected token), Keycloak client credentials (`SSHTRUST_KEYCLOAK_CLIENT_ID`, `SSHTRUST_KEYCLOAK_CLIENT_SECRET_FILE` with mode 0600, `SSHTRUST_KEYCLOAK_TOKEN_URL`). HTTPS only. `--json` prints one object. Exit codes: 0 ok, 1 other error, 2 usage error, 10 waiting for approval, 11 denied or suspended, 12 expired or past review, 13 token error, 14 ssh error, 15 CA rejected the request, 16 retry later. `workload ssh` does not yet support Windows. Example GitHub/GitLab workflows: `deploy/workload/examples/`.

## 6. Operations

- **Fast cut-off:** Workloads → *Suspend* or *Revoke certificates* (no fresh sign-in needed; puts still-valid certificates on the KRL). Revoking a grant revokes all still-valid certificates of that workload. Removing a server from a group or tag also revokes the related certificates.
- **Fresh sign-in required:** enrolling in advance, approving, creating grants, lifting a suspension, deleting, creating profile versions.
- **Audit:** `workload.enroll|create|update|suspend|resume|delete|revoke_certs`, `workload.access.create|approve|reject|revoke|expire`, `exec_profile.create`; `cert.issue` carries `via=workload`, the workload, the grant, and the verified claims of the run.
- Rate limits are counted per CA replica. Detailed runbook (suspension, revocation, rotating the agent secret): `deploy/README-workload.md` (Vietnamese).

## 7. Known limitations

- There is no strict "one-time" use: a certificate can be used for multiple connections within its TTL (≤ 15 minutes). Stricter control requires a gateway (not yet available).
- A single admin who approves incorrectly, or whose account is compromised, can obtain sensitive grants when `sensitive_approvals: 1`; mitigate with fresh sign-in, mandatory notes, audit, or set it to 2.
- There are no notifications outside the portal yet; the portal shows the number of pending grants.
- Sensitive features (prod/root) should only be enabled after a full security review of the whole system (phase 5 of the plan).
