# SSHTrust

[Tiếng Việt](README.md) · English

SSH login with **short-lived OpenSSH certificates**, bound to a **company user (Keycloak)** and a **registered, approved device**. No public keys copied onto every server, no SSH keys that live forever; servers only need OpenSSH.

## Features

**Authentication**
- Short-lived SSH certificates issued by the CA after SSO login (Keycloak); when it expires, so does the access.
- Every certificate is tied to a registered device approved by an administrator; the `KeyID` is always `<user>@<device>`, so `sshd` logs show who and from which machine.
- ECDSA P-256 device keys can live in hardware (Secure Enclave on Mac/iPhone) and cannot be exported.
- Verification works both ways: servers present a **host certificate**, so clients no longer click "yes" for unknown hosts.
- The CA key is held in HashiCorp Vault; the CA never touches users' private keys.

**Authorization**
- Grant access per server and account to a user, a group, a Keycloak role or a single device; with an expiry and a reason.
- Group servers into server groups or tags; grant once for the whole group.
- `dev` / `staging` / `prod` environments: `prod` always requires MFA, very short certificates and a hardware-backed key; `root` is always treated as sensitive.
- Instant revocation: removing a grant, changing an environment or revoking a device puts live certificates on the revocation list (KRL) that `sshd` reads.

**Operations**
- Admin portal: servers, grants, users, devices, certificates, access log.
- Full audit, including **real SSH logins** reported back by the servers (verified against the certificate that was issued).
- `sshtrust-node` on each server keeps the User CA, KRL, principals and host certificate in sync; installs with one command.
- Stateless CA that runs as several replicas behind a load balancer; PostgreSQL as the store.

**User experience**
- `sshtrust` CLI for Windows, macOS and Linux: `connect` with a filterable server picker, completion for bash/zsh/fish/PowerShell, or plain `ssh` through `ssh_config`.
- macOS menu-bar app and an iOS app with an embedded terminal.
- One machine can use several CAs (dev, prod...) with separate keys and logins.
- English for the admin portal and clients is being added (see the roadmap). Until it lands those interfaces are Vietnamese.

## Client platforms

| Platform | Status |
| --- | --- |
| Windows, macOS, Linux (CLI) | Usable; software keys, macOS gets Secure Enclave through a helper binary |
| macOS (menu-bar app) | Usable, Secure Enclave or software key; not yet notarized |
| iOS | Usable, with an embedded terminal; Secure Enclave not yet verified on a real iPhone |
| Android | Design only, no code yet |

## Roadmap

Opening `prod` depends on the two items marked **[prod blocker]**: today nobody can obtain a certificate for a `prod` server (hardware keys are not yet verified by the CA) and sessions are not recorded.

**In progress**
- Clients applying the Host CA KRL to revoke host certificates (the CA already publishes it; the CLI and apps do not use it yet).
- Vietnamese/English support for the admin portal, CLI and Apple apps.
- Trials of Secure Enclave on a real iPhone and a real Touch ID prompt.

**Next**
- **[prod blocker]** Hardware attestation verification: TPM 2.0 (Windows/Linux) with a TPM keystore on the client; App Attest for iOS (needs a paid Apple Developer account).
- **[prod blocker]** SSH gateway that records sessions (asciicast, fail-closed) and a rule forcing prod sessions through the gateway.

**Planned**
- Android app (Keystore/StrongBox, Key Attestation).
- Workload access: CI/CD runners and AI agents register once and are approved by admins in the portal; they then get minutes-long SSH certificates from their platform OIDC token, limited to approved command profiles (`force-command`, `source-address`), with no long-lived secrets.
- macOS app: admin screen, notarization; Termius/JuiceSSH compatibility mode on macOS.
- FIDO2 security keys.

Details of each plan: [docs/vi/dev/plans](docs/vi/dev/plans/) (Vietnamese).

## Documentation

Documentation is organised by reader, in Vietnamese and English: **[documentation index](docs/README.md)**.

| You are | Start with |
| --- | --- |
| A user | [Getting started](docs/en/user/getting-started.md) · [Everyday commands](docs/en/user/cli.md) |
| An administrator | [Servers and access](docs/en/admin/access-management.md) · [Installing the node](deploy/README-node.md) (Vietnamese) · [Production](deploy/README-prod.md) (Vietnamese) |
| A developer | [Architecture](docs/en/dev/architecture.md) · [Dev setup](docs/en/dev/dev-setup.md) · [Decisions](docs/en/dev/decisions.md) |

Overall technical proposal: [SSHTrust – technical proposal](https://claude.ai/artifact/6XQeXz6wVwrmf8A5A4gxWV) (Vietnamese).
