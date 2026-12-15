# SSHTrust documentation (English)

[Tiếng Việt](../vi/README.md) · [Project home](../../README.en.md)

Documentation is organised by audience. Vietnamese is the source language; this tree is the English edition.

**Coverage.** The user guide, the administrator guide and the core developer references (architecture, dev setup, client configuration, decisions, keys, access) are translated. These are **Vietnamese only** for now: the data-flow diagrams (`flows/`), the design plans (`plans/`), and the READMEs that live next to the code (`deploy/`, `apple/`, `web/admin/`, `gateway/`). Links to them are marked "(Vietnamese)".

## Users (using the client to SSH)

| Document | Contents |
| --- | --- |
| [user/getting-started.md](user/getting-started.md) | Sign in, enroll a device, get a certificate, first connection |
| [user/cli.md](user/cli.md) | Everyday commands, shell completion, `ssh <server>.sshtrust` |
| [user/multi-ca.md](user/multi-ca.md) | Using several CAs (profiles) on one machine |
| [user/macos.md](user/macos.md) | macOS: Keychain, ssh-agent, Secure Enclave, Apple apps |

## Administrators (operating the system, granting access)

| Document | Contents |
| --- | --- |
| [admin/access-management.md](admin/access-management.md) | Servers, accounts, grants, `dev/staging/prod` environments, approving devices, provisioning node clients in Keycloak, access log |
| [admin/workload-access.md](admin/workload-access.md) | Workloads (CI/CD runners, AI agents): enrollment, approving grants, command profiles, operations |
| [`web/admin/README.md`](../../web/admin/README.md) (Vietnamese) | Each admin portal screen |
| [`deploy/README-node.md`](../../deploy/README-node.md) (Vietnamese) | Installing and running `sshtrust-node`, host certificates, Keycloak Admin API |
| [`deploy/README-prod.md`](../../deploy/README-prod.md) (Vietnamese) | Production: build, reverse proxy, firewall, upgrades, monitoring |
| [`deploy/README-tunnel.md`](../../deploy/README-tunnel.md) (Vietnamese) | Cloudflare Tunnel for dev |
| [`deploy/vault/README.md`](../../deploy/vault/README.md) (Vietnamese) | Vault holding the CA key |

## Developers

| Document | Contents |
| --- | --- |
| [dev/architecture.md](dev/architecture.md) | Components, repository layout, conventions |
| [dev/dev-setup.md](dev/dev-setup.md) | Dev stack, Keycloak prerequisites, checks |
| [dev/client-config.md](dev/client-config.md) | How clients get configuration from the CA (`/v1/client-config`) |
| [dev/decisions.md](dev/decisions.md) | Settled architecture decisions |
| [dev/keys.md](dev/keys.md) | Key types, attestation, `prod` rules (reference) |
| [dev/access.md](dev/access.md) | Grants by server group, tag and `everyone` |
| [flows](../vi/dev/flows/README.md) (Vietnamese) | Data-flow diagrams (client, CA, node, portal) |
| [plans](../vi/dev/plans/) (Vietnamese) | Plans: [multi-CA](../vi/dev/plans/multi-ca.md), [workload access for CI/agents](../vi/dev/plans/agent-clients.md), [vi/en i18n](../vi/dev/plans/i18n.md) |
| [`../i18n-glossary.md`](../i18n-glossary.md) | vi/en glossary |

## Writing conventions

- Vietnamese is the source. Change behaviour in the Vietnamese file first, then update the English file with the same relative path.
- Each pair shares its relative path (`docs/vi/user/cli.md` ↔ `docs/en/user/cli.md`) and cross-links in the first lines of the file.
