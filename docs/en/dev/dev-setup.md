# Setting up the development environment

Language: [Tiếng Việt](../../vi/dev/dev-setup.md) · English

## 1. Trying it out (dev)

Requirements: Go 1.26+, Docker (Compose v2, BuildKit), `ssh-keygen`, and a **real Keycloak** (the dev stack no longer runs a local Keycloak).

```bash
cp .env.example .env          # fill in KEYCLOAK_ISSUER, IOS_CLIENT_ID (see below); .env is in .gitignore
make up                       # postgres, CA :8443, admin portal http://localhost:5174

go build -o bin/sshtrust ./cmd/sshtrust
export SSHTRUST_CA_URL=http://localhost:8443   # only ca_url is needed: issuer, client_id, host_pattern are fetched from the CA

bin/sshtrust login            # your Keycloak account
bin/sshtrust enroll           # the device is in the pending state
# an administrator (group ADMIN_GROUP, default /sshtrust/admins) approves it in the admin portal, Devices screen
bin/sshtrust connect          # pick a server
```

`make up` generates the dev CA key, generates `deploy/.generated/ca.yaml` from `configs/ca.dev.yaml` + `.env` (issuer, audience, groups, `public_url` from `CA_PUBLIC_URL` if it is https or localhost; dev seed data is dropped) and then runs compose with `--env-file .env`. If you run compose by hand you must pass `--env-file`: `docker compose --env-file .env -f deploy/docker-compose.yml ...`. `make down` stops everything and deletes the data. `make up TUNNEL=quick` or `CLOUDFLARE_TUNNEL_TOKEN` in `.env` enables a Cloudflare Tunnel ([`deploy/README-tunnel.md` (Vietnamese)](../../../deploy/README-tunnel.md)). `make up-real` is an old alias of `make up`.

## 2. Prerequisites on the real Keycloak

Nothing is created automatically; `deploy/keycloak/evg-dev-realm.json` is no longer used by compose and is kept only as a realm sample for manual import.

- **Public client `sshtrust-admin`** for the admin portal (change it with `ADMIN_CLIENT_ID`): Authorization Code + PKCE S256, redirect URI `http://localhost:5174/*`, web origin `http://localhost:5174`. With `ADMIN_API=true`, add the **public client `sshtrust-admin-elevated`** (`ADMIN_ELEVATED_CLIENT_ID`, short-lived access token, scope mapping `manage-clients` + `view-users`) and the accompanying Keycloak prerequisites: see [`deploy/README-node.md` (Vietnamese)](../../../deploy/README-node.md), section "Keycloak Admin API using the administrator's token".
- The client used for sign-in (admin portal, CLI, iOS app) has the **`groups`** mapper (group claim in the access token) and the **audience `sshtrust-ca`** mapper (matches `CA_AUDIENCE`).
- The portal origin `http://localhost:5174` is already in `cors_origins` of `configs/ca.dev.yaml`; the portal calls the CA at `ADMIN_CA_URL` (default `http://localhost:8443`).
- If you change a `VITE_*`/`ADMIN_*` variable, rebuild the portal: run `make up` again (it already has `--build`).

## 3. Notes on the dev stack

- **Migrations** in `migrations/`: when the Postgres volume is empty they are applied automatically at initialization; if the dev DB **already exists**, run `make migrate` (applies the files not yet applied, records them in the `schema_migrations` table, safe to re-run, no need for `make down`). If 0005 reports a `node_client` shared by several servers, set `node_client = ''` for the extra servers (`UPDATE servers SET node_client = '' WHERE name = '...'`) and run it again.
- **No sample data:** with a real Keycloak, servers and grants are created through the admin portal. The examples in the docs use the server `sshd-1` (optional `sshd` profile) and the account `ubuntu-dev`: create them and the matching grants through the portal.
- **Dev sshd (optional, `sshd` profile, not run by default):** needs a node client (confidential, only Service accounts enabled, audience mapper `sshtrust-ca`) on the real Keycloak and a matching server in the CA (`node_client` = `NODE_CLIENT_ID`, name = `NODE_SERVER`); fill in `NODE_CLIENT_ID`, `NODE_CLIENT_SECRET` (dev only), `NODE_SERVER` in `.env`, then:

  ```bash
  docker compose --env-file .env -f deploy/docker-compose.yml --profile sshd up -d --build sshd   # SSH at localhost:2222
  docker compose --env-file .env -f deploy/docker-compose.yml logs sshd
  ```

  `sshtrust-node` in the container signs in using that service account, syncs principals (`/etc/ssh/sshtrust/principals/<account>`) and sends the login log back to the CA. Prod configuration: [`deploy/README-node.md`](../../../deploy/README-node.md).
- **Install a node on a new server with one command:** `curl -fsSL https://<ca>/install.sh | sudo SSHTRUST_CLIENT_ID=<node_client> SSHTRUST_CLIENT_SECRET_FILE=<file> bash` (the command is available on the server detail page in the admin portal). The CA serves it only when `public_url` and `node_dist_dir` are configured; run `make node-dist` to build the node binary. Details, `--dry-run` and `--uninstall`: [`deploy/README-node.md`](../../../deploy/README-node.md).

## 4. Admin portal in standalone dev mode

```bash
cd web/admin && npm install && npm run dev      # http://localhost:5173
```

See [`web/admin/README.md` (Vietnamese)](../../../web/admin/README.md) (environment variables, screens, code structure).

## 5. Checks before committing

```bash
make test      # unit tests + race
make lint
make clients   # build the client for the 5 desktop targets
```

For `web/admin`: `npm run lint && npm test && npm run build`. If you only edited `.md` files, there is no need to run them. Commit workflow and agent partitioning: `CLAUDE.md`.

## 6. Common problems

- The browser cannot open the sign-in page → check `KEYCLOAK_ISSUER` (https, resolvable by the browser).
- The CA returns 401 → the audience mapper `sshtrust-ca` is missing (see [`deploy/README-tunnel.md`](../../../deploy/README-tunnel.md), troubleshooting section).
- `cert` is rejected, `status` still shows `pending` → the administrator has not approved the device in the portal.
