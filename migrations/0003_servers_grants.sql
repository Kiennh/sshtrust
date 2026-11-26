-- Servers, their login accounts, and access grants.
-- The certificate principal for (server, account) is '<servers.name>:<account>';
-- sshtrust-node writes it into the AuthorizedPrincipalsFile of <account>.
-- Deleting a server cascades to its accounts and grants; removing an account
-- cascades to its grants. The CA puts live certs carrying the affected
-- principals on the KRL (issued_certs.revoked) in the same request.

CREATE TABLE servers (
    id           TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    name         TEXT        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9.-]{0,62}$'),
    hostname     TEXT        NOT NULL CHECK (hostname <> '' AND length(hostname) <= 253),
    port         INTEGER     NOT NULL DEFAULT 22 CHECK (port BETWEEN 1 AND 65535),
    env          TEXT        NOT NULL CHECK (env IN ('dev','staging','prod')),
    description  TEXT        NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    node_client  TEXT        NOT NULL DEFAULT '',   -- Keycloak client ID (azp) of the sshtrust-node
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX servers_node_client_idx ON servers (node_client) WHERE node_client <> '';

CREATE TABLE server_accounts (
    server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    account    TEXT NOT NULL CHECK (account ~ '^[a-z_][a-z0-9_-]{0,31}$'),
    PRIMARY KEY (server_id, account)
);

CREATE TABLE grants (
    id            TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    server_id     TEXT        NOT NULL,
    account       TEXT        NOT NULL,
    subject_type  TEXT        NOT NULL CHECK (subject_type IN ('user','group')),
    subject       TEXT        NOT NULL CHECK (subject <> ''),  -- preferred_username or role
    expires_at    TIMESTAMPTZ,                                 -- NULL = no expiry
    reason        TEXT        NOT NULL DEFAULT '',
    created_by    TEXT        NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    FOREIGN KEY (server_id, account) REFERENCES server_accounts (server_id, account) ON DELETE CASCADE,
    UNIQUE (server_id, account, subject_type, subject)
);
CREATE INDEX grants_subject_idx ON grants (subject_type, subject);

-- Revocation by principal (grant/server/account removal) scans live certs.
CREATE INDEX issued_certs_principals_idx ON issued_certs USING GIN (principals);
