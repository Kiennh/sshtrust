-- One-time install sessions: an admin creates a session for a server and gets
-- a single-use URL <public_url>/i/<token>. Fetching it once (GET /i/{token})
-- rotates the secret of the server's Keycloak node client and returns the
-- install script with client ID, server and secret embedded.
--
-- Only SHA-256(token) is stored; the token itself exists only in the admin's
-- create response. node_client records the client the session was created
-- for: if the server's node_client changes afterwards, the session is void.
-- At most one unconsumed session per server (the CA deletes older ones when
-- creating a new one). Deleting the server deletes its sessions.

CREATE TABLE install_sessions (
    id           TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    server_id    TEXT        NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    node_client  TEXT        NOT NULL CHECK (node_client <> ''),
    token_hash   BYTEA       NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    created_by   TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ,
    consumed_ip  TEXT,
    CHECK (expires_at > created_at)
);
-- One unconsumed session per server (the store also serialises creation on
-- the server row; this is the backstop).
CREATE UNIQUE INDEX install_sessions_live_uniq ON install_sessions (server_id) WHERE consumed_at IS NULL;
CREATE INDEX install_sessions_expires_idx ON install_sessions (expires_at);
