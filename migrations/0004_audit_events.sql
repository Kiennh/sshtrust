-- Structured audit trail: columns for the fields admins filter on, plus
-- deduplication of node-reported events. Existing rows (none written by
-- earlier code) get defaults.

ALTER TABLE audit_events
    ADD COLUMN source          TEXT    NOT NULL DEFAULT 'ca',   -- 'ca' or 'node:<client-id>'
    ADD COLUMN actor_username  TEXT    NOT NULL DEFAULT '',
    ADD COLUMN target_type     TEXT    NOT NULL DEFAULT '',
    ADD COLUMN target_id       TEXT    NOT NULL DEFAULT '',
    ADD COLUMN username        TEXT    NOT NULL DEFAULT '',     -- affected user (preferred_username)
    ADD COLUMN user_sub        TEXT    NOT NULL DEFAULT '',     -- affected user's sub, when known for sure
    ADD COLUMN server          TEXT    NOT NULL DEFAULT '',     -- server name
    ADD COLUMN account         TEXT    NOT NULL DEFAULT '',
    ADD COLUMN serial          NUMERIC(20),                     -- user or host cert serial
    ADD COLUMN result          TEXT    NOT NULL DEFAULT 'ok' CHECK (result IN ('ok','denied','error')),
    ADD COLUMN remote_addr     TEXT    NOT NULL DEFAULT '',
    ADD COLUMN verified        BOOLEAN,                         -- node events: serial + key_id matched issued_certs
    ADD COLUMN idem_key        TEXT;

CREATE UNIQUE INDEX audit_events_idem_idx ON audit_events (idem_key) WHERE idem_key IS NOT NULL;
-- Newest-first pagination and per-dimension lookups.
CREATE INDEX audit_events_at_id_idx    ON audit_events (at DESC, id DESC);
CREATE INDEX audit_events_user_idx     ON audit_events (username, at DESC) WHERE username <> '';
CREATE INDEX audit_events_user_sub_idx ON audit_events (user_sub, at DESC) WHERE user_sub <> '';
CREATE INDEX audit_events_server_idx   ON audit_events (server, at DESC) WHERE server <> '';
CREATE INDEX audit_events_action_idx   ON audit_events (action, at DESC);
CREATE INDEX audit_events_serial_idx   ON audit_events (serial) WHERE serial IS NOT NULL;
CREATE INDEX audit_events_device_idx   ON audit_events (device_id, at DESC) WHERE device_id IS NOT NULL;

-- GET /v1/admin/certs pagination and retention.
CREATE INDEX issued_certs_created_idx ON issued_certs (created_at DESC, serial DESC);
CREATE INDEX issued_certs_valid_until_idx ON issued_certs (valid_until);
CREATE INDEX host_certs_valid_until_idx ON host_certs (valid_until);
