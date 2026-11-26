-- SSHTrust initial schema

CREATE TABLE devices (
    id              TEXT PRIMARY KEY,               -- hex(SHA-256(device pubkey))[:32]
    owner_sub       TEXT        NOT NULL,           -- Keycloak subject
    owner_username  TEXT        NOT NULL,
    name            TEXT        NOT NULL,
    platform        TEXT        NOT NULL CHECK (platform IN ('windows','macos','linux','android','ios')),
    os_version      TEXT        NOT NULL DEFAULT '',
    serial          TEXT        NOT NULL DEFAULT '',
    public_key      TEXT        NOT NULL,           -- authorized_keys format
    key_protection  TEXT        NOT NULL CHECK (key_protection IN ('software','tpm','secure_enclave','android_keystore','fido2')),
    attested        BOOLEAN     NOT NULL DEFAULT FALSE,
    attestation     JSONB,                          -- raw evidence kept for audit
    status          TEXT        NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','revoked')),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at    TIMESTAMPTZ
);
CREATE INDEX devices_owner_idx ON devices (owner_sub);

CREATE TABLE issued_certs (
    serial       NUMERIC(20) PRIMARY KEY,           -- uint64
    key_id       TEXT        NOT NULL,
    owner_sub    TEXT        NOT NULL,
    device_id    TEXT        NOT NULL REFERENCES devices(id),
    principals   TEXT[]      NOT NULL,
    valid_after  TIMESTAMPTZ NOT NULL,
    valid_until  TIMESTAMPTZ NOT NULL,
    remote_addr  TEXT        NOT NULL DEFAULT '',
    revoked      BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX issued_certs_owner_idx  ON issued_certs (owner_sub);
CREATE INDEX issued_certs_device_idx ON issued_certs (device_id);
CREATE INDEX issued_certs_live_revoked_idx ON issued_certs (valid_until) WHERE revoked;

-- Generic audit trail (enrol, approve, revoke, sign, deny). Retention is
-- configurable: see audit.retention_days in the CA config.
CREATE TABLE audit_events (
    id          BIGSERIAL PRIMARY KEY,
    at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    actor_sub   TEXT        NOT NULL DEFAULT '',
    action      TEXT        NOT NULL,
    device_id   TEXT,
    detail      JSONB       NOT NULL DEFAULT '{}'::jsonb
);
CREATE INDEX audit_events_at_idx ON audit_events (at);
