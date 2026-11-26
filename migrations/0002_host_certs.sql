-- Host certificates issued to sshtrust-node (POST /v1/hosts/sign).
-- Kept separate from issued_certs: host certs have no device/owner and are
-- signed by the Host CA, so they never belong on the user-CA KRL.

CREATE TABLE host_certs (
    serial       NUMERIC(20) PRIMARY KEY,           -- uint64
    key_id       TEXT        NOT NULL,
    hostnames    TEXT[]      NOT NULL,
    host_key_fp  TEXT        NOT NULL,              -- SHA256:... of the certified host key
    node_client  TEXT        NOT NULL,              -- Keycloak client ID (azp) of the node
    node_sub     TEXT        NOT NULL,              -- service-account subject
    valid_after  TIMESTAMPTZ NOT NULL,
    valid_until  TIMESTAMPTZ NOT NULL,
    remote_addr  TEXT        NOT NULL DEFAULT '',
    revoked      BOOLEAN     NOT NULL DEFAULT FALSE,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX host_certs_hostnames_idx ON host_certs USING GIN (hostnames);
CREATE INDEX host_certs_node_idx ON host_certs (node_client);
