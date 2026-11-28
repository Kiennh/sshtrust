-- policy.host_allow patterns managed by administrators (API 0.8.0,
-- GET/POST/DELETE /v1/admin/host-allow).
--
-- The CA decides host certificates of registry servers (POST /v1/hosts/sign,
-- node_client = azp) on the UNION of the static policy.host_allow of its
-- config file (read-only floor, not stored here) and the rows of this table.
-- The CA reads this table on every request: adding or removing a row takes
-- effect at once on every replica, without a restart. Removing a row only
-- stops NEW host certificates; certificates already issued stay valid until
-- they expire (host certs are not on the KRL).
--
-- pattern is the canonical form the CA validated (lowercase, no trailing dot;
-- exact DNS name / IP literal, or a label-wise glob with at least two literal
-- labels); it is the key, so the same pattern can be added once only.
-- created_by is the Keycloak sub of the administrator, created_by_username
-- their preferred_username for display. The CA caps the number of rows
-- (api.HostAllowMaxAdminPatterns) under an advisory lock.

CREATE TABLE IF NOT EXISTS host_allow_patterns (
    pattern             TEXT        PRIMARY KEY
                        CHECK (pattern <> '' AND length(pattern) <= 253 AND pattern = lower(pattern)
                               AND pattern !~ '[[:space:]/\\]'),
    created_by          TEXT        NOT NULL CHECK (created_by <> '' AND length(created_by) <= 255),
    created_by_username TEXT        NOT NULL DEFAULT '' CHECK (length(created_by_username) <= 255),
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
