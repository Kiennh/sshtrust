-- Install sessions: the node client's current secret is now READ (not
-- rotated) when the admin creates the session
-- (POST /v1/admin/servers/{id}/install-sessions, with the admin's own
-- Keycloak token) instead of being rotated when the node fetches
-- GET /i/{token} (unauthenticated, no admin token then). A running node is
-- not affected; rotation is a separate admin operation.
--
-- secret_ciphertext holds that secret sealed with AES-256-GCM under a key
-- derived (HKDF-SHA256) from the 256-bit install token, which is never
-- stored (token_hash is SHA-256 of the token, for lookup only). A database
-- dump therefore reveals neither tokens nor secrets. The CA clears the
-- ciphertext when the session is consumed (same statement), when it is
-- superseded or cancelled (row deleted), and after expiry (periodic cleanup
-- every 10 minutes on each CA replica, and at every session creation). Sessions created before this migration have no
-- ciphertext and cannot be used: create a new one.

ALTER TABLE install_sessions
    ADD COLUMN secret_ciphertext BYTEA
        CHECK (secret_ciphertext IS NULL OR length(secret_ciphertext) BETWEEN 29 AND 2048),
    -- A consumed session never keeps a secret.
    ADD CONSTRAINT install_sessions_consumed_no_secret
        CHECK (consumed_at IS NULL OR secret_ciphertext IS NULL);
