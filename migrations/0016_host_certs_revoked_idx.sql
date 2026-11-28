-- Host CA KRL (GET /v1/krl/host): host_certs.revoked exists since 0002; the CA
-- now sets it (server deleted, hostname or node_client changed, node client
-- secret rotated) and serves every serial with revoked AND valid_until > now().
-- Partial index like issued_certs_live_revoked_idx (0001). Optional for
-- correctness (the query only gets slower without it), so a CA without this
-- migration applied still works.
CREATE INDEX host_certs_live_revoked_idx ON host_certs (valid_until) WHERE revoked;
