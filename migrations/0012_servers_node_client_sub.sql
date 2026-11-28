-- Pin of the node's Keycloak identity for host certificates issued from the
-- server registry (policy.host_allow, POST /v1/hosts/sign).
--
-- node_client_sub is the `sub` of the service-account user of node_client,
-- recorded by the CA when it created that client itself
-- (provision_node_client, read through the Keycloak Admin API with the
-- admin's token). When set, every node endpoint accepts a token for
-- node_client only if its sub equals it, so a human whose username mimics
-- "service-account-<client>" is refused. '' = not pinned (client attached by
-- hand, or rows created before this migration): the token is then
-- recognised by preferred_username/client_id alone and host_cert audit
-- events carry subject_pinned=false.
--
-- The CA clears it whenever node_client changes (a pin belongs to one
-- client); the CHECK keeps a pin from outliving its client.

ALTER TABLE servers ADD COLUMN IF NOT EXISTS node_client_sub TEXT NOT NULL DEFAULT '';
ALTER TABLE servers DROP CONSTRAINT IF EXISTS servers_node_client_sub_chk;
ALTER TABLE servers ADD CONSTRAINT servers_node_client_sub_chk
    CHECK (node_client_sub = '' OR node_client <> '');
