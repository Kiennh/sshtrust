-- Grants to a Keycloak realm role (API 0.9.0): subject_type = 'role',
-- subject = realm role name (access token claim realm_access.roles).
-- The CA puts '<server>:<account>' of a role grant into a certificate when
-- the caller's token carries exactly that realm role, under the same rules
-- as group grants (sensitive / step-up, software-key exclusion, expiry caps
-- the TTL). Deleting a role grant revokes everyone's live certs carrying
-- the principal (the CA does not know who holds the role).
--
-- Role names: registry.RoleNamePattern (no ':', reserved for future
-- "<client>:<role>" client roles). Roles Keycloak gives every user are
-- refused, case-insensitively: offline_access, uma_authorization and
-- default-roles-* (registry.ReservedRole) — a grant to them would grant the
-- whole realm.
--
-- Uniqueness stays UNIQUE (server_id, account, subject_type, subject).

ALTER TABLE grants DROP CONSTRAINT IF EXISTS grants_subject_type_check;

ALTER TABLE grants
    ADD CONSTRAINT grants_subject_type_check
        CHECK (subject_type IN ('user','group','role','device')),
    ADD CONSTRAINT grants_role_subject_check
        CHECK (subject_type <> 'role' OR (
            subject ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$'
            AND lower(subject) NOT IN ('offline_access', 'uma_authorization')
            AND lower(subject) NOT LIKE 'default-roles-%'));
