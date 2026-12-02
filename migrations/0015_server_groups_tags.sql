-- Server groups, server tags, grants to a group/tag of servers, and grants to
-- every authenticated user (API 0.10.0, docs/vi/dev/access.md).
--
-- A grant's target is now one of:
--   target_type = 'server'       server_id (as before; server_group_id/tag NULL)
--   target_type = 'server_group' group_id  (server_id/tag NULL)
--   target_type = 'tag'          tag       (server_id/group_id NULL)
-- A group/tag grant gives '<server>:<account>' for every server that is a
-- member of the group / carries the tag AND has that login account, evaluated
-- when a certificate is requested (never copied into per-server grants):
-- adding or removing a member or tag changes access at once.
--
-- Revocation (the CA, same transaction): deleting a group/tag grant, removing
-- a server from a group, removing a tag from a server, or deleting a group
-- puts live certs carrying the affected '<server>:<account>' principals on
-- the KRL, with the subject's scope (user: that user's certs; device: that
-- device's certs; group/role/everyone: everyone's).
--
-- subject_type = 'everyone' (subject is the literal 'everyone'): every
-- authenticated (human) user. Never applies to sensitive principals (prod
-- servers, the root account, policy.sensitive patterns): the CA refuses such
-- grants (400) and policy ignores them at evaluation time. The CHECK below
-- refuses the root account here as well; env and patterns are checked by the
-- CA (they can change after the grant is created).

CREATE TABLE server_groups (
    id           TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    name         TEXT        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9.-]{0,62}$'),
    description  TEXT        NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    created_by   TEXT        NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE server_group_members (
    group_id   TEXT NOT NULL REFERENCES server_groups(id) ON DELETE CASCADE,
    server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, server_id)
);
CREATE INDEX server_group_members_server_idx ON server_group_members (server_id);

-- At most 16 tags per server (api.MaxTagsPerServer, enforced by the CA).
CREATE TABLE server_tags (
    server_id  TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    tag        TEXT NOT NULL CHECK (tag ~ '^[a-z0-9][a-z0-9-]{0,31}$'),
    PRIMARY KEY (server_id, tag)
);
CREATE INDEX server_tags_tag_idx ON server_tags (tag);

ALTER TABLE grants
    ADD COLUMN target_type TEXT NOT NULL DEFAULT 'server',
    ADD COLUMN group_id    TEXT REFERENCES server_groups(id) ON DELETE CASCADE,
    ADD COLUMN tag         TEXT;

ALTER TABLE grants ALTER COLUMN server_id DROP NOT NULL;

ALTER TABLE grants
    ADD CONSTRAINT grants_target_check CHECK (
        (target_type = 'server' AND server_id IS NOT NULL AND group_id IS NULL AND tag IS NULL)
     OR (target_type = 'server_group' AND server_id IS NULL AND group_id IS NOT NULL AND tag IS NULL)
     OR (target_type = 'tag' AND server_id IS NULL AND group_id IS NULL
         AND tag IS NOT NULL AND tag ~ '^[a-z0-9][a-z0-9-]{0,31}$')),
    -- Server targets get it from the server_accounts foreign key; group/tag
    -- targets have no such key.
    ADD CONSTRAINT grants_account_check CHECK (account ~ '^[a-z_][a-z0-9_-]{0,31}$');

-- UNIQUE (server_id, account, subject_type, subject) of 0003 still covers
-- server targets (NULL server_id never conflicts); one partial index per
-- other target.
CREATE UNIQUE INDEX grants_group_target_uniq ON grants (group_id, account, subject_type, subject)
    WHERE target_type = 'server_group';
CREATE UNIQUE INDEX grants_tag_target_uniq ON grants (tag, account, subject_type, subject)
    WHERE target_type = 'tag';

ALTER TABLE grants DROP CONSTRAINT IF EXISTS grants_subject_type_check;

ALTER TABLE grants
    ADD CONSTRAINT grants_subject_type_check
        CHECK (subject_type IN ('user','group','role','device','everyone')),
    ADD CONSTRAINT grants_everyone_check
        CHECK (subject_type <> 'everyone' OR (subject = 'everyone' AND account <> 'root'));
