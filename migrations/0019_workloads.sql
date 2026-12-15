-- Workload access: SSH for CI runners and AI agents without a person in front
-- of the machine (docs/vi/dev/plans/agent-clients.md, section 3).
--
-- A workload is identified by a verified OIDC/Keycloak token (issuer + sub),
-- never by a long-lived secret. It is `pending` until an administrator
-- approves at least one access entry; every entry carries an immutable exec
-- profile (the command sshd forces through the certificate's force-command).
--
-- Certificates of a workload are ordinary rows of issued_certs with
-- owner_sub = 'workload:<workloads.id>' and device_id = the 16-hex
-- fingerprint prefix of the ephemeral key, so KRL and login verification work
-- unchanged. Suspending, deleting or revoking revokes them in the same
-- transaction (done by the CA, not by a trigger).
--
-- Claims in `claims` / `seen_claims` are JSON objects of strings; `claims`
-- are pinned (exact match at signing), `seen_claims` is a sanitized snapshot
-- shown to the approving administrator.

CREATE TABLE workloads (
    id            TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    name          TEXT        NOT NULL UNIQUE CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    kind          TEXT        NOT NULL CHECK (kind IN ('ci','agent')),
    description   TEXT        NOT NULL DEFAULT '' CHECK (length(description) <= 1000),  -- claimed, untrusted
    owner         TEXT        NOT NULL DEFAULT '' CHECK (length(owner) <= 200),         -- claimed username
    issuer        TEXT        NOT NULL CHECK (issuer <> '' AND length(issuer) <= 100),  -- issuer name in the CA config
    subject       TEXT        NOT NULL CHECK (subject <> '' AND length(subject) <= 512),
    claims        JSONB       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(claims) = 'object'),
    seen_claims   JSONB       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(seen_claims) = 'object'),
    source_cidrs  TEXT[]      NOT NULL DEFAULT '{}',
    status        TEXT        NOT NULL CHECK (status IN ('pending','active','suspended','rejected')),
    origin        TEXT        NOT NULL CHECK (origin IN ('self','admin')),
    created_by    TEXT        NOT NULL DEFAULT '',
    review_due    TIMESTAMPTZ,
    last_seen_at  TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);
CREATE INDEX workloads_status_idx ON workloads (status, created_at);

-- Immutable: changing a profile means inserting a new version.
CREATE TABLE exec_profiles (
    name         TEXT        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    version      INTEGER     NOT NULL CHECK (version >= 1),
    description  TEXT        NOT NULL DEFAULT '' CHECK (length(description) <= 1000),
    argv         JSONB       CHECK (argv IS NULL OR jsonb_typeof(argv) = 'array'),  -- NULL = interactive shell
    params       JSONB       NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(params) = 'object'),
    pty          BOOLEAN     NOT NULL DEFAULT false,
    max_runtime  INTEGER     NOT NULL CHECK (max_runtime BETWEEN 1 AND 3600),
    created_by   TEXT        NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (name, version)
);

CREATE TABLE workload_access (
    id              TEXT PRIMARY KEY CHECK (id ~ '^[0-9a-f]{32}$'),
    workload_id     TEXT        NOT NULL REFERENCES workloads(id) ON DELETE CASCADE,
    name            TEXT        NOT NULL CHECK (name ~ '^[a-z0-9][a-z0-9-]{0,40}$'),
    target_type     TEXT        NOT NULL CHECK (target_type IN ('server','server_group','tag')),
    server_id       TEXT        REFERENCES servers(id) ON DELETE CASCADE,
    group_id        TEXT        REFERENCES server_groups(id) ON DELETE CASCADE,
    tag             TEXT,
    account         TEXT        NOT NULL CHECK (account ~ '^[a-z_][a-z0-9_-]{0,31}$'),
    profile         TEXT,                          -- NULL = free shell (dev/staging, never root)
    profile_version INTEGER,
    ttl_secs        INTEGER     NOT NULL CHECK (ttl_secs BETWEEN 60 AND 900),
    source_cidrs    TEXT[]      NOT NULL DEFAULT '{}',
    sensitive       BOOLEAN     NOT NULL,          -- computed by the CA, never taken from a caller
    expires_at      TIMESTAMPTZ,
    reason          TEXT        NOT NULL DEFAULT '' CHECK (length(reason) <= 500),  -- claimed, untrusted
    status          TEXT        NOT NULL CHECK (status IN ('pending','approved','rejected','revoked')),
    approved_digest TEXT        NOT NULL DEFAULT '',
    requested_by    TEXT        NOT NULL CHECK (requested_by <> ''),  -- 'workload' or an admin username
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (workload_id, name),
    -- Same target rule as grants. The (server_id, account) key follows the
    -- account when it is removed from the server; group/tag targets have no
    -- such key (accounts are matched per server when signing).
    CONSTRAINT workload_access_target_check CHECK (
        (target_type = 'server' AND server_id IS NOT NULL AND group_id IS NULL AND tag IS NULL)
     OR (target_type = 'server_group' AND server_id IS NULL AND group_id IS NOT NULL AND tag IS NULL)
     OR (target_type = 'tag' AND server_id IS NULL AND group_id IS NULL
         AND tag IS NOT NULL AND tag ~ '^[a-z0-9][a-z0-9-]{0,31}$')),
    FOREIGN KEY (server_id, account) REFERENCES server_accounts (server_id, account) ON DELETE CASCADE,
    -- A profile that an entry points at cannot be deleted (default NO ACTION).
    FOREIGN KEY (profile, profile_version) REFERENCES exec_profiles (name, version),
    CONSTRAINT workload_access_profile_check CHECK ((profile IS NULL) = (profile_version IS NULL)),
    -- Defence in depth for docs section 5.2: sensitive entries name one
    -- explicit server and a fixed profile (no shell).
    CONSTRAINT workload_access_sensitive_check CHECK (
        NOT sensitive OR (target_type = 'server' AND profile IS NOT NULL)),
    CONSTRAINT workload_access_approved_check CHECK (status <> 'approved' OR approved_digest <> '')
);
CREATE INDEX workload_access_status_idx ON workload_access (status);
CREATE INDEX workload_access_server_idx ON workload_access (server_id) WHERE server_id IS NOT NULL;
CREATE INDEX workload_access_profile_idx ON workload_access (profile, profile_version) WHERE profile IS NOT NULL;

CREATE TABLE workload_approvals (
    access_id      TEXT        NOT NULL REFERENCES workload_access(id) ON DELETE CASCADE,
    admin_sub      TEXT        NOT NULL CHECK (admin_sub <> ''),
    admin_name     TEXT        NOT NULL CHECK (admin_name <> ''),
    decision       TEXT        NOT NULL CHECK (decision IN ('approve','reject')),
    note           TEXT        NOT NULL DEFAULT '' CHECK (length(note) <= 500),
    digest         TEXT        NOT NULL,           -- content the administrator saw
    self_approved  BOOLEAN     NOT NULL DEFAULT false,  -- admin created, owns or requested the entry
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (access_id, admin_sub)             -- one vote per administrator
);
