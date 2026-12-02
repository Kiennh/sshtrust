-- Hard delete of devices by an administrator (DELETE /v1/admin/devices/{id},
-- docs/vi/dev/keys.md 3.2). Supersedes the "devices are never deleted" note of 0008.
--
-- 1. issued_certs keeps its rows when a device is deleted: they are the KRL
--    input (GET /v1/krl serves every serial with revoked AND valid_until >
--    now()) and the certificate audit trail. The foreign key
--    issued_certs.device_id -> devices(id) of 0001 would forbid the delete
--    (no cascade, and a cascade would drop revoked serials from the KRL), so
--    it is dropped. The CA revokes every live cert of the device in the same
--    transaction that deletes the row; device_id stays as a plain value.
--    The constraint is looked up by definition (normally named
--    issued_certs_device_id_fkey).
--
-- 2. deleted_devices is a tombstone per deleted device ID. Device IDs are
--    derived from the device public key (hex(SHA-256(key))[:32]), so the
--    tombstone permanently retires the key: enrolling it again is refused
--    (409 device_deleted), exactly as a revoked device's key was refused
--    before (the row existed). This keeps a key removed for loss or
--    compromise from coming back as a "new" pending device, and keeps any
--    stray state keyed on the device ID (grants created concurrently with
--    the delete, old revoked certs) from ever applying to a device again.
--    The owner enrolls with a NEW key instead. Only identifiers and who/when
--    are kept, no key material beyond its fingerprint.

DO $$
DECLARE
    c TEXT;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'issued_certs'::regclass AND contype = 'f'
           AND confrelid = 'devices'::regclass
    LOOP
        EXECUTE format('ALTER TABLE issued_certs DROP CONSTRAINT %I', c);
    END LOOP;
END $$;

CREATE TABLE deleted_devices (
    id                  TEXT PRIMARY KEY,                 -- devices.id of the deleted device
    owner_sub           TEXT        NOT NULL,
    owner_username      TEXT        NOT NULL,
    name                TEXT        NOT NULL DEFAULT '',
    device_fingerprint  TEXT        NOT NULL DEFAULT '',  -- SHA256:... of the device public key
    deleted_by          TEXT        NOT NULL CHECK (deleted_by <> ''),  -- Keycloak sub of the admin
    deleted_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
