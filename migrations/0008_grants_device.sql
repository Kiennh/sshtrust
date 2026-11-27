-- Grants to a single device: subject_type = 'device', subject = devices.id
-- (32 lowercase hex chars, hex(SHA-256(device public key))[:32]).
-- The CA puts '<server>:<account>' of a device grant into a certificate only
-- when /v1/ssh/sign is called from that very device (device_id proven by
-- the proof-of-possession) by its owner, and only while the device is
-- active. Deleting such a grant revokes live certs issued to that device
-- carrying the principal.
--
-- No foreign key to devices: subject is shared with user/group grants. The
-- CA checks at creation time that the device exists and is not revoked;
-- devices are never deleted.

-- Replace the CHECK on subject_type created inline by 0003 (normally named
-- grants_subject_type_check; looked up by definition to be robust).
DO $$
DECLARE
    c TEXT;
BEGIN
    FOR c IN
        SELECT conname FROM pg_constraint
         WHERE conrelid = 'grants'::regclass AND contype = 'c'
           AND pg_get_constraintdef(oid) LIKE '%subject_type%'
           AND pg_get_constraintdef(oid) NOT LIKE '%device%'
    LOOP
        EXECUTE format('ALTER TABLE grants DROP CONSTRAINT %I', c);
    END LOOP;
END $$;

ALTER TABLE grants
    ADD CONSTRAINT grants_subject_type_check
        CHECK (subject_type IN ('user','group','device')),
    ADD CONSTRAINT grants_device_subject_check
        CHECK (subject_type <> 'device' OR subject ~ '^[0-9a-f]{32}$');
