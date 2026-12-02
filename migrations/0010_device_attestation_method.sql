-- Why a device counts as attested (docs/vi/dev/keys.md 3, 3.1):
--   platform = the CA's attestation verifier accepted platform evidence at
--              enrollment;
--   admin    = an administrator vouched for the hardware key out of band
--              (POST /v1/admin/devices/{id}/attest); the CA trusts the
--              administrator instead of hardware evidence, and policy honours
--              it only while policy.admin_attestation is on;
--   none     = not attested (software key for policy).
-- attested keeps its original meaning, platform attestation only: it is
-- always attestation_method = 'platform', and an admin attestation never
-- sets it. A CA build that knows nothing of admin attestation (rollback)
-- therefore never treats an admin-attested device as hardware-backed; the
-- current CA derives the effective state from attestation_method and
-- policy.admin_attestation.
--
-- The length of attestation_note is checked here; its "at least 10 letters
-- or digits" rule is enforced by the CA only (regex character classes
-- depend on the database locale).
--
-- Existing rows: attested = true can only have come from the verifier, so
-- they become 'platform'; every other row is 'none'.
--
-- Admin attestation is written only by one conditional UPDATE in the CA
-- (device active, hardware key_protection, not 'platform', owner <> admin);
-- the CHECKs below are a second line of defence for the stored shape.

ALTER TABLE devices
    ADD COLUMN attestation_method TEXT        NOT NULL DEFAULT 'none',
    ADD COLUMN attested_by        TEXT        NOT NULL DEFAULT '',  -- Keycloak sub of the attesting admin
    ADD COLUMN attested_at        TIMESTAMPTZ,
    ADD COLUMN attestation_note   TEXT        NOT NULL DEFAULT '';

UPDATE devices SET attestation_method = 'platform' WHERE attested;

ALTER TABLE devices
    ADD CONSTRAINT devices_attestation_method_check
        CHECK (attestation_method IN ('none', 'platform', 'admin')),
    ADD CONSTRAINT devices_attestation_consistent_check
        CHECK (attested = (attestation_method = 'platform')),
    ADD CONSTRAINT devices_admin_attestation_check
        CHECK (CASE WHEN attestation_method = 'admin' THEN
                   attested_by <> '' AND attested_by <> owner_sub AND attested_at IS NOT NULL
                   AND key_protection <> 'software'
                   AND char_length(attestation_note) BETWEEN 10 AND 500
               ELSE
                   attested_by = '' AND attested_at IS NULL AND attestation_note = ''
               END);
