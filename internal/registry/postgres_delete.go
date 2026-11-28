package registry

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// deviceIDLockClass namespaces the per-device-ID advisory lock shared by
// device creation and DeleteDevice.
//
// Why: under READ COMMITTED an enrollment could check the tombstone before a
// concurrent delete commits, then wait on the primary key of the row being
// deleted and insert it once the delete commits, resurrecting a deleted key.
// With the lock the enrollment either runs entirely before the delete (it
// then finds the row: ErrExists) or entirely after (it finds the tombstone).
const deviceIDLockClass = 0x55a3

func lockDeviceIDTx(ctx context.Context, tx pgx.Tx, id string) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, deviceIDLockClass, id)
	return err
}

// checkNotDeletedTx takes the device-ID lock and refuses an ID that has a
// tombstone (ErrDeviceDeleted).
func checkNotDeletedTx(ctx context.Context, tx pgx.Tx, id string) error {
	if err := lockDeviceIDTx(ctx, tx, id); err != nil {
		return err
	}
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM deleted_devices WHERE id = $1`, id).Scan(&one)
	switch {
	case err == nil:
		return ErrDeviceDeleted
	case errors.Is(err, pgx.ErrNoRows):
		return nil
	}
	return err
}

func (p *PostgresStore) DeleteDevice(ctx context.Context, id, adminSub string, now time.Time, audit DeviceDeleteAudit) (*DeviceDeletion, error) {
	if !validDeleteArgs(id, adminSub, audit) {
		return nil, ErrInvalidDevice
	}
	var res *DeviceDeletion
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if err := lockDeviceIDTx(ctx, tx, id); err != nil {
			return err
		}
		// Row lock: concurrent approve/attest/revoke of this device finish
		// first or find it gone (ErrNotFound).
		d, err := scanDevice(tx.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id = $1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if d.OwnerSub == adminSub {
			return ErrSelfDelete
		}
		// Revoke first: certs keep their rows (KRL input), only the flag
		// changes. Same clock as the rest of the CA (now), not now().
		tag, err := tx.Exec(ctx, `UPDATE issued_certs SET revoked = TRUE
			WHERE device_id = $1 AND NOT revoked AND valid_until > $2`, id, now)
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `DELETE FROM grants WHERE subject_type = 'device' AND subject = $1 RETURNING id`, id)
		if err != nil {
			return err
		}
		gids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		slices.Sort(gids)
		if _, err := tx.Exec(ctx, `DELETE FROM devices WHERE id = $1`, id); err != nil {
			return err
		}
		// ON CONFLICT is defensive only: creation checks the tombstone under
		// the same lock, so a device and a tombstone never share an ID.
		if _, err := tx.Exec(ctx, `INSERT INTO deleted_devices
			(id, owner_sub, owner_username, name, device_fingerprint, deleted_by, deleted_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7) ON CONFLICT (id) DO NOTHING`,
			id, d.OwnerSub, d.OwnerUsername, d.Name, deviceKeyFingerprint(d.PublicKey), adminSub, now); err != nil {
			return err
		}
		r := &DeviceDeletion{Device: d, RevokedCerts: tag.RowsAffected(), DeletedGrants: append([]string{}, gids...)}
		// Audit in the same transaction: no event, no delete.
		e, err := audit(r)
		if err != nil {
			return err
		}
		if e == nil {
			return errors.New("registry: device delete: no audit event")
		}
		stored, err := appendAudit(ctx, tx, e)
		if err != nil {
			return err
		}
		if !stored {
			return errors.New("registry: device delete: audit event not stored (duplicate idempotency key)")
		}
		res = r
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
