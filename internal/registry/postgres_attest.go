package registry

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// AdminAttestDevice: one conditional UPDATE decides (no read-then-write);
// the follow-up read only explains a refusal.
func (p *PostgresStore) AdminAttestDevice(ctx context.Context, id, adminSub, note string, at time.Time) (*Device, error) {
	if !validAttestArgs(adminSub, note) {
		return nil, ErrInvalidDevice
	}
	d, err := scanDevice(p.db.QueryRow(ctx, `UPDATE devices
		SET attested = FALSE, attestation_method = 'admin', attested_by = $2, attested_at = $3, attestation_note = $4
		WHERE id = $1 AND status = 'active' AND key_protection = ANY($5)
		  AND attestation_method <> 'platform' AND owner_sub <> $2
		RETURNING `+deviceCols, id, adminSub, at, note, hardwareKeyProtections))
	if !errors.Is(err, ErrNotFound) {
		return d, err
	}
	cur, err := p.GetDevice(ctx, id)
	if err != nil {
		return nil, err
	}
	if why := attestRefusal(cur, adminSub); why != nil {
		return nil, why
	}
	// The device changed between the UPDATE and the read (e.g. approved
	// concurrently): report the refusal as a status conflict, never retry
	// silently.
	return nil, ErrWrongStatus
}

func (p *PostgresStore) AdminUnattestDevice(ctx context.Context, id string, now time.Time) (*Device, int64, error) {
	var (
		d *Device
		n int64
	)
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		var err error
		d, err = scanDevice(tx.QueryRow(ctx, `UPDATE devices
			SET attested = FALSE, attestation_method = 'none', attested_by = '', attested_at = NULL, attestation_note = ''
			WHERE id = $1 AND attestation_method = 'admin'
			RETURNING `+deviceCols, id))
		if errors.Is(err, ErrNotFound) {
			var one int
			if err := tx.QueryRow(ctx, `SELECT 1 FROM devices WHERE id = $1`, id).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
				return ErrNotFound
			} else if err != nil {
				return err
			}
			return ErrNotAdminAttested
		}
		if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE issued_certs SET revoked = TRUE
			WHERE device_id = $1 AND NOT revoked AND valid_until > $2`, id, now)
		n = tag.RowsAffected()
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return d, n, nil
}

func (p *PostgresStore) RevokeCertsOfAdminAttested(ctx context.Context, now time.Time) (int64, int64, error) {
	var devs, n int64
	err := p.db.QueryRow(ctx, `WITH r AS (
			UPDATE issued_certs SET revoked = TRUE
			WHERE NOT revoked AND valid_until > $1
			  AND device_id IN (SELECT id FROM devices WHERE attestation_method = 'admin')
			RETURNING device_id)
		SELECT count(DISTINCT device_id), count(*) FROM r`, now).Scan(&devs, &n)
	return devs, n, err
}
