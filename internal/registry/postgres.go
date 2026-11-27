package registry

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// PostgresStore implements Store on PostgreSQL (schema: migrations/).
type PostgresStore struct{ db *pgxpool.Pool }

func NewPostgresStore(ctx context.Context, dsn string) (*PostgresStore, error) {
	db, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return nil, err
	}
	if err := db.Ping(ctx); err != nil {
		return nil, err
	}
	return &PostgresStore{db: db}, nil
}

func (p *PostgresStore) Close() { p.db.Close() }

const deviceCols = `id, owner_sub, owner_username, name, platform, os_version, serial,
	public_key, key_protection, attested, status, created_at, COALESCE(last_seen_at, created_at)`

func scanDevice(row pgx.Row) (*Device, error) {
	var d Device
	err := row.Scan(&d.ID, &d.OwnerSub, &d.OwnerUsername, &d.Name, &d.Platform, &d.OSVersion, &d.Serial,
		&d.PublicKey, &d.KeyProtection, &d.Attested, &d.Status, &d.CreatedAt, &d.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &d, err
}

func (p *PostgresStore) CreateDevice(ctx context.Context, d *Device) error {
	// Same rule as the CHECK constraints, reported as a typed error.
	if !ValidKeyProtection(d.KeyProtection) || !ValidPlatform(d.Platform) {
		return ErrInvalidDevice
	}
	_, err := p.db.Exec(ctx, `INSERT INTO devices
		(id, owner_sub, owner_username, name, platform, os_version, serial, public_key, key_protection, attested, status)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
		d.ID, d.OwnerSub, d.OwnerUsername, d.Name, d.Platform, d.OSVersion, d.Serial,
		d.PublicKey, d.KeyProtection, d.Attested, d.Status)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrExists
	}
	return err
}

func (p *PostgresStore) GetDevice(ctx context.Context, id string) (*Device, error) {
	return scanDevice(p.db.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id=$1`, id))
}

func (p *PostgresStore) ListDevices(ctx context.Context, owner string) ([]*Device, error) {
	rows, err := p.db.Query(ctx, `SELECT `+deviceCols+` FROM devices
		WHERE ($1 = '' OR owner_sub = $1) ORDER BY created_at DESC`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Device
	for rows.Next() {
		d, err := scanDevice(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (p *PostgresStore) SetDeviceStatus(ctx context.Context, id string, s DeviceStatus) error {
	tag, err := p.db.Exec(ctx, `UPDATE devices SET status=$2 WHERE id=$1`, id, s)
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

func (p *PostgresStore) TransitionDeviceStatus(ctx context.Context, id string, from, to DeviceStatus) error {
	tag, err := p.db.Exec(ctx, `UPDATE devices SET status=$3 WHERE id=$1 AND status=$2`, id, from, to)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := p.db.QueryRow(ctx, `SELECT 1 FROM devices WHERE id=$1`, id).Scan(&one); errors.Is(err, pgx.ErrNoRows) {
		return ErrNotFound
	} else if err != nil {
		return err
	}
	return ErrWrongStatus
}

func (p *PostgresStore) TouchDevice(ctx context.Context, id string, at time.Time) error {
	_, err := p.db.Exec(ctx, `UPDATE devices SET last_seen_at=$2 WHERE id=$1`, id, at)
	return err
}

func (p *PostgresStore) RecordCert(ctx context.Context, c *IssuedCert) error {
	var created *time.Time
	if !c.CreatedAt.IsZero() {
		created = &c.CreatedAt
	}
	_, err := p.db.Exec(ctx, `INSERT INTO issued_certs
		(serial, key_id, owner_sub, device_id, principals, valid_after, valid_until, remote_addr, created_at)
		VALUES ($1::numeric,$2,$3,$4,$5,$6,$7,$8,COALESCE($9, now()))`,
		u64str(c.Serial), c.KeyID, c.OwnerSub, c.DeviceID, c.Principals, c.ValidAfter, c.ValidUntil, c.RemoteAddr, created)
	return err
}

func (p *PostgresStore) RevokedSerials(ctx context.Context, now time.Time) ([]uint64, error) {
	rows, err := p.db.Query(ctx, `SELECT serial::text FROM issued_certs WHERE revoked AND valid_until > $1`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []uint64
	for rows.Next() {
		var s string
		if err := rows.Scan(&s); err != nil {
			return nil, err
		}
		out = append(out, parseU64(s))
	}
	return out, rows.Err()
}

func (p *PostgresStore) RevokeCertsForDevice(ctx context.Context, id string) error {
	_, err := p.db.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE WHERE device_id=$1 AND valid_until > now()`, id)
	return err
}

func (p *PostgresStore) RevokeCertsForOwner(ctx context.Context, sub string) error {
	_, err := p.db.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE WHERE owner_sub=$1 AND valid_until > now()`, sub)
	return err
}

func (p *PostgresStore) RecordHostCert(ctx context.Context, c *HostCert) error {
	_, err := p.db.Exec(ctx, `INSERT INTO host_certs
		(serial, key_id, hostnames, host_key_fp, node_client, node_sub, valid_after, valid_until, remote_addr)
		VALUES ($1::numeric,$2,$3,$4,$5,$6,$7,$8,$9)`,
		u64str(c.Serial), c.KeyID, c.Hostnames, c.HostKeyFP, c.NodeClient, c.NodeSub, c.ValidAfter, c.ValidUntil, c.RemoteAddr)
	return err
}
