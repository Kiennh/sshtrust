package registry

import (
	"context"
	"errors"
	"strings"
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
	public_key, key_protection, attested, attestation_method, attested_by, attested_at, attestation_note,
	status, created_at, COALESCE(last_seen_at, created_at)`

func scanDevice(row pgx.Row) (*Device, error) {
	var d Device
	var attestedAt *time.Time
	err := row.Scan(&d.ID, &d.OwnerSub, &d.OwnerUsername, &d.Name, &d.Platform, &d.OSVersion, &d.Serial,
		&d.PublicKey, &d.KeyProtection, &d.Attested, &d.AttestationMethod, &d.AttestedBy, &attestedAt, &d.AttestationNote,
		&d.Status, &d.CreatedAt, &d.LastSeenAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if attestedAt != nil {
		d.AttestedAt = *attestedAt
	}
	return &d, err
}

// insertDevice is the INSERT of CreateDevice / CreateDeviceLimited (d went
// through prepareNewDevice: never admin-attested).
const insertDevice = `INSERT INTO devices
	(id, owner_sub, owner_username, name, platform, os_version, serial, public_key, key_protection, attested,
	 attestation_method, status)
	VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`

func insertDeviceArgs(d *Device) []any {
	return []any{d.ID, d.OwnerSub, d.OwnerUsername, d.Name, d.Platform, d.OSVersion, d.Serial,
		d.PublicKey, d.KeyProtection, d.Attested, d.AttestationMethod, d.Status}
}

func (p *PostgresStore) CreateDevice(ctx context.Context, d *Device) error {
	// Same rule as the CHECK constraints, reported as a typed error.
	if err := prepareNewDevice(d); err != nil {
		return err
	}
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if err := checkNotDeletedTx(ctx, tx, d.ID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, insertDevice, insertDeviceArgs(d)...)
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrExists
	}
	return err
}

// deviceOwnerLockClass namespaces the per-owner advisory lock taken by
// CreateDeviceLimited.
const deviceOwnerLockClass = 0x55a2

func (p *PostgresStore) CreateDeviceLimited(ctx context.Context, d *Device, maxPending int) error {
	if err := prepareNewDevice(d); err != nil {
		return err
	}
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		// Device-ID lock first, owner lock second (DeleteDevice takes only
		// the former): a retired key is refused before the pending count,
		// like MemoryStore.
		if err := checkNotDeletedTx(ctx, tx, d.ID); err != nil {
			return err
		}
		if d.Status == StatusPending && maxPending > 0 {
			// Serialise enrollments of one owner so that concurrent requests
			// (possibly on other replicas) cannot all pass the count.
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, deviceOwnerLockClass, d.OwnerSub); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM devices WHERE owner_sub=$1 AND status='pending'`, d.OwnerSub).Scan(&n); err != nil {
				return err
			}
			if n >= maxPending {
				return ErrTooManyPending
			}
		}
		_, err := tx.Exec(ctx, insertDevice, insertDeviceArgs(d)...)
		return err
	})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		return ErrExists
	}
	return err
}

func (p *PostgresStore) ListDevicesFiltered(ctx context.Context, f DeviceFilter) ([]*Device, error) {
	var limit *int
	if f.Limit > 0 {
		limit = &f.Limit
	}
	rows, err := p.db.Query(ctx, `SELECT `+deviceCols+` FROM devices
		WHERE ($1 = '' OR status = $1) AND ($2 = '' OR owner_username = $2 OR owner_sub = $2)
		ORDER BY created_at DESC, id LIMIT $3`, string(f.Status), f.Owner, limit)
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

func (p *PostgresStore) ListDeviceOwners(ctx context.Context, limit int) ([]DeviceOwner, error) {
	var lim *int
	if limit > 0 {
		lim = &limit
	}
	// Byte order (COLLATE "C"), like the memory store and the former Go sort.
	rows, err := p.db.Query(ctx, `SELECT owner_sub, username, n, n_active, last_seen FROM (
			SELECT owner_sub,
				(array_agg(owner_username ORDER BY created_at DESC, id))[1] AS username,
				count(*) AS n, count(*) FILTER (WHERE status = 'active') AS n_active,
				max(COALESCE(last_seen_at, created_at)) AS last_seen
			FROM devices GROUP BY owner_sub) o
		ORDER BY username COLLATE "C", owner_sub COLLATE "C" LIMIT $1`, lim)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DeviceOwner
	for rows.Next() {
		var o DeviceOwner
		if err := rows.Scan(&o.Sub, &o.Username, &o.Devices, &o.ActiveDevices, &o.LastSeenAt); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

func (p *PostgresStore) GetDevice(ctx context.Context, id string) (*Device, error) {
	return scanDevice(p.db.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id=$1`, id))
}

// GetDeviceForRecheck: see Store.GetDeviceForRecheck. The row lock is held
// only for this statement (autocommit), which is enough: a cert recorded
// before the read is committed, so a later change's revocation sees it.
func (p *PostgresStore) GetDeviceForRecheck(ctx context.Context, id string) (*Device, error) {
	return scanDevice(p.db.QueryRow(ctx, `SELECT `+deviceCols+` FROM devices WHERE id=$1 FOR SHARE`, id))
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
	if c.Serial == 0 {
		return ErrInvalidSerial
	}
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
	// Flagged certs (partial index), plus certs of deleted devices whose
	// flag is not set yet (effective revocation, device_delete.go).
	rows, err := p.db.Query(ctx, `SELECT serial::text FROM issued_certs WHERE revoked AND valid_until > $1
		UNION ALL
		SELECT c.serial::text FROM issued_certs c JOIN deleted_devices d ON d.id = c.device_id
		 WHERE NOT c.revoked AND c.valid_until > $1`, now)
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
	if c.Serial == 0 {
		return ErrInvalidSerial
	}
	_, err := p.db.Exec(ctx, `INSERT INTO host_certs
		(serial, key_id, hostnames, host_key_fp, node_client, node_sub, valid_after, valid_until, remote_addr)
		VALUES ($1::numeric,$2,$3,$4,$5,$6,$7,$8,$9)`,
		u64str(c.Serial), c.KeyID, c.Hostnames, c.HostKeyFP, c.NodeClient, c.NodeSub, c.ValidAfter, c.ValidUntil, c.RemoteAddr)
	return err
}

func (p *PostgresStore) RevokedHostSerials(ctx context.Context, now time.Time) ([]uint64, error) {
	rows, err := p.db.Query(ctx, `SELECT serial::text FROM host_certs WHERE revoked AND valid_until > $1`, now)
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

func (p *PostgresStore) RevokeHostCerts(ctx context.Context, hostnames []string, nodeClient string, now time.Time) (int64, error) {
	return revokeHostCertsExec(ctx, p.db, hostnames, nodeClient, now)
}

func (p *PostgresStore) RevokeHostSerial(ctx context.Context, serial uint64) error {
	_, err := p.db.Exec(ctx, `UPDATE host_certs SET revoked=TRUE WHERE serial = $1::numeric`, u64str(serial))
	return err
}

// hostCertExecer is what pool and transaction both offer.
type hostCertExecer interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// revokeHostCertsExec: see Store.RevokeHostCerts. Hostnames are compared
// lower-cased.
func revokeHostCertsExec(ctx context.Context, db hostCertExecer, hostnames []string, nodeClient string, now time.Time) (int64, error) {
	lower := make([]string, len(hostnames))
	for i, h := range hostnames {
		lower[i] = strings.ToLower(h)
	}
	tag, err := db.Exec(ctx, `UPDATE host_certs SET revoked=TRUE
		WHERE NOT revoked AND valid_until > $1
		  AND (EXISTS (SELECT 1 FROM unnest(hostnames) h WHERE lower(h) = ANY($2::text[]))
		       OR ($3 <> '' AND node_client = $3))`, now, lower, nodeClient)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
