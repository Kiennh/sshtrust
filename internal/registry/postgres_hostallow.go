package registry

import (
	"context"
	"errors"

	"github.com/jackc/pgx/v5"
)

// hostAllowLockClass namespaces the advisory lock that serialises
// AddHostAllow (count + insert) across CA replicas.
const hostAllowLockClass = 0x55a4

// ListHostAllow orders by byte value (COLLATE "C"), like MemoryStore: the
// database's default collation (e.g. en_US.utf8) ignores punctuation and
// would make the order depend on how the database was created.
func (p *PostgresStore) ListHostAllow(ctx context.Context) ([]*HostAllowEntry, error) {
	rows, err := p.db.Query(ctx, `SELECT pattern, created_by, created_by_username, created_at
		FROM host_allow_patterns ORDER BY pattern COLLATE "C"`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (*HostAllowEntry, error) {
		var e HostAllowEntry
		err := r.Scan(&e.Pattern, &e.CreatedBy, &e.CreatedByUsername, &e.CreatedAt)
		return &e, err
	})
}

func (p *PostgresStore) AddHostAllow(ctx context.Context, e *HostAllowEntry, max int, audit HostAllowAudit) error {
	if !validHostAllowAdd(e, audit) {
		return ErrInvalidHostAllow
	}
	return pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		// One writer at a time: the count below stays exact and a concurrent
		// add of the same pattern finds the row instead of a unique violation.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, 0)`, hostAllowLockClass); err != nil {
			return err
		}
		var exists bool
		var n int
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM host_allow_patterns WHERE pattern = $1),
			(SELECT count(*) FROM host_allow_patterns)`, e.Pattern).Scan(&exists, &n); err != nil {
			return err
		}
		if exists {
			return ErrExists
		}
		if max > 0 && n >= max {
			return ErrHostAllowLimit
		}
		// ON CONFLICT: defensive (the lock already serialises adds).
		tag, err := tx.Exec(ctx, `INSERT INTO host_allow_patterns (pattern, created_by, created_by_username, created_at)
			VALUES ($1,$2,$3,$4) ON CONFLICT (pattern) DO NOTHING`, e.Pattern, e.CreatedBy, e.CreatedByUsername, e.CreatedAt)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrExists
		}
		cp := *e
		return appendHostAllowAudit(ctx, tx, &cp, audit)
	})
}

func (p *PostgresStore) DeleteHostAllow(ctx context.Context, pattern string, audit HostAllowAudit) (*HostAllowEntry, error) {
	if audit == nil {
		return nil, ErrInvalidHostAllow
	}
	if !validHostAllowPattern(pattern) {
		return nil, ErrNotFound // could never have been stored
	}
	var out *HostAllowEntry
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		var e HostAllowEntry
		err := tx.QueryRow(ctx, `DELETE FROM host_allow_patterns WHERE pattern = $1
			RETURNING pattern, created_by, created_by_username, created_at`, pattern).
			Scan(&e.Pattern, &e.CreatedBy, &e.CreatedByUsername, &e.CreatedAt)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := appendHostAllowAudit(ctx, tx, &e, audit); err != nil {
			return err
		}
		out = &e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// appendHostAllowAudit builds and stores the event of a host_allow change in
// its transaction; any failure aborts the change.
func appendHostAllowAudit(ctx context.Context, tx pgx.Tx, e *HostAllowEntry, audit HostAllowAudit) error {
	ev, err := audit(e)
	if err != nil {
		return err
	}
	if ev == nil {
		return errNoHostAllowAudit
	}
	stored, err := appendAudit(ctx, tx, ev)
	if err != nil {
		return err
	}
	if !stored {
		return errHostAllowAuditDup
	}
	return nil
}
