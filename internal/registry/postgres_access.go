package registry

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

var (
	_ Store = (*PostgresStore)(nil)
	_ Store = (*MemoryStore)(nil)
)

func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

const serverCols = `s.id, s.name, s.hostname, s.port, s.env, s.description, s.node_client, s.created_at, s.updated_at,
	ARRAY(SELECT a.account FROM server_accounts a WHERE a.server_id = s.id ORDER BY a.account)`

func scanServer(row pgx.Row) (*Server, error) {
	var s Server
	err := row.Scan(&s.ID, &s.Name, &s.Hostname, &s.Port, &s.Env, &s.Description, &s.NodeClient,
		&s.CreatedAt, &s.UpdatedAt, &s.Accounts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

const grantCols = `g.id, g.server_id, g.account, g.subject_type, g.subject, g.expires_at, g.reason, g.created_by, g.created_at`

func scanGrant(row pgx.Row) (*Grant, error) {
	var g Grant
	err := row.Scan(&g.ID, &g.ServerID, &g.Account, &g.SubjectType, &g.Subject, &g.ExpiresAt,
		&g.Reason, &g.CreatedBy, &g.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

func insertAccounts(ctx context.Context, tx pgx.Tx, serverID string, accounts []string) error {
	for _, a := range accounts {
		if _, err := tx.Exec(ctx, `INSERT INTO server_accounts (server_id, account) VALUES ($1,$2)
			ON CONFLICT DO NOTHING`, serverID, a); err != nil {
			return err
		}
	}
	return nil
}

func (p *PostgresStore) CreateServer(ctx context.Context, s *Server) error {
	return pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO servers
			(id, name, hostname, port, env, description, node_client, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
			s.ID, s.Name, s.Hostname, s.Port, s.Env, s.Description, s.NodeClient, s.CreatedAt, s.UpdatedAt)
		if pgCode(err) == "23505" {
			return ErrExists
		}
		if err != nil {
			return err
		}
		return insertAccounts(ctx, tx, s.ID, s.Accounts)
	})
}

func (p *PostgresStore) GetServer(ctx context.Context, id string) (*Server, error) {
	return scanServer(p.db.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1`, id))
}

func (p *PostgresStore) ListServers(ctx context.Context) ([]*Server, error) {
	rows, err := p.db.Query(ctx, `SELECT `+serverCols+` FROM servers s ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Server
	for rows.Next() {
		s, err := scanServer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateServer(ctx context.Context, s *Server) ([]string, error) {
	var removed []string
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		// Lock the row so concurrent updates serialise their account diffs.
		cur, err := scanServer(tx.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1 FOR UPDATE`, s.ID))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE servers SET hostname=$2, port=$3, env=$4, description=$5,
			node_client=$6, updated_at=$7 WHERE id=$1`,
			s.ID, s.Hostname, s.Port, s.Env, s.Description, s.NodeClient, s.UpdatedAt); err != nil {
			return err
		}
		removed = removed[:0]
		for _, a := range cur.Accounts {
			if !slices.Contains(s.Accounts, a) {
				removed = append(removed, a)
			}
		}
		if len(removed) > 0 {
			// Cascades to grants on those accounts.
			if _, err := tx.Exec(ctx, `DELETE FROM server_accounts WHERE server_id=$1 AND account = ANY($2)`,
				s.ID, removed); err != nil {
				return err
			}
		}
		return insertAccounts(ctx, tx, s.ID, s.Accounts)
	})
	if err != nil {
		return nil, err
	}
	return removed, nil
}

func (p *PostgresStore) DeleteServer(ctx context.Context, id string) (*Server, error) {
	var out *Server
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		s, err := scanServer(tx.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM servers WHERE id=$1`, id); err != nil {
			return err
		}
		out = s
		return nil
	})
	return out, err
}

func (p *PostgresStore) CreateGrant(ctx context.Context, g *Grant) error {
	_, err := p.db.Exec(ctx, `INSERT INTO grants
		(id, server_id, account, subject_type, subject, expires_at, reason, created_by, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		g.ID, g.ServerID, g.Account, g.SubjectType, g.Subject, g.ExpiresAt, g.Reason, g.CreatedBy, g.CreatedAt)
	switch pgCode(err) {
	case "23505":
		return ErrExists
	case "23503": // server or account deleted concurrently
		return ErrNotFound
	}
	return err
}

func (p *PostgresStore) GetGrant(ctx context.Context, id string) (*Grant, error) {
	return scanGrant(p.db.QueryRow(ctx, `SELECT `+grantCols+` FROM grants g WHERE g.id=$1`, id))
}

func (p *PostgresStore) ListGrants(ctx context.Context, f GrantFilter) ([]*Grant, error) {
	rows, err := p.db.Query(ctx, `SELECT `+grantCols+` FROM grants g
		WHERE ($1 = '' OR g.server_id = $1) AND ($2 = '' OR g.subject_type = $2) AND ($3 = '' OR g.subject = $3)
		ORDER BY g.created_at, g.id`, f.ServerID, string(f.SubjectType), f.Subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Grant
	for rows.Next() {
		g, err := scanGrant(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DeleteGrant(ctx context.Context, id string) (*Grant, error) {
	return scanGrant(p.db.QueryRow(ctx, `DELETE FROM grants g WHERE g.id=$1 RETURNING `+grantCols, id))
}

func (p *PostgresStore) AccessFor(ctx context.Context, username string, roles []string, now time.Time) ([]Access, error) {
	if roles == nil {
		roles = []string{}
	}
	rows, err := p.db.Query(ctx, `SELECT `+grantCols+`, `+serverCols+`
		FROM grants g JOIN servers s ON s.id = g.server_id
		WHERE ((g.subject_type = 'user' AND $1 <> '' AND g.subject = $1)
		    OR (g.subject_type = 'group' AND g.subject = ANY($2)))
		  AND (g.expires_at IS NULL OR g.expires_at > $3)
		ORDER BY g.created_at, g.id`, username, roles, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Access
	for rows.Next() {
		var a Access
		g, s := &a.Grant, &a.Server
		if err := rows.Scan(&g.ID, &g.ServerID, &g.Account, &g.SubjectType, &g.Subject, &g.ExpiresAt,
			&g.Reason, &g.CreatedBy, &g.CreatedAt,
			&s.ID, &s.Name, &s.Hostname, &s.Port, &s.Env, &s.Description, &s.NodeClient,
			&s.CreatedAt, &s.UpdatedAt, &s.Accounts); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) RevokeCertsWithPrincipal(ctx context.Context, principal, username string, now time.Time) (int64, error) {
	tag, err := p.db.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE
		WHERE principals @> ARRAY[$1]::text[] AND valid_until > $2 AND NOT revoked
		  AND ($3 = '' OR key_id = $3 || '@' || device_id)`, principal, now, username)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) LiveCertsForOwner(ctx context.Context, sub string, now time.Time) ([]*IssuedCert, error) {
	rows, err := p.db.Query(ctx, `SELECT serial::text, key_id, owner_sub, device_id, principals,
		valid_after, valid_until, remote_addr, revoked, created_at
		FROM issued_certs WHERE owner_sub=$1 AND valid_until > $2 ORDER BY valid_until`, sub, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*IssuedCert
	for rows.Next() {
		var c IssuedCert
		var serial string
		if err := rows.Scan(&serial, &c.KeyID, &c.OwnerSub, &c.DeviceID, &c.Principals,
			&c.ValidAfter, &c.ValidUntil, &c.RemoteAddr, &c.Revoked, &c.CreatedAt); err != nil {
			return nil, err
		}
		c.Serial = parseU64(serial)
		out = append(out, &c)
	}
	return out, rows.Err()
}
