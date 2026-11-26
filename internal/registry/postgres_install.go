package registry

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

func (p *PostgresStore) CreateInstallSession(ctx context.Context, s *InstallSession) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		// Serialise session creation per server (and fail cleanly if the
		// server is gone). NO KEY UPDATE does not block FK inserts elsewhere.
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM servers WHERE id=$1 FOR NO KEY UPDATE`, s.ServerID).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM install_sessions WHERE server_id=$1 AND consumed_at IS NULL`, s.ServerID)
		if err != nil {
			return err
		}
		n = tag.RowsAffected()
		_, err = tx.Exec(ctx, `INSERT INTO install_sessions
			(id, server_id, node_client, token_hash, created_by, created_at, expires_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			s.ID, s.ServerID, s.NodeClient, s.TokenHash, s.CreatedBy, s.CreatedAt, s.ExpiresAt)
		switch pgCode(err) {
		case "23505":
			return ErrExists
		case "23503":
			return ErrNotFound
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (p *PostgresStore) ConsumeInstallSession(ctx context.Context, tokenHash []byte, ip string, now time.Time) (*InstallSession, error) {
	// One statement: two concurrent consumers can never both succeed.
	var s InstallSession
	err := p.db.QueryRow(ctx, `UPDATE install_sessions SET consumed_at=$2, consumed_ip=$3
		WHERE token_hash=$1 AND consumed_at IS NULL AND expires_at > $2
		RETURNING id, server_id, node_client, token_hash, created_by, created_at, expires_at, consumed_at, COALESCE(consumed_ip, '')`,
		tokenHash, now, ip).Scan(&s.ID, &s.ServerID, &s.NodeClient, &s.TokenHash, &s.CreatedBy, &s.CreatedAt,
		&s.ExpiresAt, &s.ConsumedAt, &s.ConsumedIP)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

func (p *PostgresStore) PurgeInstallSessions(ctx context.Context, before time.Time) (int64, error) {
	tag, err := p.db.Exec(ctx, `DELETE FROM install_sessions WHERE expires_at < $1`, before)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}
