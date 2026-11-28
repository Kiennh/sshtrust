package registry

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

func nullableSerial(s *uint64) *string {
	if s == nil {
		return nil
	}
	v := u64str(*s)
	return &v
}

func nullIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func (p *PostgresStore) AppendAudit(ctx context.Context, e *AuditEvent) (bool, error) {
	return appendAudit(ctx, p.db, e)
}

// rowQuerier is a pool or a transaction.
type rowQuerier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// appendAudit is AppendAudit on q (a transaction when the event must commit
// or roll back with the change it records).
func appendAudit(ctx context.Context, q rowQuerier, e *AuditEvent) (bool, error) {
	detail, err := json.Marshal(e.Detail)
	if err != nil {
		return false, err
	}
	if e.Detail == nil {
		detail = []byte("{}")
	}
	err = q.QueryRow(ctx, `INSERT INTO audit_events
		(at, source, actor_sub, actor_username, action, target_type, target_id, username, user_sub,
		 server, account, device_id, serial, result, remote_addr, verified, detail, idem_key)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13::numeric,$14,$15,$16,$17::jsonb,$18)
		ON CONFLICT (idem_key) WHERE idem_key IS NOT NULL DO NOTHING
		RETURNING id`,
		e.At, e.Source, e.ActorSub, e.ActorUsername, e.Action, e.TargetType, e.TargetID, e.User, e.UserSub,
		e.Server, e.Account, nullIfEmpty(e.DeviceID), nullableSerial(e.Serial), e.Result, e.RemoteAddr,
		e.Verified, string(detail), nullIfEmpty(e.IdemKey)).Scan(&e.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // duplicate idempotency key
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// likeEscape escapes LIKE metacharacters (backslash is the default escape).
func likeEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

type whereBuilder struct {
	conds []string
	args  []any
}

func (w *whereBuilder) add(cond string, args ...any) {
	for _, a := range args {
		w.args = append(w.args, a)
		cond = strings.Replace(cond, "?", fmt.Sprintf("$%d", len(w.args)), 1)
	}
	w.conds = append(w.conds, cond)
}

func (w *whereBuilder) sql() string {
	if len(w.conds) == 0 {
		return "TRUE"
	}
	return strings.Join(w.conds, " AND ")
}

func (p *PostgresStore) AuditCursorAt(ctx context.Context, f AuditFilter, offset int) (*Cursor, error) {
	if offset < 0 {
		return nil, ErrNotFound
	}
	w := auditWhere(f)
	w.args = append(w.args, offset)
	var c Cursor
	var id int64
	err := p.db.QueryRow(ctx, `SELECT at, id FROM audit_events WHERE `+w.sql()+
		fmt.Sprintf(` ORDER BY at DESC, id DESC OFFSET $%d LIMIT 1`, len(w.args)), w.args...).Scan(&c.At, &id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.ID = uint64(id)
	return &c, nil
}

func (p *PostgresStore) QueryAudit(ctx context.Context, f AuditFilter) ([]*AuditEvent, error) {
	w := auditWhere(f)
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	w.args = append(w.args, limit)
	return p.queryAuditRows(ctx, w)
}

func auditWhere(f AuditFilter) *whereBuilder {
	w := &whereBuilder{}
	if f.User != "" {
		w.add("username = ?", f.User)
	}
	if f.UserSub != "" {
		w.add("user_sub = ?", f.UserSub)
	}
	if f.Actor != "" {
		w.add("(actor_username = ? OR actor_sub = ?)", f.Actor, f.Actor)
	}
	if len(f.Actions) > 0 {
		exact, prefixes := []string{}, []string{}
		for _, a := range f.Actions {
			if strings.HasSuffix(a, ".") {
				prefixes = append(prefixes, likeEscape(a)+"%")
			} else {
				exact = append(exact, a)
			}
		}
		w.add("(action = ANY(?) OR action LIKE ANY(?))", exact, prefixes)
	}
	if f.Server != "" {
		w.add("server = ?", f.Server)
	}
	if f.Account != "" {
		w.add("account = ?", f.Account)
	}
	if f.DeviceID != "" {
		w.add("device_id = ?", f.DeviceID)
	}
	if f.Serial != nil {
		w.add("serial = ?::numeric", u64str(*f.Serial))
	}
	if f.Result != "" {
		w.add("result = ?", string(f.Result))
	}
	if f.Source != "" {
		w.add("source = ?", f.Source)
	}
	if !f.From.IsZero() {
		w.add("at >= ?", f.From)
	}
	if !f.To.IsZero() {
		w.add("at < ?", f.To)
	}
	if f.After != nil {
		w.add("(at, id) < (?, ?::bigint)", f.After.At, u64str(f.After.ID))
	}
	return w
}

func (p *PostgresStore) queryAuditRows(ctx context.Context, w *whereBuilder) ([]*AuditEvent, error) {
	rows, err := p.db.Query(ctx, `SELECT id, at, source, actor_sub, actor_username, action, target_type, target_id,
		username, user_sub, server, account, COALESCE(device_id, ''), serial::text, result, remote_addr, verified,
		detail, COALESCE(idem_key, '')
		FROM audit_events WHERE `+w.sql()+fmt.Sprintf(` ORDER BY at DESC, id DESC LIMIT $%d`, len(w.args)), w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*AuditEvent
	for rows.Next() {
		var e AuditEvent
		var serial *string
		var detail []byte
		if err := rows.Scan(&e.ID, &e.At, &e.Source, &e.ActorSub, &e.ActorUsername, &e.Action, &e.TargetType,
			&e.TargetID, &e.User, &e.UserSub, &e.Server, &e.Account, &e.DeviceID, &serial, &e.Result,
			&e.RemoteAddr, &e.Verified, &detail, &e.IdemKey); err != nil {
			return nil, err
		}
		if serial != nil {
			v := parseU64(*serial)
			e.Serial = &v
		}
		if len(detail) > 0 {
			if err := json.Unmarshal(detail, &e.Detail); err != nil {
				return nil, err
			}
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

func (p *PostgresStore) PurgeAudit(ctx context.Context, cutoff, now time.Time) (int64, error) {
	var total int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		total = 0
		// Audit rows first: the live-cert check reads issued_certs/host_certs.
		tag, err := tx.Exec(ctx, `DELETE FROM audit_events e WHERE e.at < $1 AND (e.serial IS NULL OR (
			NOT EXISTS (SELECT 1 FROM issued_certs c WHERE c.serial = e.serial AND c.valid_until > $2) AND
			NOT EXISTS (SELECT 1 FROM host_certs h WHERE h.serial = e.serial AND h.valid_until > $2)))`, cutoff, now)
		if err != nil {
			return err
		}
		total = tag.RowsAffected()
		for _, q := range []string{
			`DELETE FROM issued_certs WHERE valid_until < $1`,
			`DELETE FROM host_certs WHERE valid_until < $1`,
		} {
			tag, err := tx.Exec(ctx, q, cutoff)
			if err != nil {
				return err
			}
			total += tag.RowsAffected()
		}
		return nil
	})
	return total, err
}

// certRevokedExpr: a cert of issued_certs counts as revoked if its flag is
// set or its device has a tombstone (device_delete.go, effective revocation).
const certRevokedExpr = `(issued_certs.revoked OR EXISTS (SELECT 1 FROM deleted_devices dd WHERE dd.id = issued_certs.device_id))`

const certCols = `serial::text, key_id, owner_sub, device_id, principals, valid_after, valid_until, remote_addr, ` +
	certRevokedExpr + `, created_at`

func scanCert(row pgx.Row) (*IssuedCert, error) {
	var c IssuedCert
	var serial string
	err := row.Scan(&serial, &c.KeyID, &c.OwnerSub, &c.DeviceID, &c.Principals,
		&c.ValidAfter, &c.ValidUntil, &c.RemoteAddr, &c.Revoked, &c.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	c.Serial = parseU64(serial)
	return &c, nil
}

func (p *PostgresStore) GetCert(ctx context.Context, serial uint64) (*IssuedCert, error) {
	return scanCert(p.db.QueryRow(ctx, `SELECT `+certCols+` FROM issued_certs WHERE serial = $1::numeric`, u64str(serial)))
}

func (p *PostgresStore) ListCerts(ctx context.Context, f CertFilter) ([]*IssuedCert, error) {
	var w whereBuilder
	if f.Username != "" {
		w.add("key_id = ? || '@' || device_id", f.Username)
	}
	if f.Server != "" {
		w.add("EXISTS (SELECT 1 FROM unnest(principals) pr WHERE pr LIKE ?)", likeEscape(f.Server)+":%")
	}
	if !f.ActiveAt.IsZero() {
		w.add("NOT "+certRevokedExpr+" AND valid_until > ? AND valid_after <= ?", f.ActiveAt, f.ActiveAt)
	}
	if f.After != nil {
		w.add("(created_at, serial) < (?, ?::numeric)", f.After.At, u64str(f.After.ID))
	}
	limit := f.Limit
	if limit <= 0 {
		limit = 50
	}
	w.args = append(w.args, limit)
	rows, err := p.db.Query(ctx, `SELECT `+certCols+` FROM issued_certs WHERE `+w.sql()+
		fmt.Sprintf(` ORDER BY created_at DESC, serial DESC LIMIT $%d`, len(w.args)), w.args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*IssuedCert
	for rows.Next() {
		c, err := scanCert(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}
