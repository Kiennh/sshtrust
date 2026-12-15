package registry

import (
	"context"
	"encoding/json"
	"errors"
	"sort"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// Lock order of every workload mutation: the workloads row first
// (SELECT ... FOR UPDATE), then the workload_access row. Approvals,
// revocations and deletions therefore serialise per workload and cannot
// deadlock with each other or with DeleteWorkload's cascade. The sign
// endpoint's re-check reads both rows FOR SHARE, so it waits for a
// concurrent change and then sees it (or the change's revocation sweep sees
// the cert recorded just before).

const workloadCols = `id, name, kind, description, owner, issuer, subject, claims, seen_claims, source_cidrs,
	status, origin, created_by, review_due, last_seen_at, created_at, updated_at`

func scanWorkload(row pgx.Row) (*Workload, error) {
	var w Workload
	var claims, seen []byte
	err := row.Scan(&w.ID, &w.Name, &w.Kind, &w.Description, &w.Owner, &w.Issuer, &w.Subject, &claims, &seen,
		&w.SourceCIDRs, &w.Status, &w.Origin, &w.CreatedBy, &w.ReviewDue, &w.LastSeenAt, &w.CreatedAt, &w.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if w.Claims, err = unmarshalStrings(claims); err != nil {
		return nil, err
	}
	if w.SeenClaims, err = unmarshalStrings(seen); err != nil {
		return nil, err
	}
	return &w, nil
}

func unmarshalStrings(b []byte) (map[string]string, error) {
	m := map[string]string{}
	if len(b) == 0 {
		return m, nil
	}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	return m, nil
}

func marshalStrings(m map[string]string) (string, error) {
	if m == nil {
		return "{}", nil
	}
	b, err := json.Marshal(m)
	return string(b), err
}

func nonNilStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

func nullTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	return &t
}

// pgErrCode returns the SQLSTATE of err, "" if it is not a PostgreSQL error.
func pgErrCode(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

const (
	pgForeignKeyViolation = "23503"
	pgUniqueViolation     = "23505"
	pgCheckViolation      = "23514"
)

func (p *PostgresStore) insertWorkload(ctx context.Context, q execQuerier, w *Workload) error {
	claims, err := marshalStrings(w.Claims)
	if err != nil {
		return err
	}
	seen, err := marshalStrings(w.SeenClaims)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO workloads
		(id, name, kind, description, owner, issuer, subject, claims, seen_claims, source_cidrs, status, origin,
		 created_by, review_due, last_seen_at, created_at, updated_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9::jsonb,$10,$11,$12,$13,$14,$15,
		        COALESCE($16, now()), COALESCE($17, $16, now()))`,
		w.ID, w.Name, w.Kind, w.Description, w.Owner, w.Issuer, w.Subject, claims, seen, nonNilStrings(w.SourceCIDRs),
		w.Status, w.Origin, w.CreatedBy, w.ReviewDue, w.LastSeenAt, nullTime(w.CreatedAt), nullTime(w.UpdatedAt))
	switch pgErrCode(err) {
	case pgUniqueViolation:
		return ErrExists
	case pgCheckViolation:
		return ErrInvalidWorkload
	}
	return err
}

// execQuerier is a pool or a transaction.
type execQuerier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
}

// workloadCreateLockClass serialises the pending count of CreateWorkloadLimited
// across replicas.
const workloadCreateLockClass = 0x55a4

func (p *PostgresStore) CreateWorkload(ctx context.Context, w *Workload) error {
	if !validWorkload(w) {
		return ErrInvalidWorkload
	}
	return p.insertWorkload(ctx, p.db, w)
}

func (p *PostgresStore) CreateWorkloadLimited(ctx context.Context, w *Workload, maxPending int) error {
	if !validWorkload(w) {
		return ErrInvalidWorkload
	}
	return pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if w.Status == WorkloadPending && maxPending > 0 {
			if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, 0)`, workloadCreateLockClass); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM workloads WHERE status='pending'`).Scan(&n); err != nil {
				return err
			}
			if n >= maxPending {
				return ErrTooManyPending
			}
		}
		return p.insertWorkload(ctx, tx, w)
	})
}

func (p *PostgresStore) GetWorkload(ctx context.Context, id string) (*Workload, error) {
	return scanWorkload(p.db.QueryRow(ctx, `SELECT `+workloadCols+` FROM workloads WHERE id=$1`, id))
}

func (p *PostgresStore) GetWorkloadByIdentity(ctx context.Context, issuer, subject string) (*Workload, error) {
	return scanWorkload(p.db.QueryRow(ctx, `SELECT `+workloadCols+` FROM workloads WHERE issuer=$1 AND subject=$2`, issuer, subject))
}

func (p *PostgresStore) GetWorkloadForRecheck(ctx context.Context, id string) (*Workload, error) {
	return scanWorkload(p.db.QueryRow(ctx, `SELECT `+workloadCols+` FROM workloads WHERE id=$1 FOR SHARE`, id))
}

func (p *PostgresStore) ListWorkloads(ctx context.Context, f WorkloadFilter) ([]*Workload, error) {
	var limit *int
	if f.Limit > 0 {
		limit = &f.Limit
	}
	rows, err := p.db.Query(ctx, `SELECT `+workloadCols+` FROM workloads
		WHERE ($1 = '' OR status = $1) AND ($2 = '' OR kind = $2) AND ($3 = '' OR owner = $3)
		ORDER BY created_at DESC, id LIMIT $4`, string(f.Status), string(f.Kind), f.Owner, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*Workload
	for rows.Next() {
		w, err := scanWorkload(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

// revokeWorkloadCertsTx revokes the live certs of workload id.
func revokeWorkloadCertsTx(ctx context.Context, tx pgx.Tx, id string, now time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE
		WHERE owner_sub=$1 AND valid_until > $2 AND NOT `+certRevokedExpr, WorkloadOwnerSub(id), now)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// lockWorkloadTx locks and returns the workload row.
func lockWorkloadTx(ctx context.Context, tx pgx.Tx, id string) (*Workload, error) {
	return scanWorkload(tx.QueryRow(ctx, `SELECT `+workloadCols+` FROM workloads WHERE id=$1 FOR UPDATE`, id))
}

func (p *PostgresStore) UpdateWorkload(ctx context.Context, w *Workload, now time.Time) (bool, int64, error) {
	var rebound bool
	var revoked int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		cur, err := lockWorkloadTx(ctx, tx, w.ID)
		if err != nil {
			return err
		}
		next := cloneWorkload(cur)
		next.Description, next.Owner, next.SourceCIDRs = w.Description, w.Owner, cloneWorkload(w).SourceCIDRs
		next.Issuer, next.Subject, next.Claims = w.Issuer, w.Subject, cloneWorkload(w).Claims
		if !validWorkload(next) {
			return ErrInvalidWorkload
		}
		rebound = cur.Issuer != next.Issuer || cur.Subject != next.Subject || !mapsEqual(cur.Claims, next.Claims)
		status := cur.Status
		if rebound {
			status = WorkloadPending
		}
		if rebound || !sameStringSet(cur.SourceCIDRs, next.SourceCIDRs) {
			if revoked, err = revokeWorkloadCertsTx(ctx, tx, cur.ID, now); err != nil {
				return err
			}
			// Votes of pending and approved entries were cast on the old terms:
			// none may count again if the terms come back (W5-M1).
			if _, err = tx.Exec(ctx, `DELETE FROM workload_approvals WHERE access_id IN
				(SELECT id FROM workload_access WHERE workload_id=$1 AND status IN ('pending','approved'))`, cur.ID); err != nil {
				return err
			}
			if _, err = tx.Exec(ctx, `UPDATE workload_access SET status='pending', approved_digest=''
				WHERE workload_id=$1 AND status='approved'`, cur.ID); err != nil {
				return err
			}
		}
		claims, err := marshalStrings(next.Claims)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `UPDATE workloads SET description=$2, owner=$3, source_cidrs=$4, issuer=$5, subject=$6,
			claims=$7::jsonb, status=$8, updated_at=$9 WHERE id=$1`,
			cur.ID, next.Description, next.Owner, nonNilStrings(next.SourceCIDRs), next.Issuer, next.Subject, claims, status, now)
		switch pgErrCode(err) {
		case pgUniqueViolation:
			return ErrExists
		case pgCheckViolation:
			return ErrInvalidWorkload
		}
		return err
	})
	if err != nil {
		return false, 0, err
	}
	return rebound, revoked, nil
}

func (p *PostgresStore) TransitionWorkloadStatus(ctx context.Context, id string, from, to WorkloadStatus, now time.Time) (int64, error) {
	var revoked int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		w, err := lockWorkloadTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if w.Status != from {
			return ErrWrongStatus
		}
		if _, err := tx.Exec(ctx, `UPDATE workloads SET status=$2, updated_at=$3 WHERE id=$1`, id, to, now); err != nil {
			return err
		}
		if from == WorkloadPending && to == WorkloadSuspended {
			// A pending workload (rebound, or its review lapsed) was not approved
			// as it stands: nothing it carries may let a resume skip the
			// approval (L4).
			if _, err := tx.Exec(ctx, `UPDATE workloads SET review_due=NULL WHERE id=$1`, id); err != nil {
				return err
			}
		}
		if to != WorkloadActive {
			revoked, err = revokeWorkloadCertsTx(ctx, tx, id, now)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

func (p *PostgresStore) TouchWorkload(ctx context.Context, id string, at time.Time) error {
	_, err := p.db.Exec(ctx, `UPDATE workloads SET last_seen_at=$2 WHERE id=$1`, id, at)
	return err
}

func (p *PostgresStore) DeleteWorkload(ctx context.Context, id string, now time.Time) (*Workload, int64, error) {
	var w *Workload
	var revoked int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		var err error
		if w, err = lockWorkloadTx(ctx, tx, id); err != nil {
			return err
		}
		if revoked, err = revokeWorkloadCertsTx(ctx, tx, id, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM workloads WHERE id=$1`, id) // cascades to access and votes
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return w, revoked, nil
}

func (p *PostgresStore) DeleteStalePendingWorkloads(ctx context.Context, cutoff time.Time) (int64, error) {
	tag, err := p.db.Exec(ctx, `DELETE FROM workloads WHERE status='pending' AND review_due IS NULL AND created_at < $1`, cutoff)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// demoteApprovedTx returns the approved entries of a workload (except keep) to
// pending, clears their digest and deletes their votes: the votes were cast
// under the lapsed approval and must not count towards the next one (W5-M1).
// The audit log keeps the history.
func demoteApprovedTx(ctx context.Context, tx pgx.Tx, workloadID, keep string) error {
	if _, err := tx.Exec(ctx, `DELETE FROM workload_approvals WHERE access_id IN
		(SELECT id FROM workload_access WHERE workload_id=$1 AND status='approved' AND id<>$2)`, workloadID, keep); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE workload_access SET status='pending', approved_digest=''
		WHERE workload_id=$1 AND status='approved' AND id<>$2`, workloadID, keep)
	return err
}

func (p *PostgresStore) ReviewOverdueWorkloads(ctx context.Context, now time.Time) ([]*WorkloadReview, error) {
	rows, err := p.db.Query(ctx, `SELECT id FROM workloads WHERE status='active' AND review_due IS NOT NULL AND review_due <= $1 ORDER BY id`, now)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return nil, err
	}
	var out []*WorkloadReview
	for _, id := range ids {
		var rv *WorkloadReview
		err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
			// Conditional on the status and the date again under the row lock: a
			// concurrent approval may have renewed it.
			tag, err := tx.Exec(ctx, `UPDATE workloads SET status='pending', updated_at=$2
				WHERE id=$1 AND status='active' AND review_due IS NOT NULL AND review_due <= $2`, id, now)
			if err != nil || tag.RowsAffected() != 1 {
				return err
			}
			n, err := revokeWorkloadCertsTx(ctx, tx, id, now)
			if err != nil {
				return err
			}
			// Every approval was made under the lapsed review: the next approval
			// must not silently reopen the old entries (M1).
			if err = demoteApprovedTx(ctx, tx, id, ""); err != nil {
				return err
			}
			w, err := scanWorkload(tx.QueryRow(ctx, `SELECT `+workloadCols+` FROM workloads WHERE id=$1`, id))
			if err != nil {
				return err
			}
			rv = &WorkloadReview{Workload: w, RevokedCerts: n}
			return nil
		})
		if err != nil {
			return out, err
		}
		if rv != nil {
			out = append(out, rv)
		}
	}
	return out, nil
}

func (p *PostgresStore) ExpireWorkloadAccess(ctx context.Context, now time.Time) ([]*WorkloadAccess, error) {
	rows, err := p.db.Query(ctx, `UPDATE workload_access SET status='revoked'
		WHERE status IN ('pending','approved') AND expires_at IS NOT NULL AND expires_at <= $1
		RETURNING `+accessCols, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WorkloadAccess
	for rows.Next() {
		a, err := scanAccessRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// ---- exec profiles ----

const profileCols = `name, version, description, argv, params, pty, max_runtime, created_by, created_at`

func scanProfile(row pgx.Row) (*ExecProfile, error) {
	var pr ExecProfile
	var argv, params []byte
	err := row.Scan(&pr.Name, &pr.Version, &pr.Description, &argv, &params, &pr.PTY, &pr.MaxRuntime, &pr.CreatedBy, &pr.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	if len(argv) > 0 {
		if err := json.Unmarshal(argv, &pr.Argv); err != nil {
			return nil, err
		}
	}
	if len(params) > 0 {
		if err := json.Unmarshal(params, &pr.Params); err != nil {
			return nil, err
		}
	}
	if pr.Params == nil {
		pr.Params = map[string]ExecParam{}
	}
	return &pr, nil
}

func insertProfile(ctx context.Context, q execQuerier, p *ExecProfile) error {
	var argv any // SQL NULL = interactive shell
	if p.Argv != nil {
		b, err := json.Marshal(p.Argv)
		if err != nil {
			return err
		}
		argv = string(b)
	}
	params := p.Params
	if params == nil {
		params = map[string]ExecParam{}
	}
	pb, err := json.Marshal(params)
	if err != nil {
		return err
	}
	_, err = q.Exec(ctx, `INSERT INTO exec_profiles
		(name, version, description, argv, params, pty, max_runtime, created_by, created_at)
		VALUES ($1,$2,$3,$4::jsonb,$5::jsonb,$6,$7,$8, COALESCE($9, now()))`,
		p.Name, p.Version, p.Description, argv, string(pb), p.PTY, p.MaxRuntime, p.CreatedBy, nullTime(p.CreatedAt))
	switch pgErrCode(err) {
	case pgUniqueViolation:
		return ErrExists
	case pgCheckViolation:
		return ErrInvalidProfile
	}
	return err
}

// profileNameLockClass serialises version numbering of one profile name.
const profileNameLockClass = 0x55a5

func (p *PostgresStore) CreateExecProfile(ctx context.Context, pr *ExecProfile) error {
	if !validProfile(pr) {
		return ErrInvalidProfile
	}
	return insertProfile(ctx, p.db, pr)
}

func (p *PostgresStore) CreateExecProfileVersion(ctx context.Context, pr *ExecProfile) error {
	cp := cloneProfile(pr)
	cp.Version = 1
	if !validProfile(cp) {
		return ErrInvalidProfile
	}
	return pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, hashtext($2))`, profileNameLockClass, pr.Name); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `SELECT COALESCE(max(version), 0) + 1 FROM exec_profiles WHERE name=$1`, pr.Name).Scan(&cp.Version); err != nil {
			return err
		}
		if err := insertProfile(ctx, tx, cp); err != nil {
			return err
		}
		pr.Version = cp.Version
		return nil
	})
}

func (p *PostgresStore) GetExecProfile(ctx context.Context, name string, version int) (*ExecProfile, error) {
	return scanProfile(p.db.QueryRow(ctx, `SELECT `+profileCols+` FROM exec_profiles WHERE name=$1 AND version=$2`, name, version))
}

func (p *PostgresStore) ListExecProfiles(ctx context.Context) ([]*ExecProfile, error) {
	rows, err := p.db.Query(ctx, `SELECT `+profileCols+` FROM exec_profiles ORDER BY name, version`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ExecProfile{}
	for rows.Next() {
		pr, err := scanProfile(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, pr)
	}
	return out, rows.Err()
}

func (p *PostgresStore) DeleteExecProfile(ctx context.Context, name string, version int) error {
	tag, err := p.db.Exec(ctx, `DELETE FROM exec_profiles WHERE name=$1 AND version=$2`, name, version)
	if pgErrCode(err) == pgForeignKeyViolation {
		return ErrProfileInUse
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// ---- access entries ----

const accessCols = `id, workload_id, name, target_type, COALESCE(server_id,''), COALESCE(group_id,''), COALESCE(tag,''),
	account, COALESCE(profile,''), COALESCE(profile_version,0), ttl_secs, source_cidrs, sensitive, expires_at,
	reason, status, approved_digest, requested_by, created_at`

func scanAccessRow(row pgx.Row) (*WorkloadAccess, error) {
	var a WorkloadAccess
	err := row.Scan(&a.ID, &a.WorkloadID, &a.Name, &a.TargetType, &a.ServerID, &a.GroupID, &a.Tag, &a.Account,
		&a.Profile, &a.ProfileVersion, &a.TTLSecs, &a.SourceCIDRs, &a.Sensitive, &a.ExpiresAt, &a.Reason, &a.Status,
		&a.ApprovedDigest, &a.RequestedBy, &a.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

func (p *PostgresStore) CreateWorkloadAccess(ctx context.Context, a *WorkloadAccess) error {
	return p.CreateWorkloadAccessLimited(ctx, a, 0)
}

// CreateWorkloadAccessLimited counts the pending entries and inserts under the
// workload row lock, so concurrent requests cannot jointly pass the limit.
func (p *PostgresStore) CreateWorkloadAccessLimited(ctx context.Context, a *WorkloadAccess, maxPending int) error {
	if !validAccess(a) || a.Status != AccessPending || a.ApprovedDigest != "" {
		return ErrInvalidAccess
	}
	var dbErr error
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if maxPending > 0 {
			if _, err := lockWorkloadTx(ctx, tx, a.WorkloadID); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM workload_access WHERE workload_id=$1 AND status='pending'`, a.WorkloadID).Scan(&n); err != nil {
				return err
			}
			if n >= maxPending {
				return ErrTooManyPending
			}
		}
		// The INSERT error is classified after the rollback.
		_, dbErr = tx.Exec(ctx, `INSERT INTO workload_access
		(id, workload_id, name, target_type, server_id, group_id, tag, account, profile, profile_version, ttl_secs,
		 source_cidrs, sensitive, expires_at, reason, status, approved_digest, requested_by, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,'pending','',$16, COALESCE($17, now()))`,
			a.ID, a.WorkloadID, a.Name, a.Target(), nullIfEmpty(a.ServerID), nullIfEmpty(a.GroupID), nullIfEmpty(a.Tag),
			a.Account, nullIfEmpty(a.Profile), nullIfZero(a.ProfileVersion), a.TTLSecs, nonNilStrings(a.SourceCIDRs),
			a.Sensitive, a.ExpiresAt, a.Reason, a.RequestedBy, nullTime(a.CreatedAt))
		return dbErr
	})
	if err != nil && dbErr == nil {
		return err
	}
	switch pgErrCode(dbErr) {
	case pgUniqueViolation:
		return ErrExists
	case pgForeignKeyViolation:
		return ErrNotFound
	case pgCheckViolation:
		return ErrInvalidAccess
	}
	return dbErr
}

func nullIfZero(n int) *int {
	if n == 0 {
		return nil
	}
	return &n
}

func (p *PostgresStore) GetWorkloadAccess(ctx context.Context, id string) (*WorkloadAccess, error) {
	return scanAccessRow(p.db.QueryRow(ctx, `SELECT `+accessCols+` FROM workload_access WHERE id=$1`, id))
}

func (p *PostgresStore) GetWorkloadAccessForRecheck(ctx context.Context, id string) (*WorkloadAccess, error) {
	return scanAccessRow(p.db.QueryRow(ctx, `SELECT `+accessCols+` FROM workload_access WHERE id=$1 FOR SHARE`, id))
}

func (p *PostgresStore) ListWorkloadAccess(ctx context.Context, f WorkloadAccessFilter) ([]*WorkloadAccess, error) {
	rows, err := p.db.Query(ctx, `SELECT `+accessCols+` FROM workload_access
		WHERE ($1 = '' OR workload_id = $1) AND ($2 = '' OR status = $2) ORDER BY created_at, id`,
		f.WorkloadID, string(f.Status))
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []*WorkloadAccess
	for rows.Next() {
		a, err := scanAccessRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanVote(row pgx.Row) (*WorkloadApproval, error) {
	var v WorkloadApproval
	err := row.Scan(&v.AccessID, &v.AdminSub, &v.AdminName, &v.Decision, &v.Note, &v.Digest, &v.SelfApproved, &v.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	return &v, err
}

const voteCols = `access_id, admin_sub, admin_name, decision, note, digest, self_approved, created_at`

func (p *PostgresStore) ListWorkloadApprovals(ctx context.Context, accessID string) ([]*WorkloadApproval, error) {
	rows, err := p.db.Query(ctx, `SELECT `+voteCols+` FROM workload_approvals WHERE access_id=$1 ORDER BY created_at, admin_sub`, accessID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*WorkloadApproval{}
	for rows.Next() {
		v, err := scanVote(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, rows.Err()
}

// lockAccessTx locks the workload row first, then the access entry (lock
// order above) and returns both. ErrNotFound if either is gone.
func lockAccessTx(ctx context.Context, tx pgx.Tx, accessID string) (*Workload, *WorkloadAccess, error) {
	var wid string
	if err := tx.QueryRow(ctx, `SELECT workload_id FROM workload_access WHERE id=$1`, accessID).Scan(&wid); errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, ErrNotFound
	} else if err != nil {
		return nil, nil, err
	}
	w, err := lockWorkloadTx(ctx, tx, wid)
	if err != nil {
		return nil, nil, err
	}
	// Second statement: sees every change committed before the lock above.
	a, err := scanAccessRow(tx.QueryRow(ctx, `SELECT `+accessCols+` FROM workload_access WHERE id=$1 FOR UPDATE`, accessID))
	if err != nil {
		return nil, nil, err
	}
	return w, a, nil
}

func profileOfTx(ctx context.Context, tx pgx.Tx, a *WorkloadAccess) (*ExecProfile, error) {
	if a.Profile == "" {
		return nil, nil
	}
	return scanProfile(tx.QueryRow(ctx, `SELECT `+profileCols+` FROM exec_profiles WHERE name=$1 AND version=$2`, a.Profile, a.ProfileVersion))
}

func upsertVoteTx(ctx context.Context, tx pgx.Tx, v *WorkloadApproval) error {
	_, err := tx.Exec(ctx, `INSERT INTO workload_approvals
		(access_id, admin_sub, admin_name, decision, note, digest, self_approved, created_at)
		VALUES ($1,$2,$3,$4,$5,$6,$7,$8)
		ON CONFLICT (access_id, admin_sub) DO UPDATE SET admin_name=EXCLUDED.admin_name, decision=EXCLUDED.decision,
			note=EXCLUDED.note, digest=EXCLUDED.digest, self_approved=EXCLUDED.self_approved, created_at=EXCLUDED.created_at`,
		v.AccessID, v.AdminSub, v.AdminName, v.Decision, v.Note, v.Digest, v.SelfApproved, v.CreatedAt)
	return err
}

func storeAuditTx(ctx context.Context, tx pgx.Tx, e *AuditEvent, what string) error {
	if e == nil {
		return errors.New("registry: " + what + ": no audit event")
	}
	stored, err := appendAudit(ctx, tx, e)
	if err != nil {
		return err
	}
	if !stored {
		return errors.New("registry: " + what + ": audit event not stored (duplicate idempotency key)")
	}
	return nil
}

func (p *PostgresStore) ApproveWorkloadAccess(ctx context.Context, req *ApproveRequest) (*ApprovalResult, error) {
	if err := checkApproveArgs(req); err != nil {
		return nil, err
	}
	var res *ApprovalResult
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		w, a, err := lockAccessTx(ctx, tx, req.AccessID)
		if err != nil {
			return err
		}
		if a.Status != AccessPending || w.Status == WorkloadRejected {
			return ErrWrongStatus
		}
		if req.Narrow != nil {
			n, err := req.Narrow(cloneAccess(a))
			if err != nil {
				return errors.Join(ErrNarrowing, err)
			}
			if err := checkNarrowed(a, n); err != nil {
				return err
			}
			applyNarrowing(a, n)
			if _, err := tx.Exec(ctx, `UPDATE workload_access SET target_type=$2, server_id=$3, group_id=$4, tag=$5,
				account=$6, profile=$7, profile_version=$8, ttl_secs=$9, source_cidrs=$10, expires_at=$11 WHERE id=$1`,
				a.ID, a.Target(), nullIfEmpty(a.ServerID), nullIfEmpty(a.GroupID), nullIfEmpty(a.Tag), a.Account,
				nullIfEmpty(a.Profile), nullIfZero(a.ProfileVersion), a.TTLSecs, nonNilStrings(a.SourceCIDRs), a.ExpiresAt); err != nil {
				switch pgErrCode(err) {
				case pgForeignKeyViolation:
					return ErrNotFound
				case pgCheckViolation:
					return ErrNarrowing
				}
				return err
			}
		}
		if a.ExpiresAt != nil && !a.ExpiresAt.After(req.Now) {
			return ErrAccessExpired
		}
		prof, err := profileOfTx(ctx, tx, a)
		if err != nil {
			return err
		}
		digest := req.Digest(cloneWorkload(w), cloneAccess(a), prof)
		if digest == "" || digest != req.SeenDigest {
			return ErrDigestMismatch
		}
		required := requiredApprovals(a, req.SensitiveRequired)
		if a.Sensitive && utf8.RuneCountInString(req.Note) < req.SensitiveMinNote {
			return ErrNoteTooShort
		}
		prev, err := scanVote(tx.QueryRow(ctx, `SELECT `+voteCols+` FROM workload_approvals WHERE access_id=$1 AND admin_sub=$2`, a.ID, req.AdminSub))
		if err != nil && !errors.Is(err, ErrNotFound) {
			return err
		}
		if prev != nil && prev.Decision == DecisionApprove && prev.Digest == digest {
			return ErrAlreadyVoted
		}
		vote := &WorkloadApproval{AccessID: a.ID, AdminSub: req.AdminSub, AdminName: req.AdminName, Decision: DecisionApprove,
			Note: req.Note, Digest: digest, SelfApproved: selfApproval(req.AdminName, w, a), CreatedAt: req.Now}
		if err := upsertVoteTx(ctx, tx, vote); err != nil {
			return err
		}
		var votes int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM workload_approvals
			WHERE access_id=$1 AND decision='approve' AND digest=$2 AND ($3 < 2 OR NOT self_approved)`,
			a.ID, digest, required).Scan(&votes); err != nil {
			return err
		}
		res = &ApprovalResult{Access: a, Workload: w, Vote: vote, Votes: votes, Required: required, Digest: digest}
		if votes >= required {
			// Conditional on the status even though the row is locked.
			tag, err := tx.Exec(ctx, `UPDATE workload_access SET status='approved', approved_digest=$2
				WHERE id=$1 AND status='pending'`, a.ID, digest)
			if err != nil {
				return err
			}
			if tag.RowsAffected() != 1 {
				return ErrWrongStatus
			}
			a.Status, a.ApprovedDigest = AccessApproved, digest
			res.Approved = true
			if w.Status == WorkloadPending {
				tag, err := tx.Exec(ctx, `UPDATE workloads SET status='active', review_due=$2, updated_at=$3
					WHERE id=$1 AND status='pending'`, w.ID, req.ReviewDue, req.Now)
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 1 {
					w.Status, w.UpdatedAt = WorkloadActive, req.Now
					rd := req.ReviewDue
					w.ReviewDue = &rd
					res.Activated = true
				}
			} else if reviewOverdue(w, req.Now) {
				// Conditional on the status and on the review still being overdue.
				tag, err := tx.Exec(ctx, `UPDATE workloads SET review_due=$2, updated_at=$3
					WHERE id=$1 AND status='active' AND (review_due IS NULL OR review_due <= $3)`, w.ID, req.ReviewDue, req.Now)
				if err != nil {
					return err
				}
				if tag.RowsAffected() == 1 {
					// The sweep has not run yet: the older approvals belong to the
					// lapsed review and return to pending (M1).
					if err := demoteApprovedTx(ctx, tx, w.ID, a.ID); err != nil {
						return err
					}
					w.UpdatedAt = req.Now
					rd := req.ReviewDue
					w.ReviewDue = &rd
					res.Renewed = true
				}
			}
		}
		e, err := req.Audit(res)
		if err != nil {
			return err
		}
		return storeAuditTx(ctx, tx, e, "workload approve")
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (p *PostgresStore) RejectWorkloadAccess(ctx context.Context, req *RejectRequest) (*ApprovalResult, error) {
	if err := checkRejectArgs(req); err != nil {
		return nil, err
	}
	var res *ApprovalResult
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		w, a, err := lockAccessTx(ctx, tx, req.AccessID)
		if err != nil {
			return err
		}
		if a.Status != AccessPending {
			return ErrWrongStatus
		}
		digest := req.SeenDigest
		if req.Digest != nil {
			prof, err := profileOfTx(ctx, tx, a)
			if err != nil {
				return err
			}
			digest = req.Digest(cloneWorkload(w), cloneAccess(a), prof)
		}
		vote := &WorkloadApproval{AccessID: a.ID, AdminSub: req.AdminSub, AdminName: req.AdminName, Decision: DecisionReject,
			Note: req.Note, Digest: digest, SelfApproved: selfApproval(req.AdminName, w, a), CreatedAt: req.Now}
		if err := upsertVoteTx(ctx, tx, vote); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE workload_access SET status='rejected' WHERE id=$1 AND status='pending'`, a.ID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() != 1 {
			return ErrWrongStatus
		}
		a.Status = AccessRejected
		res = &ApprovalResult{Access: a, Workload: w, Vote: vote, Rejected: true, Digest: digest}
		e, err := req.Audit(res)
		if err != nil {
			return err
		}
		return storeAuditTx(ctx, tx, e, "workload reject")
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (p *PostgresStore) RevokeWorkloadAccess(ctx context.Context, id string, now time.Time) (int64, error) {
	var revoked int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		w, a, err := lockAccessTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if a.Status != AccessPending && a.Status != AccessApproved {
			return ErrWrongStatus
		}
		if _, err := tx.Exec(ctx, `UPDATE workload_access SET status='revoked' WHERE id=$1`, id); err != nil {
			return err
		}
		revoked, err = revokeWorkloadCertsTx(ctx, tx, w.ID, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	return revoked, nil
}

func (p *PostgresStore) DeleteWorkloadAccess(ctx context.Context, id string, now time.Time) (*WorkloadAccess, int64, error) {
	var a *WorkloadAccess
	var revoked int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		w, cur, err := lockAccessTx(ctx, tx, id)
		if err != nil {
			return err
		}
		a = cur
		if revoked, err = revokeWorkloadCertsTx(ctx, tx, w.ID, now); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM workload_access WHERE id=$1`, id) // votes cascade
		return err
	})
	if err != nil {
		return nil, 0, err
	}
	return a, revoked, nil
}

// revokeWorkloadEntriesTx revokes the live certs of the workloads that have an
// access entry matching where (a condition on workload_access with one
// argument: a group id or a tag set) and carrying '<server>:<account>' for a
// server of serverIDs that has the entry's account: those servers are leaving
// the entry's target. Principals revoked are added to *principals.
func revokeWorkloadEntriesTx(ctx context.Context, tx pgx.Tx, where string, arg any, serverIDs []string, now time.Time, principals *[]string) (int64, error) {
	if len(serverIDs) == 0 {
		return 0, nil
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT workload_id, account FROM workload_access WHERE `+where+` ORDER BY 1, 2`, arg)
	if err != nil {
		return 0, err
	}
	type pair struct{ wid, account string }
	pairs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (pair, error) {
		var p pair
		return p, r.Scan(&p.wid, &p.account)
	})
	if err != nil {
		return 0, err
	}
	var n int64
	for _, pr := range pairs {
		names, err := collectIDs(ctx, tx, `SELECT s.name FROM servers s
			JOIN server_accounts a ON a.server_id = s.id AND a.account = $2
			WHERE s.id = ANY($1) ORDER BY s.name`, serverIDs, pr.account)
		if err != nil {
			return 0, err
		}
		for _, name := range names {
			princ := serverPrincipal(name, pr.account)
			*principals = addPrincipal(*principals, princ)
			tag, err := tx.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE
				WHERE owner_sub = $1 AND principals @> ARRAY[$2]::text[] AND valid_until > $3 AND NOT `+certRevokedExpr,
				WorkloadOwnerSub(pr.wid), princ, now)
			if err != nil {
				return 0, err
			}
			n += tag.RowsAffected()
		}
	}
	return n, nil
}
