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

const serverCols = `s.id, s.name, s.hostname, s.address, s.port, s.env, s.description, s.node_client, s.node_client_sub,
	COALESCE(s.node_client_rotated_at, '0001-01-01 00:00:00+00'::timestamptz), s.created_at, s.updated_at,
	ARRAY(SELECT a.account FROM server_accounts a WHERE a.server_id = s.id ORDER BY a.account),
	ARRAY(SELECT t.tag FROM server_tags t WHERE t.server_id = s.id ORDER BY t.tag),
	ARRAY(SELECT m.group_id FROM server_group_members m WHERE m.server_id = s.id ORDER BY m.group_id)`

// serverDest returns the scan destinations of serverCols.
func serverDest(s *Server) []any {
	return []any{&s.ID, &s.Name, &s.Hostname, &s.Address, &s.Port, &s.Env, &s.Description, &s.NodeClient, &s.NodeClientSub, &s.NodeClientRotatedAt,
		&s.CreatedAt, &s.UpdatedAt, &s.Accounts, &s.Tags, &s.GroupIDs}
}

func scanServer(row pgx.Row) (*Server, error) {
	var s Server
	err := row.Scan(serverDest(&s)...)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

const grantCols = `g.id, COALESCE(g.server_id, ''), g.account, g.subject_type, g.subject, g.expires_at, g.reason, g.created_by, g.created_at,
	g.target_type, COALESCE(g.group_id, ''), COALESCE(g.tag, ''),
	COALESCE((SELECT sg.name FROM server_groups sg WHERE sg.id = g.group_id), '')`

// grantDest returns the scan destinations of grantCols.
func grantDest(g *Grant) []any {
	return []any{&g.ID, &g.ServerID, &g.Account, &g.SubjectType, &g.Subject, &g.ExpiresAt,
		&g.Reason, &g.CreatedBy, &g.CreatedAt, &g.TargetType, &g.GroupID, &g.Tag, &g.GroupName}
}

func scanGrant(row pgx.Row) (*Grant, error) {
	var g Grant
	err := row.Scan(grantDest(&g)...)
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
			(id, name, hostname, address, port, env, description, node_client, node_client_sub, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)`,
			s.ID, s.Name, s.Hostname, s.Address, s.Port, s.Env, s.Description, s.NodeClient, s.NodeClientSub, s.CreatedAt, s.UpdatedAt)
		if err := serverUniqueErr(err); err != nil {
			return err
		}
		return insertAccounts(ctx, tx, s.ID, s.Accounts)
	})
}

// serverUniqueErr maps unique violations on servers to registry errors.
func serverUniqueErr(err error) error {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		if pgErr.ConstraintName == "servers_node_client_uniq" {
			return ErrNodeClientInUse
		}
		return ErrExists
	}
	return err
}

// serverLockClass namespaces the advisory locks taken per server.
const serverLockClass = 0x55a1

// lockServerTx takes the per-server transaction advisory lock: exclusive for
// mutations that take access away (DeleteGrant, UpdateServer, DeleteServer),
// shared for the post-issuance re-check of /v1/ssh/sign (AccessForRecheck).
//
// Why: under READ COMMITTED a mutation could delete a grant and run its
// revocation UPDATE before the new cert row is committed, while the sign
// re-check still sees the not-yet-committed deletion's grant. With the lock,
// either the mutation commits first (the re-check, waiting on the lock, sees
// the deletion) or the re-check finishes first (the cert row is already
// committed, so the mutation's revocation UPDATE, which starts after it gets
// the lock, sees and revokes it).
func lockServerTx(ctx context.Context, tx pgx.Tx, serverID string, shared bool) error {
	fn := "pg_advisory_xact_lock"
	if shared {
		fn = "pg_advisory_xact_lock_shared"
	}
	_, err := tx.Exec(ctx, `SELECT `+fn+`($1, hashtext($2))`, serverLockClass, serverID)
	return err
}

// revokePrincipalTx is RevokeCertsWithPrincipal inside tx; deviceID != ""
// further restricts it to certs issued to that device.
func revokePrincipalTx(ctx context.Context, tx pgx.Tx, principal, username, deviceID string, now time.Time) (int64, error) {
	tag, err := tx.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE
		WHERE principals @> ARRAY[$1]::text[] AND valid_until > $2 AND NOT `+certRevokedExpr+`
		  AND ($3 = '' OR key_id = $3 || '@' || device_id)
		  AND ($4 = '' OR device_id = $4)`, principal, now, username, deviceID)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

func (p *PostgresStore) RevokeSerial(ctx context.Context, serial uint64) error {
	_, err := p.db.Exec(ctx, `UPDATE issued_certs SET revoked=TRUE WHERE serial = $1::numeric`, u64str(serial))
	return err
}
func (p *PostgresStore) GetServer(ctx context.Context, id string) (*Server, error) {
	return scanServer(p.db.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1`, id))
}

// GetServerForRecheck: see AccessStore.GetServerForRecheck. It takes the
// per-server advisory lock SHARED (the lock that every mutation taking access
// away from the server holds exclusively: group membership, tags, accounts,
// delete) and reads the row in a NEW statement, so the snapshot postdates the
// lock: a mutation either is visible here or commits later and revokes the
// recorded certificate itself (M2; same protocol as AccessForRecheck). The
// serverCols subselects read tags, groups and accounts in that statement.
func (p *PostgresStore) GetServerForRecheck(ctx context.Context, id string) (*Server, error) {
	var out *Server
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if err := lockServerTx(ctx, tx, id, true); err != nil {
			return err
		}
		var err error
		out, err = scanServer(tx.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1 FOR SHARE OF s`, id))
		return err
	})
	return out, err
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

func (p *PostgresStore) PinNodeClientSub(ctx context.Context, id, nodeClient, sub string) error {
	tag, err := p.db.Exec(ctx, `UPDATE servers SET node_client_sub=$3
		WHERE id=$1 AND $2 <> '' AND node_client=$2`, id, nodeClient, sub)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

// RotateNodeClient: the row update and the host cert revocation share one
// transaction (see AccessStore.RotateNodeClient). GREATEST keeps the mark
// monotonic when replicas with slightly different clocks rotate concurrently.
func (p *PostgresStore) RotateNodeClient(ctx context.Context, id, nodeClient string, now time.Time) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE servers
			SET node_client_rotated_at = GREATEST(COALESCE(node_client_rotated_at, $3), $3)
			WHERE id=$1 AND $2 <> '' AND node_client=$2`, id, nodeClient, now)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		n, err = revokeHostCertsExec(ctx, tx, nil, nodeClient, now)
		return err
	})
	if err != nil {
		return 0, err
	}
	return n, nil
}

func (p *PostgresStore) UpdateServer(ctx context.Context, s *Server, now time.Time, plan RevokePlan) (*ServerMutation, error) {
	var res *ServerMutation
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if err := lockServerTx(ctx, tx, s.ID, false); err != nil {
			return err
		}
		// Lock the row so concurrent updates serialise their account diffs.
		cur, err := scanServer(tx.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1 FOR UPDATE`, s.ID))
		if err != nil {
			return err
		}
		// SET expressions see the old row: the pinned sub and the rotation mark
		// survive only while node_client is unchanged (keptNodeClientSub,
		// keptNodeClientRotatedAt).
		_, err = tx.Exec(ctx, `UPDATE servers SET hostname=$2, port=$3, env=$4, description=$5, address=$8,
			node_client_sub = CASE WHEN $6 <> '' AND node_client = $6 THEN node_client_sub ELSE '' END,
			node_client_rotated_at = CASE WHEN $6 <> '' AND node_client = $6 THEN node_client_rotated_at ELSE NULL END,
			node_client=$6, updated_at=$7 WHERE id=$1`,
			s.ID, s.Hostname, s.Port, s.Env, s.Description, s.NodeClient, s.UpdatedAt, s.Address)
		if err := serverUniqueErr(err); err != nil {
			return err
		}
		upd := cloneServer(s)
		upd.Name, upd.CreatedAt = cur.Name, cur.CreatedAt
		upd.NodeClientSub = keptNodeClientSub(cur, upd.NodeClient)
		res = &ServerMutation{RemovedAccounts: []string{}, DeletedGrants: []string{}}
		for _, a := range cur.Accounts {
			if !slices.Contains(s.Accounts, a) {
				res.RemovedAccounts = append(res.RemovedAccounts, a)
			}
		}
		var planned []string
		if plan != nil {
			planned = plan(cloneServer(cur), upd)
		}
		res.RevokedAccounts = revokeAccounts(res.RemovedAccounts, planned)
		if len(res.RemovedAccounts) > 0 {
			rows, err := tx.Query(ctx, `SELECT id FROM grants WHERE server_id=$1 AND account = ANY($2) ORDER BY id`,
				s.ID, res.RemovedAccounts)
			if err != nil {
				return err
			}
			ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
			if err != nil {
				return err
			}
			res.DeletedGrants = append(res.DeletedGrants, ids...)
			// Cascades to grants on those accounts.
			if _, err := tx.Exec(ctx, `DELETE FROM server_accounts WHERE server_id=$1 AND account = ANY($2)`,
				s.ID, res.RemovedAccounts); err != nil {
				return err
			}
		}
		if err := insertAccounts(ctx, tx, s.ID, s.Accounts); err != nil {
			return err
		}
		for _, a := range res.RevokedAccounts {
			n, err := revokePrincipalTx(ctx, tx, serverPrincipal(cur.Name, a), "", "", now)
			if err != nil {
				return err
			}
			res.RevokedCerts += n
		}
		names, client := hostCertRevocation(cur, upd)
		n, err := revokeHostCertsExec(ctx, tx, names, client, now)
		if err != nil {
			return err
		}
		res.RevokedHostCerts = n
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
func (p *PostgresStore) DeleteServer(ctx context.Context, id string, now time.Time) (*Server, *ServerMutation, error) {
	var out *Server
	var res *ServerMutation
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if err := lockServerTx(ctx, tx, id, false); err != nil {
			return err
		}
		s, err := scanServer(tx.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1 FOR UPDATE`, id))
		if err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT id FROM grants WHERE server_id=$1 ORDER BY id`, id)
		if err != nil {
			return err
		}
		ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM servers WHERE id=$1`, id); err != nil {
			return err
		}
		res = &ServerMutation{RemovedAccounts: slices.Clone(s.Accounts), RevokedAccounts: slices.Clone(s.Accounts),
			DeletedGrants: append([]string{}, ids...)}
		for _, a := range s.Accounts {
			n, err := revokePrincipalTx(ctx, tx, serverPrincipal(s.Name, a), "", "", now)
			if err != nil {
				return err
			}
			res.RevokedCerts += n
		}
		names, client := hostCertRevocation(s, nil)
		n, err := revokeHostCertsExec(ctx, tx, names, client, now)
		if err != nil {
			return err
		}
		res.RevokedHostCerts = n
		out = s
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, res, nil
}
func (p *PostgresStore) CreateGrant(ctx context.Context, g *Grant) error {
	// The CHECK constraints refuse the same; checking first also keeps a
	// NULLIF'd empty field from slipping through a CHECK that NULL passes.
	if !validGrant(g) {
		return ErrInvalidGrant
	}
	_, err := p.db.Exec(ctx, `INSERT INTO grants
		(id, server_id, account, subject_type, subject, expires_at, reason, created_by, created_at, target_type, group_id, tag)
		VALUES ($1,NULLIF($2,''),$3,$4,$5,$6,$7,$8,$9,$10,NULLIF($11,''),NULLIF($12,''))`,
		g.ID, g.ServerID, g.Account, g.SubjectType, g.Subject, g.ExpiresAt, g.Reason, g.CreatedBy, g.CreatedAt,
		string(g.Target()), g.GroupID, g.Tag)
	switch pgCode(err) {
	case "23505":
		return ErrExists
	case "23503": // server, account or server group deleted concurrently
		return ErrNotFound
	case "23514":
		return ErrInvalidGrant
	}
	return err
}

func (p *PostgresStore) GetGrant(ctx context.Context, id string) (*Grant, error) {
	return scanGrant(p.db.QueryRow(ctx, `SELECT `+grantCols+` FROM grants g WHERE g.id=$1`, id))
}

// grantFilterWhere uses $1..$6 (grantFilterArgs).
const grantFilterWhere = `($1 = '' OR g.server_id = $1) AND ($2 = '' OR g.subject_type = $2) AND ($3 = '' OR g.subject = $3)
	AND ($4 = '' OR g.target_type = $4) AND ($5 = '' OR g.group_id = $5) AND ($6 = '' OR g.tag = $6)`

func grantFilterArgs(f *GrantFilter) []any {
	return []any{f.ServerID, string(f.SubjectType), f.Subject, string(f.TargetType), f.GroupID, f.Tag}
}

// ListGrants pages with a keyset on (created_at, id) (index grants_created_idx):
// LIMIT NULL = no limit.
func (p *PostgresStore) ListGrants(ctx context.Context, f GrantFilter) ([]*Grant, error) {
	var afterAt *time.Time
	afterID := ""
	if f.After != nil {
		t := f.After.CreatedAt
		afterAt, afterID = &t, f.After.ID
	}
	var limit *int64
	if f.Limit > 0 {
		l := int64(f.Limit)
		limit = &l
	}
	rows, err := p.db.Query(ctx, `SELECT `+grantCols+` FROM grants g
		WHERE `+grantFilterWhere+`
		  AND ($7::timestamptz IS NULL OR (g.created_at, g.id) > ($7::timestamptz, $8::text))
		ORDER BY g.created_at, g.id
		LIMIT $9`, append(grantFilterArgs(&f), afterAt, afterID, limit)...)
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

func (p *PostgresStore) CountGrants(ctx context.Context, f GrantFilter) (int64, error) {
	var n int64
	err := p.db.QueryRow(ctx, `SELECT count(*) FROM grants g WHERE `+grantFilterWhere, grantFilterArgs(&f)...).Scan(&n)
	return n, err
}

func (p *PostgresStore) DeleteGrant(ctx context.Context, id string, now time.Time) (*Grant, string, int64, error) {
	d, err := p.DeleteGrantDetail(ctx, id, now)
	if err != nil {
		return nil, "", 0, err
	}
	return d.Grant, d.Server, d.RevokedCerts, nil
}

func (p *PostgresStore) DeleteGrantDetail(ctx context.Context, id string, now time.Time) (*GrantDeletion, error) {
	var g *Grant
	var server string
	var n int64
	ps := []string{}
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		var target TargetType
		var serverID, groupID, tag string
		err := tx.QueryRow(ctx, `SELECT target_type, COALESCE(server_id, ''), COALESCE(group_id, ''), COALESCE(tag, '')
			FROM grants WHERE id=$1`, id).Scan(&target, &serverID, &groupID, &tag)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		} else if err != nil {
			return err
		}
		if target != TargetServer {
			g, n, err = deleteTargetGrantTx(ctx, tx, id, target, groupID, tag, now, &ps)
			return err
		}
		if err := lockServerTx(ctx, tx, serverID, false); err != nil {
			return err
		}
		g, err = scanGrant(tx.QueryRow(ctx, `DELETE FROM grants g WHERE g.id=$1 RETURNING `+grantCols, id))
		if err != nil {
			return err
		}
		err = tx.QueryRow(ctx, `SELECT name FROM servers WHERE id=$1`, g.ServerID).Scan(&server)
		if errors.Is(err, pgx.ErrNoRows) {
			server = ""
			return nil
		}
		if err != nil {
			return err
		}
		username, deviceID := revokeScope(g)
		ps = append(ps, serverPrincipal(server, g.Account))
		n, err = revokePrincipalTx(ctx, tx, serverPrincipal(server, g.Account), username, deviceID, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return &GrantDeletion{Grant: g, Server: server, RevokedPrincipals: ps, RevokedCerts: n}, nil
}
func (p *PostgresStore) AccessFor(ctx context.Context, subj AccessSubjects, now time.Time) ([]Access, error) {
	return accessFor(ctx, p.db, subj, now)
}

func (p *PostgresStore) AccessForRecheck(ctx context.Context, subj AccessSubjects, now time.Time, lockServers []string) ([]Access, error) {
	var out []Access
	ids := slices.Clone(lockServers)
	slices.Sort(ids) // fixed order: no lock-order deadlocks between re-checks
	ids = slices.Compact(ids)
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		for _, id := range ids {
			if err := lockServerTx(ctx, tx, id, true); err != nil {
				return err
			}
		}
		var err error
		out, err = accessFor(ctx, tx, subj, now)
		return err
	})
	return out, err
}

type querier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

func accessFor(ctx context.Context, q querier, subj AccessSubjects, now time.Time) ([]Access, error) {
	groups, roles := subj.Groups, subj.Roles
	if groups == nil {
		groups = []string{}
	}
	if roles == nil {
		roles = []string{}
	}
	// Each grant joined with every server it covers: the server itself, the
	// members of its group, or the servers carrying its tag (group/tag
	// targets only where the server has the account).
	rows, err := q.Query(ctx, `SELECT `+grantCols+`, `+serverCols+`
		FROM grants g
		JOIN servers s ON (g.target_type = 'server' AND s.id = g.server_id)
		    OR (g.target_type = 'server_group' AND EXISTS (SELECT 1 FROM server_group_members m
		            WHERE m.group_id = g.group_id AND m.server_id = s.id))
		    OR (g.target_type = 'tag' AND EXISTS (SELECT 1 FROM server_tags t
		            WHERE t.tag = g.tag AND t.server_id = s.id))
		WHERE ((g.subject_type = 'user' AND $1 <> '' AND g.subject = $1)
		    OR (g.subject_type = 'group' AND g.subject = ANY($2))
		    OR (g.subject_type = 'role' AND g.subject = ANY($5))
		    OR (g.subject_type = 'device' AND $4 <> '' AND g.subject = $4)
		    OR (g.subject_type = 'everyone' AND $6))
		  AND (g.expires_at IS NULL OR g.expires_at > $3)
		  AND (g.target_type = 'server' OR EXISTS (SELECT 1 FROM server_accounts a
		            WHERE a.server_id = s.id AND a.account = g.account))
		ORDER BY g.created_at, g.id, s.name`, subj.Username, groups, now, subj.DeviceID, roles, subj.Everyone)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Access
	for rows.Next() {
		var a Access
		if err := rows.Scan(append(grantDest(&a.Grant), serverDest(&a.Server)...)...); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (p *PostgresStore) RevokeCertsWithPrincipal(ctx context.Context, principal, username string, now time.Time) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		var err error
		n, err = revokePrincipalTx(ctx, tx, principal, username, "", now)
		return err
	})
	return n, err
}
func (p *PostgresStore) LiveCertsForOwner(ctx context.Context, sub string, now time.Time) ([]*IssuedCert, error) {
	rows, err := p.db.Query(ctx, `SELECT `+certCols+`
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
