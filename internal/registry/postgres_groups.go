package registry

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
)

// Lock order of mutations that take access away (no deadlocks between them
// and with AccessForRecheck, which takes only shared server locks in sorted
// order):
//
//  1. the server_groups row (SELECT ... FOR UPDATE) or the global tag lock
//     (lockTagsTx): membership / tags cannot change while held;
//  2. per-server advisory locks (lockServerTx), in sorted ID order.
//
// Membership and tag mutations hold (1) as well, so a grant deletion reads a
// member/tagged set that stays exact until it commits.

// tagLockKey is the advisory lock (class serverLockClass+1) serialising every
// tag mutation with the deletion of tag grants.
const tagLockClass = serverLockClass + 1

func lockTagsTx(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1, 0)`, tagLockClass)
	return err
}

// lockServersTx takes the exclusive per-server locks of ids in sorted order.
func lockServersTx(ctx context.Context, tx pgx.Tx, ids []string) error {
	ids = slices.Clone(ids)
	slices.Sort(ids)
	for _, id := range slices.Compact(ids) {
		if err := lockServerTx(ctx, tx, id, false); err != nil {
			return err
		}
	}
	return nil
}

const groupCols = `sg.id, sg.name, sg.description, sg.created_by, sg.created_at, sg.updated_at,
	ARRAY(SELECT m.server_id FROM server_group_members m WHERE m.group_id = sg.id ORDER BY m.server_id)`

func scanGroup(row pgx.Row) (*ServerGroup, error) {
	var g ServerGroup
	err := row.Scan(&g.ID, &g.Name, &g.Description, &g.CreatedBy, &g.CreatedAt, &g.UpdatedAt, &g.ServerIDs)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &g, nil
}

// lockGroupTx locks the group row and returns it with its members
// (ErrNotFound).
//
// Two statements on purpose (security review M1): under READ COMMITTED a
// statement's snapshot is taken when it starts, so a single
// "SELECT ..., ARRAY(members) ... FOR UPDATE" that waited for the row lock
// would return the members as they were BEFORE the lock holder (e.g.
// AddServerGroupMembers) committed, and a revocation based on it would miss
// the servers just added. The second statement starts after the lock is
// held and sees every committed membership change.
func lockGroupTx(ctx context.Context, tx pgx.Tx, id string) (*ServerGroup, error) {
	var locked string
	err := tx.QueryRow(ctx, `SELECT id FROM server_groups WHERE id=$1 FOR UPDATE`, id).Scan(&locked)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrNotFound
	} else if err != nil {
		return nil, err
	}
	return scanGroup(tx.QueryRow(ctx, `SELECT `+groupCols+` FROM server_groups sg WHERE sg.id=$1`, id))
}

func collectIDs(ctx context.Context, tx pgx.Tx, sql string, args ...any) ([]string, error) {
	rows, err := tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// revokeCoveredTx revokes, for grant g, live certs carrying
// '<server>:<g.Account>' of each server in serverIDs that has the account,
// within g's subject scope; principals are added to *principals.
func revokeCoveredTx(ctx context.Context, tx pgx.Tx, g *Grant, serverIDs []string, now time.Time, principals *[]string) (int64, error) {
	if len(serverIDs) == 0 {
		return 0, nil
	}
	names, err := collectIDs(ctx, tx, `SELECT s.name FROM servers s
		JOIN server_accounts a ON a.server_id = s.id AND a.account = $2
		WHERE s.id = ANY($1) ORDER BY s.name`, serverIDs, g.Account)
	if err != nil {
		return 0, err
	}
	username, deviceID := revokeScope(g)
	var n int64
	for _, name := range names {
		p := serverPrincipal(name, g.Account)
		*principals = addPrincipal(*principals, p)
		c, err := revokePrincipalTx(ctx, tx, p, username, deviceID, now)
		if err != nil {
			return 0, err
		}
		n += c
	}
	return n, nil
}

// deleteTargetGrantTx is DeleteGrant for a group or tag grant; principals
// revoked are added to *ps.
func deleteTargetGrantTx(ctx context.Context, tx pgx.Tx, id string, target TargetType, groupID, tag string, now time.Time, ps *[]string) (*Grant, int64, error) {
	var members []string
	var err error
	switch target {
	case TargetServerGroup:
		var gr *ServerGroup
		if gr, err = lockGroupTx(ctx, tx, groupID); err != nil {
			return nil, 0, err
		}
		members = gr.ServerIDs
	case TargetTag:
		if err := lockTagsTx(ctx, tx); err != nil {
			return nil, 0, err
		}
		if members, err = collectIDs(ctx, tx, `SELECT server_id FROM server_tags WHERE tag=$1 ORDER BY server_id`, tag); err != nil {
			return nil, 0, err
		}
	default:
		return nil, 0, ErrInvalidGrant
	}
	if err := lockServersTx(ctx, tx, members); err != nil {
		return nil, 0, err
	}
	g, err := scanGrant(tx.QueryRow(ctx, `DELETE FROM grants g WHERE g.id=$1 RETURNING `+grantCols, id))
	if err != nil {
		return nil, 0, err
	}
	n, err := revokeCoveredTx(ctx, tx, g, members, now, ps)
	return g, n, err
}

func (p *PostgresStore) CreateServerGroup(ctx context.Context, g *ServerGroup) error {
	return pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO server_groups (id, name, description, created_by, created_at, updated_at)
			VALUES ($1,$2,$3,$4,$5,$6)`, g.ID, g.Name, g.Description, g.CreatedBy, g.CreatedAt, g.UpdatedAt)
		switch pgCode(err) {
		case "":
		case "23505":
			return ErrExists
		case "23514":
			return ErrInvalidGrant
		default:
			return err
		}
		_, err = insertMembersTx(ctx, tx, g.ID, g.ServerIDs)
		return err
	})
}

// insertMembersTx adds memberships and returns the server IDs actually
// added, sorted; ErrNotFound if a server does not exist.
func insertMembersTx(ctx context.Context, tx pgx.Tx, groupID string, serverIDs []string) ([]string, error) {
	added := []string{}
	for _, sid := range serverIDs {
		tag, err := tx.Exec(ctx, `INSERT INTO server_group_members (group_id, server_id) VALUES ($1,$2)
			ON CONFLICT DO NOTHING`, groupID, sid)
		if pgCode(err) == "23503" {
			return nil, ErrNotFound
		} else if err != nil {
			return nil, err
		}
		if tag.RowsAffected() > 0 {
			added = append(added, sid)
		}
	}
	slices.Sort(added)
	return added, nil
}

func (p *PostgresStore) GetServerGroup(ctx context.Context, id string) (*ServerGroup, error) {
	return scanGroup(p.db.QueryRow(ctx, `SELECT `+groupCols+` FROM server_groups sg WHERE sg.id=$1`, id))
}

func (p *PostgresStore) ListServerGroups(ctx context.Context) ([]*ServerGroup, error) {
	rows, err := p.db.Query(ctx, `SELECT `+groupCols+` FROM server_groups sg ORDER BY sg.name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ServerGroup{}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, g)
	}
	return out, rows.Err()
}

func (p *PostgresStore) UpdateServerGroup(ctx context.Context, g *ServerGroup) error {
	tag, err := p.db.Exec(ctx, `UPDATE server_groups SET name=$2, description=$3, updated_at=$4 WHERE id=$1`,
		g.ID, g.Name, g.Description, g.UpdatedAt)
	switch pgCode(err) {
	case "":
	case "23505":
		return ErrExists
	case "23514":
		return ErrInvalidGrant
	default:
		return err
	}
	if tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return nil
}

func (p *PostgresStore) DeleteServerGroup(ctx context.Context, id string, now time.Time) (*ServerGroup, *TargetMutation, error) {
	var out *ServerGroup
	res := &TargetMutation{RevokedPrincipals: []string{}, DeletedGrants: []string{}}
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		gr, err := lockGroupTx(ctx, tx, id)
		if err != nil {
			return err
		}
		if err := lockServersTx(ctx, tx, gr.ServerIDs); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+grantCols+` FROM grants g
			WHERE g.target_type = 'server_group' AND g.group_id = $1 ORDER BY g.id`, id)
		if err != nil {
			return err
		}
		gs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Grant, error) { return scanGrant(r) })
		if err != nil {
			return err
		}
		for _, g := range gs {
			n, err := revokeCoveredTx(ctx, tx, g, gr.ServerIDs, now, &res.RevokedPrincipals)
			if err != nil {
				return err
			}
			res.RevokedCerts += n
			res.DeletedGrants = append(res.DeletedGrants, g.ID)
		}
		// Workload entries of the group cascade away below, and so must the
		// certs they allowed.
		n, err := revokeWorkloadEntriesTx(ctx, tx, `target_type = 'server_group' AND group_id = $1`, id, gr.ServerIDs, now, &res.RevokedPrincipals)
		if err != nil {
			return err
		}
		res.RevokedCerts += n
		// Cascades to memberships and grants.
		if _, err := tx.Exec(ctx, `DELETE FROM server_groups WHERE id=$1`, id); err != nil {
			return err
		}
		out = gr
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return out, res, nil
}

func (p *PostgresStore) AddServerGroupMembers(ctx context.Context, id string, serverIDs []string, at time.Time) ([]string, error) {
	var added []string
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if _, err := lockGroupTx(ctx, tx, id); err != nil {
			return err
		}
		var err error
		if added, err = insertMembersTx(ctx, tx, id, serverIDs); err != nil {
			return err
		}
		if len(added) > 0 {
			_, err = tx.Exec(ctx, `UPDATE server_groups SET updated_at=$2 WHERE id=$1`, id, at)
		}
		return err
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

func (p *PostgresStore) RemoveServerGroupMember(ctx context.Context, id, serverID string, now time.Time) (*TargetMutation, error) {
	res := &TargetMutation{RevokedPrincipals: []string{}, DeletedGrants: []string{}}
	err := pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if _, err := lockGroupTx(ctx, tx, id); err != nil {
			return err
		}
		if err := lockServerTx(ctx, tx, serverID, false); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `DELETE FROM server_group_members WHERE group_id=$1 AND server_id=$2`, id, serverID)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `SELECT `+grantCols+` FROM grants g
			WHERE g.target_type = 'server_group' AND g.group_id = $1 ORDER BY g.id`, id)
		if err != nil {
			return err
		}
		gs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Grant, error) { return scanGrant(r) })
		if err != nil {
			return err
		}
		for _, g := range gs {
			n, err := revokeCoveredTx(ctx, tx, g, []string{serverID}, now, &res.RevokedPrincipals)
			if err != nil {
				return err
			}
			res.RevokedCerts += n
		}
		n, err := revokeWorkloadEntriesTx(ctx, tx, `target_type = 'server_group' AND group_id = $1`, id, []string{serverID}, now, &res.RevokedPrincipals)
		if err != nil {
			return err
		}
		res.RevokedCerts += n
		_, err = tx.Exec(ctx, `UPDATE server_groups SET updated_at=$2 WHERE id=$1`, id, now)
		return err
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func (p *PostgresStore) SetServerTags(ctx context.Context, serverID string, tags []string, allowAdd bool, now time.Time) (*TagMutation, error) {
	after, err := normalizeTags(tags)
	if err != nil {
		return nil, err
	}
	res := &TagMutation{After: after, TargetMutation: TargetMutation{RevokedPrincipals: []string{}, DeletedGrants: []string{}}}
	err = pgx.BeginFunc(ctx, p.db, func(tx pgx.Tx) error {
		if err := lockTagsTx(ctx, tx); err != nil {
			return err
		}
		if err := lockServerTx(ctx, tx, serverID, false); err != nil {
			return err
		}
		// Lock, then read in a new statement (fresh snapshot, see lockGroupTx).
		if _, err := tx.Exec(ctx, `SELECT 1 FROM servers WHERE id=$1 FOR UPDATE`, serverID); err != nil {
			return err
		}
		cur, err := scanServer(tx.QueryRow(ctx, `SELECT `+serverCols+` FROM servers s WHERE s.id=$1`, serverID))
		if err != nil {
			return err
		}
		res.Before = slices.Clone(cur.Tags)
		if res.Before == nil {
			res.Before = []string{}
		}
		res.Added, res.Removed = tagDiff(res.Before, after)
		if !allowAdd && len(res.Added) > 0 {
			return ErrTagAddNotAllowed // rolls back: nothing changed
		}
		if len(res.Removed) > 0 {
			if _, err := tx.Exec(ctx, `DELETE FROM server_tags WHERE server_id=$1 AND tag = ANY($2)`, serverID, res.Removed); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, `SELECT `+grantCols+` FROM grants g
				WHERE g.target_type = 'tag' AND g.tag = ANY($1) ORDER BY g.id`, res.Removed)
			if err != nil {
				return err
			}
			gs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (*Grant, error) { return scanGrant(r) })
			if err != nil {
				return err
			}
			for _, g := range gs {
				n, err := revokeCoveredTx(ctx, tx, g, []string{serverID}, now, &res.RevokedPrincipals)
				if err != nil {
					return err
				}
				res.RevokedCerts += n
			}
			n, err := revokeWorkloadEntriesTx(ctx, tx, `target_type = 'tag' AND tag = ANY($1)`, res.Removed, []string{serverID}, now, &res.RevokedPrincipals)
			if err != nil {
				return err
			}
			res.RevokedCerts += n
		}
		for _, t := range res.Added {
			if _, err := tx.Exec(ctx, `INSERT INTO server_tags (server_id, tag) VALUES ($1,$2)`, serverID, t); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}
