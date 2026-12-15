package registry

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// RequiredMigrations lists every migration (file name in migrations/ without
// ".sql") this binary's queries depend on, in order. The CA refuses to start
// on a PostgreSQL database that lacks one (CheckSchema), instead of serving
// /healthz 200 and then answering 500 "column ... does not exist" (R6-01b).
//
// It is a list in code, not a go:embed of migrations/, because the CA Dockerfile
// deliberately keeps migrations/ out of the build context.
// TestRequiredMigrationsMatchDirectory fails when this list and migrations/
// differ: ADD THE NAME HERE WHENEVER YOU ADD A migrations/000N_*.sql FILE.
var RequiredMigrations = []string{
	"0001_init",
	"0002_host_certs",
	"0003_servers_grants",
	"0004_audit_events",
	"0005_servers_node_client_unique",
	"0006_install_sessions",
	"0007_install_session_secret",
	"0008_grants_device",
	"0009_grants_created_idx",
	"0010_device_attestation_method",
	"0011_device_delete",
	"0012_servers_node_client_sub",
	"0013_host_allow_patterns",
	"0014_grants_role",
	"0015_server_groups_tags",
	"0016_host_certs_revoked_idx",
	"0017_servers_node_client_rotated_at",
	"0018_servers_address",
	"0019_workloads",
}

// SchemaError reports a database that lacks migrations the CA needs. Its
// message is Vietnamese (shown to the operator at startup).
type SchemaError struct {
	// Missing: required versions absent from schema_migrations, in order.
	Missing []string
	// NoTable: schema_migrations itself does not exist (never migrated with
	// deploy/postgres/migrate.sh), so every migration counts as missing.
	NoTable bool
}

const migrateHint = "Áp migration TRƯỚC khi chạy bản CA này: dev `make migrate`; prod " +
	"`docker compose -f deploy/docker-compose.prod.yml exec postgres sshtrust-migrate` (chạy lại an toàn, " +
	"áp các bản còn thiếu theo thứ tự), rồi khởi động lại CA"

func (e *SchemaError) Error() string {
	if e.NoTable {
		return "CSDL chưa có bảng schema_migrations (chưa áp migration bằng sshtrust-migrate); bản CA này cần tới " +
			RequiredMigrations[len(RequiredMigrations)-1] + ". " + migrateHint
	}
	return fmt.Sprintf("schema CSDL thiếu %d migration mà bản CA này cần: %s. %s",
		len(e.Missing), strings.Join(e.Missing, ", "), migrateHint)
}

// missingMigrations returns the required versions not in applied, in order.
func missingMigrations(applied []string) []string {
	have := make(map[string]struct{}, len(applied))
	for _, v := range applied {
		have[v] = struct{}{}
	}
	var out []string
	for _, v := range RequiredMigrations {
		if _, ok := have[v]; !ok {
			out = append(out, v)
		}
	}
	return out
}

// CheckSchema reads schema_migrations (written by deploy/postgres/migrate.sh)
// and returns a *SchemaError when a migration in RequiredMigrations is
// missing. Versions the binary does not know (a newer schema, e.g. after a CA
// rollback) are fine: migrations are additive and nullable by convention.
// Any other failure (connection, permission) is returned as is: the CA must
// not start on a database it cannot verify.
func (p *PostgresStore) CheckSchema(ctx context.Context) error {
	rows, err := p.db.Query(ctx, `SELECT version FROM schema_migrations`)
	if err != nil {
		return schemaQueryErr(err)
	}
	defer rows.Close()
	var applied []string
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			return err
		}
		applied = append(applied, v)
	}
	if err := rows.Err(); err != nil {
		return schemaQueryErr(err)
	}
	if missing := missingMigrations(applied); len(missing) > 0 {
		return &SchemaError{Missing: missing}
	}
	return nil
}

func schemaQueryErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "42P01" { // undefined_table
		return &SchemaError{Missing: append([]string(nil), RequiredMigrations...), NoTable: true}
	}
	return fmt.Errorf("đọc schema_migrations: %w", err)
}
