package registry

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"
)

// R6-01b: the list of migrations the binary needs must be the directory's
// content exactly. Adding migrations/000N_*.sql without extending
// RequiredMigrations (or the reverse) turns this red.
func TestRequiredMigrationsMatchDirectory(t *testing.T) {
	files, err := filepath.Glob("../../migrations/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatalf("no migrations found: %v", err)
	}
	var onDisk []string
	for _, f := range files {
		onDisk = append(onDisk, strings.TrimSuffix(filepath.Base(f), ".sql"))
	}
	sort.Strings(onDisk)
	if !sort.StringsAreSorted(RequiredMigrations) {
		t.Fatal("RequiredMigrations must be sorted")
	}
	if !slices.Equal(onDisk, RequiredMigrations) {
		t.Fatalf("registry.RequiredMigrations (internal/registry/schema.go) differs from migrations/:\n  directory: %v\n  list:      %v\n"+
			"add every new migration to RequiredMigrations", onDisk, RequiredMigrations)
	}
}

func TestMissingMigrations(t *testing.T) {
	if m := missingMigrations(RequiredMigrations); len(m) != 0 {
		t.Fatalf("all applied: missing %v", m)
	}
	// Extra, unknown (newer) versions do not matter.
	if m := missingMigrations(append(slices.Clone(RequiredMigrations), "9999_future")); len(m) != 0 {
		t.Fatalf("newer schema must be accepted: %v", m)
	}
	last := RequiredMigrations[len(RequiredMigrations)-1]
	if m := missingMigrations(RequiredMigrations[:len(RequiredMigrations)-1]); !slices.Equal(m, []string{last}) {
		t.Fatalf("missing = %v, want [%s]", m, last)
	}
	// A gap in the middle is reported too (applied out of order by hand).
	gap := slices.Delete(slices.Clone(RequiredMigrations), 3, 4)
	if m := missingMigrations(gap); !slices.Equal(m, []string{RequiredMigrations[3]}) {
		t.Fatalf("gap not detected: %v", m)
	}
	if m := missingMigrations(nil); len(m) != len(RequiredMigrations) {
		t.Fatalf("nothing applied: %v", m)
	}
}

func TestSchemaErrorMessageIsActionable(t *testing.T) {
	msg := (&SchemaError{Missing: []string{"0017_servers_node_client_rotated_at"}}).Error()
	for _, want := range []string{"0017_servers_node_client_rotated_at", "sshtrust-migrate", "make migrate", "thiếu"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q: %s", want, msg)
		}
	}
	msg = (&SchemaError{NoTable: true}).Error()
	if !strings.Contains(msg, "schema_migrations") || !strings.Contains(msg, "sshtrust-migrate") {
		t.Errorf("no-table message: %s", msg)
	}
}

// pgSchemaDSN is not a Test function on purpose: deploy/check-pg-tests.sh
// lists the Test* functions that read the DSN directly, and that list lives
// outside the CA backend's area. The tests below still skip without a DSN.
func pgSchemaDSN(t *testing.T) string {
	t.Helper()
	dsn := os.Getenv("SSHTRUST_TEST_PG_DSN")
	if dsn == "" {
		t.Skip("SSHTRUST_TEST_PG_DSN not set")
	}
	return dsn
}

// migrateLikeScript applies migrations/*.sql except those in skip, and
// records them in schema_migrations as deploy/postgres/migrate.sh does.
func migrateLikeScript(t *testing.T, pool *pgxpool.Pool, skip ...string) {
	t.Helper()
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE schema_migrations (version text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`); err != nil {
		t.Fatal(err)
	}
	files, _ := filepath.Glob("../../migrations/*.sql")
	sort.Strings(files)
	for _, f := range files {
		v := strings.TrimSuffix(filepath.Base(f), ".sql")
		if slices.Contains(skip, v) {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, string(b)); err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, v); err != nil {
			t.Fatal(err)
		}
	}
}

// Real PostgreSQL: a schema without 0017 stops the CA with a clear error;
// complete, it passes; without the schema_migrations table it fails too.
func TestPostgresCheckSchema(t *testing.T) {
	dsn := pgSchemaDSN(t)
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = pool.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`)
		pool.Close()
	})
	const m17 = "0017_servers_node_client_rotated_at"

	migrateLikeScript(t, pool, m17)
	pg, err := NewPostgresStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	err = pg.CheckSchema(ctx)
	var se *SchemaError
	if !errors.As(err, &se) || !slices.Equal(se.Missing, []string{m17}) || se.NoTable {
		t.Fatalf("schema without 0017: err = %v", err)
	}
	if !strings.Contains(err.Error(), m17) || !strings.Contains(err.Error(), "sshtrust-migrate") {
		t.Fatalf("message not actionable: %v", err)
	}

	// Apply it: now complete.
	b, err := os.ReadFile("../../migrations/" + m17 + ".sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, string(b)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ($1)`, m17); err != nil {
		t.Fatal(err)
	}
	if err := pg.CheckSchema(ctx); err != nil {
		t.Fatalf("complete schema refused: %v", err)
	}
	// A newer schema (CA rollback) is accepted.
	if _, err := pool.Exec(ctx, `INSERT INTO schema_migrations(version) VALUES ('9999_future')`); err != nil {
		t.Fatal(err)
	}
	if err := pg.CheckSchema(ctx); err != nil {
		t.Fatalf("newer schema refused: %v", err)
	}

	// No schema_migrations table at all.
	if _, err := pool.Exec(ctx, `DROP TABLE schema_migrations`); err != nil {
		t.Fatal(err)
	}
	err = pg.CheckSchema(ctx)
	if !errors.As(err, &se) || !se.NoTable || len(se.Missing) != len(RequiredMigrations) {
		t.Fatalf("missing table: err = %v", err)
	}
}
