package pgstore

import (
	"context"
	"embed"
	"fmt"
	"github.com/jackc/pgx/v5"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationLock is the advisory lock key serialising migrations across replicas
// starting at once.
const migrationLock = 7_431_002

// migrate applies every embedded migration not yet recorded, in file order,
// each in its own transaction, under a session advisory lock so two replicas
// booting together cannot both apply 0001.
//
// The numbers are not contiguous and need not be. From Phase 37 on a phase
// keeps a number whether or not it changes the schema, so 0021 and 0023
// (Phases 37 and 39), 0025 to 0029 (Phases 41 to 45), 0033 (Phase 49, a
// review), 0038 (Phase 54, a review) and 0050 (Phase 66) name no file and
// never did. A migration is recorded by its file name, so a gap applies nothing and
// a shipped file is never renumbered (TestMigrationFiles).
//
// Since PAMv2's Phase 3 it does three things, in order, under the lock: a
// database written before step 2 has the agent broker's tables moved out of
// the default schema, where they would collide with the server's; the server's
// migrations run there (serverURL), creating the tables both programs share;
// then the agent broker's own run, and move its rows into those. last, when
// set, is the newest of its migrations to apply (OpenLegacy).
func migrate(ctx context.Context, pool *pgxpool.Pool, schema, serverURL, last string) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", migrationLock); err != nil {
		return err
	}
	defer func() { _, _ = conn.Exec(context.Background(), "SELECT pg_advisory_unlock($1)", migrationLock) }()

	// The schema is created under the lock: two replicas racing CREATE SCHEMA
	// IF NOT EXISTS can still collide on PostgreSQL's catalog. A database
	// written before PAMv2's Phase 3, step 2 first has its tables moved there.
	// An empty schema is a test's database as it was before (OpenLegacy).
	if schema != "" {
		if err := leaveDefaultSchema(ctx, conn, schema); err != nil {
			return err
		}
		if _, err := conn.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+pgx.Identifier{schema}.Sanitize()); err != nil {
			return fmt.Errorf("pgstore: create schema %s: %w", schema, err)
		}
	}
	if serverURL != "" {
		if err := serverpg.Migrate(ctx, serverURL); err != nil {
			return fmt.Errorf("pgstore: the server's migrations, which create the shared tables: %w", err)
		}
	}

	if _, err := conn.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	applied := map[string]bool{}
	rows, err := conn.Query(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return err
	}
	for rows.Next() {
		var v string
		if err := rows.Scan(&v); err != nil {
			rows.Close()
			return err
		}
		applied[v] = true
	}
	rows.Close()

	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		if last != "" && version > last {
			break
		}
		if applied[version] {
			continue
		}
		sql, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("pgstore: migration %s: %w", version, err)
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1)", version); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}
