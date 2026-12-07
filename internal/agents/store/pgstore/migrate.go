package pgstore

import (
	"context"
	"embed"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

// migrationLock is the advisory lock key serialising this program's start-up
// across replicas: the move out of the default schema, the schema's creation,
// then both programs' migrations, which the server's runner serialises again
// under its own key.
const migrationLock = 7_431_002

// brokerTrack is this program's migrations as one track of the database's one
// migration history (PAMv2's Phase 3): applied in schema and recorded in the
// default schema's schema_migrations as "broker/" and the file's name, which is
// how this program's own history named them. The numbers are not contiguous
// and need not be: from PAMvMCP Phase 37 on a phase kept a number whether or not
// it changed the schema, so a gap applies nothing and a shipped file is never
// renumbered (TestMigrationFiles).
func brokerTrack(schema, last string) serverpg.Track {
	return serverpg.Track{
		FS:      migrationFS,
		Dir:     "migrations",
		Schema:  schema,
		Prefix:  "broker/",
		Version: func(name string) string { return strings.TrimSuffix(name, ".sql") },
		Last:    last,
	}
}

// beforeOnePeople is the last migration before this program's people live in
// the server's table (0054_shared_users): the merge of people brings a
// database this far, moves them, then lets every migration run.
const beforeOnePeople = "0053_shared_settings"

// migrate brings the database at url up to date for this program, under the
// lock, in order: a database written before PAMv2's Phase 3, step 2 has this
// program's tables moved out of the default schema, where they would collide
// with the server's; the schema is created; then the server's runner applies
// both tracks into one history, the server's first, so the tables both
// programs share exist before this program's migrations move rows into them.
// A history this program kept in its schema is adopted there. With last set,
// this program's migrations stop after that one ("" runs them all).
func migrate(ctx context.Context, pool *pgxpool.Pool, schema, url, last string) error {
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
	// IF NOT EXISTS can still collide on PostgreSQL's catalog.
	if err := leaveDefaultSchema(ctx, conn, schema); err != nil {
		return err
	}
	if _, err := conn.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+pgx.Identifier{schema}.Sanitize()); err != nil {
		return fmt.Errorf("pgstore: create schema %s: %w", schema, err)
	}
	if err := serverpg.MigrateTracks(ctx, url, serverpg.ServerTrack(), brokerTrack(schema, last)); err != nil {
		return fmt.Errorf("pgstore: %w", err)
	}
	return nil
}
