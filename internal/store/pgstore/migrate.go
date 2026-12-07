package pgstore

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// migrationLockKey serialises every program's migrations on one database: the
// server's and, since PAMv2's Phase 3, the agent broker's, which this runner
// applies as a second track.
const migrationLockKey = int64(0x70616d5f6d6967) // "pam_mig"

// MigrationLock is migrationLockKey, for a step that writes the server's
// tables the way a migration does and so must not run beside one (the agent
// broker's move of its inventory, PAMv2's Phase 5).
const MigrationLock = migrationLockKey

// Track is one program's migrations: the .sql files in Dir of FS, applied in
// Schema ("" is the default schema) and recorded in the one schema_migrations
// of the default schema as Prefix + Version(file name). The server's track has
// no prefix and records a file's number, as its history always did; the agent
// broker's records "broker/" and the file's name, as its own history did. Last,
// when set, is the newest version to apply.
type Track struct {
	FS      fs.FS
	Dir     string
	Schema  string
	Prefix  string
	Version func(name string) string
	Last    string
}

// ServerTrack is the server's migrations.
func ServerTrack() Track {
	return Track{
		FS:      migrationsFS,
		Dir:     "migrations",
		Version: func(name string) string { return strings.SplitN(name, "_", 2)[0] },
	}
}

// Migrate applies the server's migrations to the database at url and closes
// what it opened.
func Migrate(ctx context.Context, url string) error { return MigrateTracks(ctx, url, ServerTrack()) }

// MigrateTracks applies, in order, every track's migrations not yet recorded,
// each in its own transaction, under one advisory lock, and records them in
// one schema_migrations: one migration history for every program on the
// database (PAMv2's Phase 3). The agent broker runs it with the server's track
// first, so the tables both programs share exist whichever program starts
// first, and its own second.
func MigrateTracks(ctx context.Context, url string, tracks ...Track) error {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return err
	}
	defer pool.Close()
	return migrateTracks(ctx, pool, tracks...)
}

// migrate applies the server's migrations on the server's own pool. Safe to
// run on every startup and on a database created by the pre-migrations
// idempotent schema (0001 uses IF NOT EXISTS). It refuses a database whose
// default schema holds the agent broker's tables (notTheAgentBrokers).
func migrate(ctx context.Context, pool *pgxpool.Pool) error {
	if err := notTheAgentBrokers(ctx, pool); err != nil {
		return err
	}
	return migrateTracks(ctx, pool, ServerTrack())
}

// notTheAgentBrokers refuses a database whose default schema still holds the
// agent broker's tables, as one it wrote before PAMv2's Phase 3 does. Four of
// them have the names of the server's (targets, credentials, target_grants,
// audit_events), and 0001 creates the server's only IF NOT EXISTS, so the
// server would take the agent broker's for its own and alter them;
// chain_events is the agent broker's alone. The agent broker's own start
// moved them into a schema of their own (leaveDefaultSchema), and since
// PAMv2's Phase 7 retired pam-broker, pam-server -merge-people is how they
// move before the server first opens the database.
func notTheAgentBrokers(ctx context.Context, pool *pgxpool.Pool) error {
	var held bool
	if err := pool.QueryRow(ctx,
		`SELECT to_regclass(format('%I.chain_events', COALESCE(current_schema(), 'public'))) IS NOT NULL`).Scan(&held); err != nil {
		return fmt.Errorf("check the default schema for the agent broker's tables: %w", err)
	}
	if held {
		return errors.New("this database's default schema holds the agent broker's tables, as one the agent broker wrote before PAMv2's Phase 3 does, and the server would take them for its own: move them first with pam-server -merge-people, in the agent broker's environment (deploy/UPGRADING.md, Phase 7, step 4)")
	}
	return nil
}

func migrateTracks(ctx context.Context, pool *pgxpool.Pool, tracks ...Track) error {
	// Serialize migrations across replicas (the HA scenario 0004 exists for):
	// hold a session-level advisory lock on a dedicated connection so two
	// instances booting together apply migrations one at a time instead of
	// racing to insert the same schema_migrations row.
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return fmt.Errorf("acquire migration connection: %w", err)
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, migrationLockKey); err != nil {
		return fmt.Errorf("acquire migration lock: %w", err)
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, migrationLockKey)

	if _, err := conn.Exec(ctx,
		`CREATE TABLE IF NOT EXISTS schema_migrations (
			version    TEXT PRIMARY KEY,
			applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
		)`); err != nil {
		return fmt.Errorf("create schema_migrations: %w", err)
	}
	for _, t := range tracks {
		if err := adoptHistory(ctx, conn, t); err != nil {
			return err
		}
		if err := applyTrack(ctx, conn, t); err != nil {
			return err
		}
	}
	return nil
}

// adoptHistory brings a track's own history, which the agent broker kept in its
// schema until PAMv2's Phase 3 made one, into the one schema_migrations under
// the track's prefix, keeping when each was applied, and drops the old table:
// in one transaction, so a database is never left with half a history.
func adoptHistory(ctx context.Context, conn *pgxpool.Conn, t Track) error {
	if t.Prefix == "" || t.Schema == "" {
		return nil
	}
	own := pgx.Identifier{t.Schema, "schema_migrations"}.Sanitize()
	var exists bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, own).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return nil
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version, applied_at)
		SELECT $1 || version, applied_at FROM `+own+` ON CONFLICT (version) DO NOTHING`, t.Prefix); err != nil {
		return fmt.Errorf("adopt the history of %s: %w", t.Schema, err)
	}
	if _, err := tx.Exec(ctx, `DROP TABLE `+own); err != nil {
		return fmt.Errorf("adopt the history of %s: %w", t.Schema, err)
	}
	return tx.Commit(ctx)
}

// applyTrack applies a track's files not yet recorded, in name order, each in
// its own transaction. A track with a schema runs each file with that schema
// alone on the search path, then records it in the default schema's history.
func applyTrack(ctx context.Context, conn *pgxpool.Conn, t Track) error {
	entries, err := fs.ReadDir(t.FS, t.Dir)
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		v := t.Version(name)
		if t.Last != "" && v > t.Last {
			break
		}
		var applied bool
		if err := conn.QueryRow(ctx,
			`SELECT EXISTS(SELECT 1 FROM schema_migrations WHERE version = $1)`, t.Prefix+v).Scan(&applied); err != nil {
			return err
		}
		if applied {
			continue
		}
		sql, err := fs.ReadFile(t.FS, t.Dir+"/"+name)
		if err != nil {
			return err
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			return err
		}
		if t.Schema != "" {
			if _, err := tx.Exec(ctx, "SET LOCAL search_path TO "+pgx.Identifier{t.Schema}.Sanitize()); err != nil {
				_ = tx.Rollback(ctx)
				return err
			}
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			_ = tx.Rollback(ctx)
			return fmt.Errorf("migration %s%s: %w", t.Prefix, name, err)
		}
		if t.Schema != "" {
			if _, err := tx.Exec(ctx, "SET LOCAL search_path TO DEFAULT"); err != nil {
				_ = tx.Rollback(ctx)
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO schema_migrations (version) VALUES ($1)`, t.Prefix+v); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}
