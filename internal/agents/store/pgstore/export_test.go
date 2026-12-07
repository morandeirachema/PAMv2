package pgstore

import (
	"context"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// SetAuditSettle shortens the forward reader's gap wait for a test and returns
// the function that puts it back.
func SetAuditSettle(d time.Duration) func() {
	old := auditSettle
	auditSettle = d
	return func() { auditSettle = old }
}

// OpenLegacy opens url as the agent broker did before PAMv2's Phase 3: its
// tables and its own migration history in the database's default schema,
// migrated up to LegacyLast and no further. It is how a test builds such a
// database.
func OpenLegacy(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := legacyMigrate(ctx, pool, ""); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// OpenLegacyIn is OpenLegacy inside schema, as a database shared with the
// server was left between PAMv2's Phase 3, steps 1 and 3: the agent broker's
// tables, and its own history, in a schema of their own, up to LegacyLast.
func OpenLegacyIn(ctx context.Context, url, schema string) (*Store, error) {
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := legacyMigrate(ctx, pool, schema); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// LegacyLast is the newest migration a database written before PAMv2's Phase 3
// can have applied.
const LegacyLast = legacyLast

// legacyMigrate is the agent broker's own runner as it was before PAMv2's Phase
// 3 made one history: its files up to LegacyLast, applied on the pool's search
// path (schema created first when named) and recorded there, in a
// schema_migrations of its own, by file name.
func legacyMigrate(ctx context.Context, pool *pgxpool.Pool, schema string) error {
	if schema != "" {
		if _, err := pool.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+pgx.Identifier{schema}.Sanitize()); err != nil {
			return err
		}
	}
	if _, err := pool.Exec(ctx, `CREATE TABLE IF NOT EXISTS schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT now())`); err != nil {
		return err
	}
	rows, err := pool.Query(ctx, "SELECT version FROM schema_migrations")
	if err != nil {
		return err
	}
	applied, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	entries, err := migrationFS.ReadDir("migrations")
	if err != nil {
		return err
	}
	var names []string
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".sql") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)
	for _, name := range names {
		version := strings.TrimSuffix(name, ".sql")
		if version > legacyLast {
			break
		}
		if slices.Contains(applied, version) {
			continue
		}
		sql, err := migrationFS.ReadFile("migrations/" + name)
		if err != nil {
			return err
		}
		tx, err := pool.Begin(ctx)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, string(sql)); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if _, err := tx.Exec(ctx, "INSERT INTO schema_migrations (version) VALUES ($1) ON CONFLICT DO NOTHING", version); err != nil {
			_ = tx.Rollback(ctx)
			return err
		}
		if err := tx.Commit(ctx); err != nil {
			return err
		}
	}
	return nil
}
