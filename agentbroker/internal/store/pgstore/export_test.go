package pgstore

import (
	"context"
	"time"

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
// tables in the database's default schema, migrated up to LegacyLast and no
// further. It is how a test builds such a database.
func OpenLegacy(ctx context.Context, url string) (*Store, error) {
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, err
	}
	if err := migrate(ctx, pool, "", "", LegacyLast); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// OpenLegacyIn is OpenLegacy inside schema, as a database shared with the
// server was left between PAMv2's Phase 3, steps 1 and 3: the agent broker's
// tables in a schema of their own, migrated up to LegacyLast.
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
	if err := migrate(ctx, pool, schema, "", LegacyLast); err != nil {
		pool.Close()
		return nil, err
	}
	return &Store{pool: pool}, nil
}

// LegacyLast is the newest migration a database written before PAMv2's Phase 3
// can have applied.
const LegacyLast = legacyLast
