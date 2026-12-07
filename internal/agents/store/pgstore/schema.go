package pgstore

import (
	"context"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// legacyLast is the newest migration of a database written before PAMv2's
// Phase 3: brokerTables are what migrations up to it create.
const legacyLast = "0051_backchannel"

// brokerTables are the agent broker's tables as they stood when PAMv2's Phase
// 3, step 2 moved them out of the database's default schema: every table a
// database written before then can hold, beside schema_migrations.
// TestBrokerTablesAreTheMigrations holds the list to the migrations.
var brokerTables = []string{
	"targets", "credentials", "agent_keys", "target_grants", "users", "audit_events",
	"chain_events", "resume_tokens", "parked_calls", "call_outcomes", "call_results",
	"approval_links", "oauth_logins", "user_subjects", "signin_states", "settings", "reviews",
	"delegations", "call_args", "upstream_pins", "key_material", "modern_runs", "stopped_runs",
	"subject_signals", "spent_sets", "plans", "plan_steps", "agent_usage", "pending_drops",
	"rule_budgets", "tainted_runs", "dpop_proofs", "backchannel_requests",
}

// leaveDefaultSchema moves the agent broker's tables, with its migration
// history, from public into schema, in one transaction, when a database
// written before PAMv2's Phase 3, step 2 still has them there and schema has
// none yet. chain_events is the agent broker's alone (the server has no table
// of that name), so it is what says where the tables are. Indexes,
// constraints and owned sequences move with their tables; the migrations
// create nothing else. It runs under the migration lock, before anything else.
func leaveDefaultSchema(ctx context.Context, conn *pgxpool.Conn, schema string) error {
	var inPublic, inSchema bool
	if err := conn.QueryRow(ctx, `SELECT to_regclass('public.chain_events') IS NOT NULL, to_regclass($1) IS NOT NULL`,
		pgx.Identifier{schema, "chain_events"}.Sanitize()).Scan(&inPublic, &inSchema); err != nil {
		return fmt.Errorf("pgstore: find the tables: %w", err)
	}
	if !inPublic || inSchema {
		return nil
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	to := pgx.Identifier{schema}.Sanitize()
	if _, err := tx.Exec(ctx, "CREATE SCHEMA IF NOT EXISTS "+to); err != nil {
		return fmt.Errorf("pgstore: create schema %s: %w", schema, err)
	}
	for _, t := range append(brokerTables[:len(brokerTables):len(brokerTables)], "schema_migrations") {
		var present bool
		if err := tx.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, pgx.Identifier{"public", t}.Sanitize()).Scan(&present); err != nil {
			return err
		}
		if !present {
			continue // created by a migration this database had not applied yet
		}
		if _, err := tx.Exec(ctx, "ALTER TABLE "+pgx.Identifier{"public", t}.Sanitize()+" SET SCHEMA "+to); err != nil {
			return fmt.Errorf("pgstore: move %s into %s: %w", t, schema, err)
		}
	}
	return tx.Commit(ctx)
}
