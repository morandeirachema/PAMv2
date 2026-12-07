package pgstore_test

import (
	"context"
	"os"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestTheAgentBrokersOldTablesStopTheServer is PAMv2's Phase 7, step 4: a
// database the agent broker wrote before Phase 3 keeps its tables in the
// default schema, four of them under the server's names. pam-broker's start
// moved them out; it is retired, so the server refuses such a database before
// it creates or alters anything there, and names the command that moves them.
// The same schema without the agent broker's chain is the server's to migrate.
func TestTheAgentBrokersOldTablesStopTheServer(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres test")
	}
	ctx := context.Background()
	admin, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	// A schema of its own stands in for the old database's default schema:
	// the server's connections see it first, through search_path.
	const schema = "phase7_old_agent_broker"
	for _, q := range []string{
		`DROP SCHEMA IF EXISTS ` + schema + ` CASCADE`,
		`CREATE SCHEMA ` + schema,
		`CREATE TABLE ` + schema + `.targets (id BIGSERIAL PRIMARY KEY, name TEXT NOT NULL)`,
		`CREATE TABLE ` + schema + `.chain_events (id BIGSERIAL PRIMARY KEY, action TEXT NOT NULL)`,
	} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	t.Cleanup(func() { _, _ = admin.Exec(context.Background(), `DROP SCHEMA IF EXISTS `+schema+` CASCADE`) })
	sep := "?"
	if strings.Contains(url, "?") {
		sep = "&"
	}
	inSchema := url + sep + "search_path=" + schema

	st, err := pgstore.Open(ctx, inSchema)
	if err == nil {
		st.Close()
		t.Fatal("the server migrated a database the agent broker wrote before Phase 3")
	}
	if !strings.Contains(err.Error(), "agent broker's tables") || !strings.Contains(err.Error(), "pam-server -merge-people") {
		t.Fatalf("the refusal does not say what to do: %v", err)
	}
	var history, column bool
	if err := admin.QueryRow(ctx, `SELECT to_regclass('`+schema+`.schema_migrations') IS NOT NULL`).Scan(&history); err != nil {
		t.Fatal(err)
	}
	if err := admin.QueryRow(ctx, `SELECT count(*) > 2 FROM information_schema.columns WHERE table_schema = $1 AND table_name = 'targets'`, schema).Scan(&column); err != nil {
		t.Fatal(err)
	}
	if history || column {
		t.Fatalf("the server wrote before it refused: a history %v, the agent broker's targets altered %v", history, column)
	}

	// Without the agent broker's chain the schema is the server's.
	for _, q := range []string{`DROP TABLE ` + schema + `.chain_events`, `DROP TABLE ` + schema + `.targets`} {
		if _, err := admin.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	st, err = pgstore.Open(ctx, inSchema)
	if err != nil {
		t.Fatalf("a schema without the agent broker's tables: %v", err)
	}
	st.Close()
}
