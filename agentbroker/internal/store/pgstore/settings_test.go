package pgstore_test

import (
	"context"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/config"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestSettingsAreShared is PAMv2's Phase 3, step 4 for settings: the agent
// broker's runtime state moves into the table the server keeps, where the
// agent broker reads and swaps it as before, and where the server, reading the
// table as configuration, ignores it.
func TestSettingsAreShared(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	old, err := pgstore.OpenLegacy(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := old.PutSetting(ctx, "killswitch", `{"engaged":false}`); err != nil {
		t.Fatal(err)
	}
	old.Close()

	broker, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the first start: %v", err)
	}
	defer broker.Close()
	if v, err := broker.GetSetting(ctx, "killswitch"); err != nil || v != `{"engaged":false}` {
		t.Fatalf("the setting written before: %q %v", v, err)
	}
	if err := broker.SwapSetting(ctx, "killswitch", `{"engaged":false}`, `{"engaged":true}`); err != nil {
		t.Fatalf("a compare-and-swap on the shared table: %v", err)
	}

	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	if err := server.PutSetting(ctx, &serverstore.Setting{Key: "PAM_LDAP_URL", Value: "ldaps://dc.example.com"}); err != nil {
		t.Fatal(err)
	}
	all, err := server.ListSettings(ctx)
	if err != nil || len(all) != 2 {
		t.Fatalf("one table holds both programs' rows: %+v %v", all, err)
	}
	kv := map[string]string{}
	for _, s := range all {
		kv[s.Key] = s.Value
	}
	cfg := &config.Config{}
	if err := config.ApplyOverrides(cfg, kv); err != nil || cfg.LDAPURL != "ldaps://dc.example.com" {
		t.Fatalf("the server reads its configuration and ignores the agent broker's state: %v", err)
	}
}

// TestASharedNameStopsTheMove: when a database shared with the server already
// holds, in a table the two programs now share, a name the agent broker also
// holds, the agent broker's move stops with that name and moves nothing. The
// agent broker's side is written with plain SQL in its schema: a store opened
// today reads and writes the shared table.
func TestASharedNameStopsTheMove(t *testing.T) {
	ctx := context.Background()
	dsn := scratchDatabase(t)
	server, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	if err := server.PutSetting(ctx, &serverstore.Setting{Key: "killswitch", Value: "the server's"}); err != nil {
		t.Fatal(err)
	}
	server.Close()
	// The agent broker as it was left in a shared database after step 1.
	old, err := pgstore.OpenLegacyIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	old.Close()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	if _, err := conn.Exec(ctx, `INSERT INTO broker.settings (key, value) VALUES ('killswitch', 'the agent broker''s')`); err != nil {
		t.Fatal(err)
	}

	if _, err := pgstore.Open(ctx, dsn); err == nil || !strings.Contains(err.Error(), "killswitch") {
		t.Fatalf("a name both programs hold must stop the move, naming it: %v", err)
	}
	var mine, theirs string
	if err := conn.QueryRow(ctx, `SELECT (SELECT value FROM broker.settings WHERE key = 'killswitch'), (SELECT value FROM public.settings WHERE key = 'killswitch')`).Scan(&mine, &theirs); err != nil {
		t.Fatal(err)
	}
	if mine != "the agent broker's" || theirs != "the server's" {
		t.Fatalf("nothing moved: the agent broker's %q, the server's %q", mine, theirs)
	}
}
