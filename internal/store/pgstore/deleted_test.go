package pgstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestWhatIsDeletedMovesWholeOrNotAtAll is PAMv2's Phase 37 on PostgreSQL
// itself: a deletion that fails half way leaves everything where it was; the
// rows kept hold no envelope outside deleted_secrets, where -rotate-kek walks;
// a row kept before a migration comes back after it; and what is removed for
// good leaves nothing.
func TestWhatIsDeletedMovesWholeOrNotAtAll(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := db.Exec(ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	count := func(sql string, args ...any) int {
		t.Helper()
		var n int
		if err := db.QueryRow(ctx, sql, args...).Scan(&n); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return n
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	tg := &store.Target{Name: "whole-01", Host: "10.9.1.1", Port: 22, OSType: "linux", Protocol: "ssh"}
	must(st.CreateTarget(ctx, tg))
	c := &store.Credential{TargetID: tg.ID, Username: "root", SecretType: store.SecretTypePassword}
	must(st.CreateCredential(ctx, c))
	must(st.UpdateCredentialSecretEnc(ctx, c.ID, "v2:the-envelope"))
	must(st.AddCredentialSecretVersion(ctx, &store.CredentialSecretVersion{CredentialID: c.ID, TargetID: tg.ID, SecretEnc: "v2:an-older-one", Reason: "rotate"}, 5))

	exec(`CREATE FUNCTION no_delete() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'half way'; END $$`)
	for _, half := range []struct {
		table string
		del   func(context.Context) error
	}{
		{"targets", func(ctx context.Context) error { return st.DeleteTarget(ctx, tg.ID) }},
		{"credentials", func(ctx context.Context) error { return st.DeleteCredential(ctx, c.ID) }},
	} {
		exec(`CREATE TRIGGER no_delete AFTER DELETE ON ` + half.table + ` FOR EACH ROW EXECUTE FUNCTION no_delete()`)
		k := &store.Keep{By: "ada", Until: time.Now().Add(time.Hour)}
		if err := half.del(store.KeepDeleted(ctx, k)); err == nil || k.Item != nil {
			t.Fatalf("a deletion that failed half way in %s: %v, kept %+v", half.table, err, k.Item)
		}
		exec(`DROP TRIGGER no_delete ON ` + half.table)
		if n := count(`SELECT (SELECT count(*) FROM deleted_items) + (SELECT count(*) FROM deleted_secrets)`); n != 0 {
			t.Fatalf("%d rows kept by a deletion that failed", n)
		}
		if got, err := st.GetCredential(ctx, c.ID); err != nil || got.SecretEnc != "v2:the-envelope" {
			t.Fatalf("after a deletion that failed: %+v %v", got, err)
		}
	}

	k := &store.Keep{By: "ada", Until: time.Now().Add(time.Hour)}
	must(st.DeleteTarget(store.KeepDeleted(ctx, k), tg.ID))
	if n := count(`SELECT count(*) FROM deleted_items d WHERE d::text LIKE '%v2:%'`); n != 0 {
		t.Fatal("an envelope is kept in deleted_items, where a KEK rotation does not look")
	}
	if n := count(`SELECT count(*) FROM deleted_secrets WHERE secret_enc LIKE 'v2:%'`); n != 2 {
		t.Fatalf("%d envelopes kept, want 2", n)
	}
	// A column added since, and one dropped since (a key the table does not have).
	exec(`ALTER TABLE targets ADD COLUMN added_later TEXT NOT NULL DEFAULT 'its default'`)
	exec(`UPDATE deleted_items SET body = jsonb_set(body, '{targets,0,dropped_since}', '"x"')`)
	if _, err := st.RestoreDeleted(ctx, k.Item.ID, store.RestoreOptions{At: time.Now()}); err != nil {
		t.Fatalf("a restore after a migration: %v", err)
	}
	if n := count(`SELECT count(*) FROM targets WHERE id = $1 AND added_later = 'its default' AND require_grant`, tg.ID); n != 1 {
		t.Fatal("the column added since does not have its default")
	}
	if got, err := st.GetCredential(ctx, c.ID); err != nil || got.SecretEnc != "v2:the-envelope" {
		t.Fatalf("restored: %+v %v", got, err)
	}
	// No id is given to another row.
	next := &store.Target{Name: "whole-02", Host: "10.9.1.2", Port: 22, OSType: "linux", Protocol: "ssh"}
	must(st.CreateTarget(ctx, next))
	if next.ID <= tg.ID {
		t.Fatalf("a new target has id %d, after %d", next.ID, tg.ID)
	}
	k = &store.Keep{By: "ada", Until: time.Now()}
	must(st.DeleteCredential(store.KeepDeleted(ctx, k), c.ID))
	must(st.RemoveDeletedPast(ctx, k.Item.ID, time.Now()))
	if n := count(`SELECT (SELECT count(*) FROM deleted_items) + (SELECT count(*) FROM deleted_secrets)`); n != 0 {
		t.Fatalf("%d rows left of what is gone for good", n)
	}
}
