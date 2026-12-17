package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// mysqlAccountContract is PAMv2's Phase 34 in the store: an account is
// recorded with what made it and for whom, an account name is recorded once,
// a beat moves only its own row, a failed drop is counted with its reason,
// the row outlives its target (an account that could not be dropped is still
// owed a drop), and a row deleted is gone.
func mysqlAccountContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	tg := &store.Target{Name: "ma-my-01", Host: "10.8.0.7", Port: 3306, Protocol: "mysql"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	before := time.Now().Add(-time.Minute)
	a := &store.MySQLAccount{TargetID: tg.ID, Target: tg.Name, CredentialID: 41, Account: "pam_0123456789abcdef", Host: "10.8.0.2",
		Template: "app_reader", Addr: "10.8.0.7:3306", TLS: store.TLSTargetCA, Holder: "session:0123456789abcdef", Actor: "alice"}
	if err := st.AddMySQLAccount(ctx, a); err != nil {
		t.Fatalf("AddMySQLAccount: %v", err)
	}
	if a.ID == 0 || a.CreatedAt.Before(before) || a.SeenAt.Before(before) {
		t.Fatalf("the row as recorded: %+v", a)
	}
	b := &store.MySQLAccount{TargetID: tg.ID, Target: tg.Name, CredentialID: 42, Account: "pam_aaaaaaaabbbbbbbbcccccccc", Host: "%",
		Template: "app_writer", Holder: "call:aaaaaaaabbbbbbbbcccccccc", Actor: "bot"}
	if err := st.AddMySQLAccount(ctx, b); err != nil {
		t.Fatalf("AddMySQLAccount b: %v", err)
	}
	if err := st.AddMySQLAccount(ctx, &store.MySQLAccount{TargetID: tg.ID, CredentialID: 41, Account: a.Account, Host: "10.8.0.3",
		Template: "app_reader", Holder: "session:x"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("an account recorded twice: %v", err)
	}
	seen := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	if err := st.TouchMySQLAccount(ctx, a.ID, seen); err != nil {
		t.Fatalf("TouchMySQLAccount: %v", err)
	}
	tried := time.Now().UTC().Truncate(time.Second)
	if err := st.NoteMySQLAccountFailed(ctx, b.ID, tried, "error 1227 (42000)"); err != nil {
		t.Fatalf("NoteMySQLAccountFailed: %v", err)
	}
	if err := st.NoteMySQLAccountFailed(ctx, b.ID, tried, "error 2013"); err != nil {
		t.Fatalf("NoteMySQLAccountFailed again: %v", err)
	}
	// The row outlives its target: the account may still be on the server.
	if err := st.DeleteTarget(ctx, tg.ID); err != nil {
		t.Fatalf("DeleteTarget: %v", err)
	}
	rows, err := st.ListMySQLAccounts(ctx)
	if err != nil || len(rows) != 2 {
		t.Fatalf("ListMySQLAccounts: %+v %v", rows, err)
	}
	if r := rows[0]; r.ID != a.ID || r.TargetID != tg.ID || r.Target != "ma-my-01" || r.CredentialID != 41 || r.Account != a.Account ||
		r.Host != "10.8.0.2" || r.Template != "app_reader" || r.Addr != "10.8.0.7:3306" || r.TLS != store.TLSTargetCA || r.Holder != "session:0123456789abcdef" || r.Actor != "alice" ||
		!r.SeenAt.Equal(seen) || r.Attempts != 0 || r.LastError != "" || r.TriedAt != nil {
		t.Fatalf("the first row read back: %+v", r)
	}
	if r := rows[1]; r.ID != b.ID || r.Attempts != 2 || r.LastError != "error 2013" || r.TriedAt == nil || !r.TriedAt.Equal(tried) || r.SeenAt.Equal(seen) {
		t.Fatalf("the second row read back: %+v", r)
	}
	for _, id := range []int64{a.ID, b.ID} {
		if err := st.DeleteMySQLAccount(ctx, id); err != nil {
			t.Fatalf("DeleteMySQLAccount: %v", err)
		}
	}
	if err := st.DeleteMySQLAccount(ctx, a.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a row deleted twice: %v", err)
	}
	if err := st.TouchMySQLAccount(ctx, a.ID, seen); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a beat on a row that is gone: %v", err)
	}
	if err := st.NoteMySQLAccountFailed(ctx, a.ID, tried, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a failure on a row that is gone: %v", err)
	}
	if rows, err := st.ListMySQLAccounts(ctx); err != nil || len(rows) != 0 {
		t.Fatalf("after the deletes: %+v %v", rows, err)
	}
}
