package pgstore_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/storetest"
)

// TestContract runs the shared conformance suite against a live PostgreSQL
// named by PAM_TEST_DATABASE_URL (CI provides one; skipped otherwise). Every
// case starts from a wiped schema so cases cannot leak into one another.
func TestContract(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	storetest.Run(t, func(t *testing.T) store.Store {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		st, err := pgstore.Open(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		if err := st.Reset(ctx); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { st.Close() })
		return st
	})
}

// TestVaultTokensTakesNoLocks: the start-up vault check reads while another
// transaction holds a credential row locked, and neither waits on the other
// (gap G48). Rewrap, by contrast, locks and would wait.
func TestVaultTokensTakesNoLocks(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	tg := &store.Target{Name: "locked", Kind: "ssh", Host: "10.0.0.1", Port: 22}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	id, _ := st.ReserveCredentialID(ctx)
	if err := st.CreateCredential(ctx, &store.Credential{ID: id, TargetID: tg.ID, Username: "u", Kind: store.CredPassword, SecretEnc: "v1:x"}); err != nil {
		t.Fatal(err)
	}
	locker, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Close(ctx)
	if _, err := locker.Exec(ctx, "SET search_path TO "+pgstore.DefaultSchema); err != nil {
		t.Fatal(err)
	}
	tx, err := locker.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT 1 FROM credentials WHERE id = $1 FOR UPDATE`, id); err != nil {
		t.Fatal(err)
	}
	quick, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	n := 0
	if err := st.VaultTokens(quick, func(store.RewrapItem) error { n++; return nil }); err != nil || n != 1 {
		t.Fatalf("VaultTokens blocked or failed beside a row lock: %v (visited %d)", err, n)
	}
	blocked, cancel2 := context.WithTimeout(ctx, 300*time.Millisecond)
	defer cancel2()
	if err := st.Rewrap(blocked, func(it store.RewrapItem) (string, error) { return it.Token, nil }); err == nil {
		t.Fatal("Rewrap did not wait on the locked row; the comparison proves nothing")
	}
}
