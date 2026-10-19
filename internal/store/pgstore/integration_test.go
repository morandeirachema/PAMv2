package pgstore_test

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/store"
	"github.com/morandeirachema/pamvmcp/internal/store/pgstore"
	"github.com/morandeirachema/pamvmcp/internal/store/storetest"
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
