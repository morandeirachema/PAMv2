package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestAKeyRegisteredBeforeExpiries is migration 0091 (PAMv2's Phase 14,
// finding EE) on a database written before it: a key for the SSH proxy
// registered then reads back with no expiry, so it signs in as it did.
func TestAKeyRegisteredBeforeExpiries(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0090"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	for _, q := range []string{
		`INSERT INTO users (username, role, token_hash, active) VALUES ('ada', 'user', 'h-ada', true)`,
		`INSERT INTO ssh_login_keys (username, name, fingerprint, public_key) VALUES ('ada', 'laptop', 'SHA256:before', 'ssh-ed25519 AAAA laptop')`,
	} {
		if _, err := db.Exec(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server does not start: %v", err)
	}
	defer st.Close()
	k, err := st.GetSSHLoginKeyByFingerprint(ctx, "SHA256:before")
	if err != nil || k.Username != "ada" || k.ExpiresAt != nil {
		t.Fatalf("a key registered before: %+v %v", k, err)
	}
}
