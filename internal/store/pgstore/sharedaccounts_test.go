package pgstore_test

import (
	"context"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestACredentialSealedBeforeSharedAccounts is migration 0095 (PAMv2's Phase
// 18) on a database written before it: a credential sealed under its own
// target and row reads with no account, store.SecretAAD is the AAD it was
// sealed under, and it opens; and it can then be adopted by an account, after
// which it opens the account's envelope.
func TestACredentialSealedBeforeSharedAccounts(t *testing.T) {
	dsn := scratchDB(t)
	ctx := context.Background()
	before := pgstore.ServerTrack()
	before.Last = "0094"
	if err := pgstore.MigrateTracks(ctx, dsn, before); err != nil {
		t.Fatal(err)
	}
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	db, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(ctx)
	var targetID, credID int64
	if err := db.QueryRow(ctx, `INSERT INTO targets (name, host, port, os_type, protocol) VALUES ('web-before', '10.0.0.1', 22, 'linux', 'ssh') RETURNING id`).Scan(&targetID); err != nil {
		t.Fatal(err)
	}
	if err := db.QueryRow(ctx, `INSERT INTO credentials (target_id, username, secret_type, secret_enc) VALUES ($1, 'root', 'password', '') RETURNING id`, targetID).Scan(&credID); err != nil {
		t.Fatal(err)
	}
	sealed, err := v.Encrypt(ctx, "sealed-before", store.CredentialAAD(targetID, credID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(ctx, `UPDATE credentials SET secret_enc = $1 WHERE id = $2`, sealed, credID); err != nil {
		t.Fatal(err)
	}

	st, err := pgstore.Open(ctx, dsn)
	if err != nil {
		t.Fatalf("the server does not start: %v", err)
	}
	defer st.Close()
	c, err := st.GetCredential(ctx, credID)
	if err != nil || c.SharedAccountID != nil || store.SecretAAD(c) != store.CredentialAAD(targetID, credID) {
		t.Fatalf("a credential from before 0095: %+v %v", c, err)
	}
	if plain, err := v.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c)); err != nil || plain != "sealed-before" {
		t.Fatalf("it does not open as it did: %q %v", plain, err)
	}

	a := &store.SharedAccount{Name: "corp-root", Username: "root", HomeTargetID: &targetID}
	if err := st.CreateSharedAccount(ctx, a); err != nil {
		t.Fatal(err)
	}
	enc, err := v.Encrypt(ctx, "sealed-before", store.SharedAccountAAD(a.ID))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.SetSharedAccountSecret(ctx, a.ID, enc); err != nil {
		t.Fatal(err)
	}
	if err := st.AdoptCredential(ctx, a.ID, credID); err != nil {
		t.Fatal(err)
	}
	c, err = st.GetCredential(ctx, credID)
	if err != nil || c.SharedAccountID == nil || *c.SharedAccountID != a.ID {
		t.Fatalf("adopted: %+v %v", c, err)
	}
	if plain, err := v.Decrypt(ctx, c.SecretEnc, store.SecretAAD(c)); err != nil || plain != "sealed-before" {
		t.Fatalf("the adopted credential opens the account's envelope: %q %v", plain, err)
	}
	if _, err := v.Decrypt(ctx, sealed, store.SecretAAD(c)); err == nil {
		t.Fatal("the row's old envelope opens under the account's AAD")
	}
	var own string
	if err := db.QueryRow(ctx, `SELECT secret_enc FROM credentials WHERE id = $1`, credID).Scan(&own); err != nil || own != "" {
		t.Fatalf("the adopted row kept an envelope of its own: %q %v", own, err)
	}
}
