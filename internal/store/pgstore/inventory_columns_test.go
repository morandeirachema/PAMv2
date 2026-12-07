package pgstore_test

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// TestTheInventoryCarriesTheAgentBrokersColumns is PAMv2's Phase 3, step 4,
// on the server's side: its targets, credentials and target_grants carry the
// columns the agent broker keeps, empty on every row the server writes, and
// the server's own updates and rotations leave what the agent broker wrote in
// them untouched, because every statement the server runs names its columns.
func TestTheInventoryCarriesTheAgentBrokersColumns(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set; skipping live Postgres test")
	}
	ctx := context.Background()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	raw, err := pgxpool.New(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()

	name := fmt.Sprintf("inv-%d", time.Now().UnixNano())
	tg := &store.Target{Name: name, Host: "10.0.0.7", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := st.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.DeleteTarget(context.Background(), tg.ID) })

	// A row the server writes has the agent broker's columns empty.
	var url0, ca0 string
	var allow0 []string
	var login0 bool
	if err := raw.QueryRow(ctx, `SELECT url, ca, allow, user_login FROM targets WHERE id = $1`, tg.ID).Scan(&url0, &ca0, &allow0, &login0); err != nil {
		t.Fatal(err)
	}
	if url0 != "" || ca0 != "" || len(allow0) != 0 || login0 {
		t.Fatalf("a server row's agent broker columns: %q %q %v %v", url0, ca0, allow0, login0)
	}

	// What the agent broker writes in them survives the server's own update.
	if _, err := raw.Exec(ctx, `UPDATE targets SET url = 'https://mcp.example', allow = '{"GET /v1/*"}', user_login = true WHERE id = $1`, tg.ID); err != nil {
		t.Fatal(err)
	}
	tg.Host = "10.0.0.8"
	if err := st.UpdateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	var url1, host1 string
	var allow1 []string
	var login1 bool
	if err := raw.QueryRow(ctx, `SELECT host, url, allow, user_login FROM targets WHERE id = $1`, tg.ID).Scan(&host1, &url1, &allow1, &login1); err != nil {
		t.Fatal(err)
	}
	if host1 != "10.0.0.8" || url1 != "https://mcp.example" || len(allow1) != 1 || !login1 {
		t.Fatalf("after the server's update: host %q url %q allow %v login %v", host1, url1, allow1, login1)
	}

	// The same for a credential across a rotation.
	c := &store.Credential{TargetID: tg.ID, Username: "svc", SecretType: store.SecretTypePassword, SecretEnc: "v2:a"}
	if err := st.CreateCredential(ctx, c); err != nil {
		t.Fatal(err)
	}
	if _, err := raw.Exec(ctx, `UPDATE credentials SET header_name = 'X-Api-Key', token_url = 'https://idp.example/token' WHERE id = $1`, c.ID); err != nil {
		t.Fatal(err)
	}
	if err := st.RotateCredentialSecret(ctx, c.ID, "v2:b", time.Now()); err != nil {
		t.Fatal(err)
	}
	var header, tokenURL, sealed string
	if err := raw.QueryRow(ctx, `SELECT header_name, token_url, secret_enc FROM credentials WHERE id = $1`, c.ID).Scan(&header, &tokenURL, &sealed); err != nil {
		t.Fatal(err)
	}
	if sealed != "v2:b" || header != "X-Api-Key" || tokenURL != "https://idp.example/token" {
		t.Fatalf("after the server's rotation: %q %q %q", sealed, header, tokenURL)
	}

	// A grant the server writes is dated, with no namespaces.
	g := &store.TargetGrant{TargetID: tg.ID, SubjectType: "user", Subject: "alice", CreatedBy: "admin"}
	if err := st.CreateTargetGrant(ctx, g); err != nil {
		t.Fatal(err)
	}
	var created time.Time
	var namespaces []string
	if err := raw.QueryRow(ctx, `SELECT created_at, namespaces FROM target_grants WHERE id = $1`, g.ID).Scan(&created, &namespaces); err != nil {
		t.Fatal(err)
	}
	if created.IsZero() || len(namespaces) != 0 {
		t.Fatalf("a server grant: created %v, namespaces %v", created, namespaces)
	}
}
