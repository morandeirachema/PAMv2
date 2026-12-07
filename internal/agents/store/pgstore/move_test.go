package pgstore_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestTheAgentBrokersInventoryMovesIntoTheServers (PAMv2's Phase 5, step 5c):
// in pam-server, this program's targets, credentials and grants move into
// the server's tables at its first start. A target keeps its id where the
// server's table has none by that number and takes a new one where it has;
// a credential whose ids changed is sealed again under them (its AAD binds
// both), and opens there to the secret it held; grants become grants to
// agents; the upstream pins and a pending OAuth login follow their ids, and
// their foreign keys point at the server's tables; this schema's three
// tables go, and pam-broker alone then finds the inventory moved. A name
// both hold, whatever its case, stops the move, naming it.
func TestTheAgentBrokersInventoryMovesIntoTheServers(t *testing.T) {
	ctx := context.Background()
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	dsn := scratchDatabase(t)
	st, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	srv, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	// The server's first target takes id 1, as this program's first does.
	if err := srv.CreateTarget(ctx, &serverstore.Target{Name: "people-01", Host: "10.0.0.1", Port: 22, OSType: "linux", Protocol: "ssh"}); err != nil {
		t.Fatal(err)
	}

	web := &store.Target{Name: "web-01", Kind: store.TargetKindSSH, Host: "10.0.0.5", Port: 22}
	tools := &store.Target{Name: "tools", Kind: store.TargetKindMCP, URL: "https://tools.example/mcp"}
	k8s := &store.Target{Name: "cluster", Kind: store.TargetKindK8s, URL: "https://k8s.example:6443"}
	for _, tg := range []*store.Target{web, tools, k8s} {
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
	}
	if web.ID != 1 {
		t.Fatalf("this program's first target is %d, the test needs it at 1", web.ID)
	}
	seal := func(tg *store.Target, kind, user, secret string) *store.Credential {
		t.Helper()
		id, err := st.ReserveCredentialID(ctx)
		if err != nil {
			t.Fatal(err)
		}
		enc, err := v.Encrypt(ctx, secret, store.CredentialAAD(tg.ID, id))
		if err != nil {
			t.Fatal(err)
		}
		c := &store.Credential{ID: id, TargetID: tg.ID, Kind: kind, Username: user, SecretEnc: enc}
		if err := st.CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	root := seal(web, store.CredPassword, "root", "hunter2")
	bearer := seal(tools, store.CredBearer, "", "tools-token")
	login := &store.Credential{TargetID: tools.ID, Kind: store.CredOAuthLogin, TokenURL: "https://as.example/token", ClientID: "c", ForUser: "carol"}
	if err := st.CreateCredential(ctx, login); err != nil {
		t.Fatal(err)
	}
	if err := st.CreateOAuthLogin(ctx, &store.OAuthLogin{StateHash: "h-pending", CredentialID: login.ID, StartedBy: "carol", ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	if err := st.ReplacePins(ctx, tools.ID, []store.UpstreamPin{{TargetID: tools.ID, ToolName: "search", Hash: "h", Schema: json.RawMessage(`{}`), PinnedAt: time.Now(), PinnedBy: "alice"}}); err != nil {
		t.Fatal(err)
	}
	until := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second)
	for _, g := range []*store.TargetGrant{
		{TargetID: web.ID, Agent: "bot", GrantedBy: "alice", Justification: "deploys", ExpiresAt: &until},
		{TargetID: k8s.ID, Agent: "bot", GrantedBy: "alice", Namespaces: []string{"prod"}},
	} {
		if err := st.CreateGrant(ctx, g); err != nil {
			t.Fatal(err)
		}
	}

	if err := st.MoveInventory(ctx, v); err != nil {
		t.Fatalf("the move: %v", err)
	}
	if !st.InventoryMoved() {
		t.Fatal("the store does not know its inventory moved")
	}

	// Targets: web-01 met the server's id 1 and took a new one; the others kept theirs.
	movedWeb, err := srv.GetTargetByName(ctx, "web-01")
	if err != nil || movedWeb.ID == web.ID || movedWeb.Protocol != "ssh" || movedWeb.OSType != "linux" || movedWeb.Host != "10.0.0.5" {
		t.Fatalf("web-01: %+v %v", movedWeb, err)
	}
	if c, err := srv.GetTargetByName(ctx, "cluster"); err != nil || c.ID != k8s.ID || c.Protocol != "kubernetes" || c.URL != k8s.URL {
		t.Fatalf("cluster: %+v %v", c, err)
	}
	movedTools, err := srv.GetTargetByName(ctx, "tools")
	if err != nil || movedTools.ID != tools.ID || movedTools.Protocol != "mcp" {
		t.Fatalf("tools: %+v %v", movedTools, err)
	}
	// Credentials open under their ids there, the re-sealed one included.
	creds, err := srv.ListCredentials(ctx, movedWeb.ID, 0, 0)
	if err != nil || len(creds) != 1 || creds[0].Username != "root" || creds[0].SecretType != "password" {
		t.Fatalf("web-01's credential: %+v %v", creds, err)
	}
	if plain, err := v.Decrypt(ctx, creds[0].SecretEnc, serverstore.CredentialAAD(movedWeb.ID, creds[0].ID)); err != nil || plain != "hunter2" {
		t.Fatalf("the re-sealed credential (was %d) opens to %q: %v", root.ID, plain, err)
	}
	if c, err := srv.GetCredential(ctx, bearer.ID); err != nil || c.SecretType != "bearer" {
		t.Fatalf("the bearer credential kept its id: %+v %v", c, err)
	} else if plain, err := v.Decrypt(ctx, c.SecretEnc, serverstore.CredentialAAD(tools.ID, bearer.ID)); err != nil || plain != "tools-token" {
		t.Fatalf("the bearer credential opens to %q: %v", plain, err)
	}
	// Grants are the agent's, with what they carried.
	gs, err := srv.ListAgentGrants(ctx, 0)
	if err != nil || len(gs) != 2 {
		t.Fatalf("the agents' grants: %+v %v", gs, err)
	}
	for _, g := range gs {
		switch g.TargetID {
		case movedWeb.ID:
			if g.Subject != "bot" || g.CreatedBy != "alice" || g.Justification != "deploys" || g.ExpiresAt == nil || !g.ExpiresAt.Equal(until) {
				t.Fatalf("web-01's grant: %+v", g)
			}
		case k8s.ID:
			if len(g.Namespaces) != 1 || g.Namespaces[0] != "prod" {
				t.Fatalf("cluster's grant: %+v", g)
			}
		default:
			t.Fatalf("a grant on target %d", g.TargetID)
		}
	}
	// The pins and the pending login are this program's still, and now hang
	// off the server's rows: deleting them there takes them along.
	if pins, err := st.ListPins(ctx, tools.ID); err != nil || len(pins) != 1 {
		t.Fatalf("the pins: %+v %v", pins, err)
	}
	if err := srv.DeleteCredential(ctx, login.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.ConsumeOAuthLogin(ctx, "h-pending", time.Now()); err == nil {
		t.Fatal("a pending login outlived its credential")
	}
	if err := srv.DeleteTarget(ctx, tools.ID); err != nil {
		t.Fatal(err)
	}
	if pins, err := st.ListPins(ctx, 0); err != nil || len(pins) != 0 {
		t.Fatalf("pins outlived their target: %+v %v", pins, err)
	}
	// This schema's tables are gone, and pam-broker alone finds it so.
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(ctx)
	var left int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE schemaname = 'broker' AND tablename IN ('targets','credentials','target_grants')`).Scan(&left); err != nil || left != 0 {
		t.Fatalf("%d of this schema's inventory tables are left: %v", left, err)
	}
	again, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	if !again.InventoryMoved() {
		t.Fatal("a store opened on the moved database does not know it")
	}
	if err := again.MoveInventory(ctx, v); err != nil {
		t.Fatalf("a second move: %v", err)
	}
	again.Close()

	// A name both hold, whatever its case, stops the move and moves nothing.
	dsn = scratchDatabase(t)
	st2, err := pgstore.OpenIn(ctx, dsn, pgstore.DefaultSchema)
	if err != nil {
		t.Fatal(err)
	}
	defer st2.Close()
	srv2, err := serverpg.Open(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer srv2.Close()
	if err := srv2.CreateTarget(ctx, &serverstore.Target{Name: "Shared", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh"}); err != nil {
		t.Fatal(err)
	}
	if err := st2.CreateTarget(ctx, &store.Target{Name: "shared", Kind: store.TargetKindSSH, Host: "h2", Port: 22}); err != nil {
		t.Fatal(err)
	}
	if err := st2.MoveInventory(ctx, v); err == nil || !strings.Contains(err.Error(), "shared") {
		t.Fatalf("a name both hold: %v", err)
	}
	if st2.InventoryMoved() {
		t.Fatal("a refused move left the store thinking it moved")
	}
	if _, err := st2.GetTargetByName(ctx, "shared"); err != nil {
		t.Fatalf("a refused move took the target: %v", err)
	}
}
