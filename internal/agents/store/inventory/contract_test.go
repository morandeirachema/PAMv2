package inventory_test

import (
	"context"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/inventory"
	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/agents/store/storetest"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestTheAgentBrokersContractOverTheServersInventory runs the agent broker's
// whole store contract against its store with the inventory in the server's
// (PAMv2's Phase 5): what the agent broker does with its targets,
// credentials and grants holds when they are the server's rows.
func TestTheAgentBrokersContractOverTheServersInventory(t *testing.T) {
	storetest.Run(t, func(*testing.T) store.Store { return inventory.Over(memstore.New(), servermem.New()) })
}

// TestNoToolOpensATunnel (PAMv2's Phase 21): a tcp target is reached by a
// person's forwarded port, a byte stream no tool can bound or redact; the
// agent broker's inventory never holds one, so no grant, no tool and no
// listing reaches it.
func TestNoToolOpensATunnel(t *testing.T) {
	ctx := context.Background()
	srv := servermem.New()
	if err := srv.CreateTarget(ctx, &serverstore.Target{Name: "plc-1", Host: "10.0.0.7", Port: 502, OSType: "linux", Protocol: "tcp"}); err != nil {
		t.Fatal(err)
	}
	inv := inventory.Over(memstore.New(), srv)
	if _, err := inv.GetTargetByName(ctx, "plc-1"); err != store.ErrNotFound {
		t.Fatalf("the agents' inventory holds a tcp target: %v", err)
	}
	if all, err := inv.ListTargets(ctx); err != nil || len(all) != 0 {
		t.Fatalf("the agents' inventory lists %v (%v)", all, err)
	}
}

// TestNoAgentHoldsAProvisioner (PAMv2's Phase 34): a provisioner makes the
// accounts of people's sessions; the agents' inventory never lists it, opens
// it, or lets db_query pick it, while the target's other password stays an
// agent's to use.
func TestNoAgentHoldsAProvisioner(t *testing.T) {
	ctx := context.Background()
	srv := servermem.New()
	tg := &serverstore.Target{Name: "my-01", Host: "10.0.0.8", Port: 3306, OSType: "linux", Protocol: "mysql"}
	if err := srv.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	prov := &serverstore.Credential{TargetID: tg.ID, Username: "pam_admin", SecretType: "password", Provisioner: true, SecretEnc: "v2:prov"}
	app := &serverstore.Credential{TargetID: tg.ID, Username: "app", SecretType: "password", SecretEnc: "v2:app"}
	for _, c := range []*serverstore.Credential{prov, app} {
		if err := srv.CreateCredential(ctx, c); err != nil {
			t.Fatal(err)
		}
	}
	inv := inventory.Over(memstore.New(), srv)
	if _, err := inv.GetCredential(ctx, prov.ID); err != store.ErrNotFound {
		t.Fatalf("the agents' inventory opens a provisioner: %v", err)
	}
	cs, err := inv.ListCredentials(ctx, tg.ID)
	if err != nil || len(cs) != 1 || cs[0].Username != "app" {
		t.Fatalf("the agents' inventory lists %+v (%v)", cs, err)
	}
}

// TestTheAgentBrokersRotationIsToldToo (PAMv2's Phase 26): a rotation the
// agent broker makes is written through the server's store, which writes the
// notices it owes with it, naming the agent broker as what started it. And an
// agent cannot subscribe: the agent broker's store has no way to make a
// subscription or to read a notice, so no route and no tool of its can.
func TestTheAgentBrokersRotationIsToldToo(t *testing.T) {
	ctx := context.Background()
	srv := servermem.New()
	tg := &serverstore.Target{Name: "db-01", Host: "10.0.0.5", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := srv.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	cred := &serverstore.Credential{TargetID: tg.ID, Username: "svc-db", SecretType: "password"}
	if err := srv.CreateCredential(ctx, cred); err != nil {
		t.Fatal(err)
	}
	if err := srv.UpdateCredentialSecretEnc(ctx, cred.ID, "v2:first"); err != nil {
		t.Fatal(err)
	}
	if err := srv.CreateRotationSubscription(ctx, &serverstore.RotationSubscription{Name: "pipeline", URL: "https://hooks.example/rotated", TargetID: &tg.ID}); err != nil {
		t.Fatal(err)
	}
	inv := inventory.Over(memstore.New(), srv)
	at := time.Now().UTC()
	if err := inv.RotateCredentialSecret(ctx, cred.ID, "v2:stale", "v2:second", at); err != store.ErrConflict {
		t.Fatalf("a rotation from a stale envelope: %v", err)
	}
	if due, _ := srv.DueRotationNotices(ctx, at.Add(time.Minute), 0); len(due) != 0 {
		t.Fatalf("a refused rotation wrote %d notices", len(due))
	}
	if err := inv.RotateCredentialSecret(ctx, cred.ID, "v2:first", "v2:second", at); err != nil {
		t.Fatalf("the agent broker's rotation: %v", err)
	}
	due, err := srv.DueRotationNotices(ctx, at.Add(time.Minute), 0)
	if err != nil || len(due) != 1 || due[0].Cause != serverstore.RotationCauseAgentBroker || due[0].CredentialID != cred.ID || due[0].Target != "db-01" || due[0].Username != "svc-db" {
		t.Fatalf("the notice of the agent broker's rotation: %+v %v", due, err)
	}
	ty := reflect.TypeOf((*store.Store)(nil)).Elem()
	for i := 0; i < ty.NumMethod(); i++ {
		if name := ty.Method(i).Name; strings.Contains(name, "RotationSubscription") || strings.Contains(name, "RotationNotice") {
			t.Fatalf("the agent broker's store can %s: an agent's side must not reach subscriptions or notices", name)
		}
	}
}

// TestAnAttachmentWasRotatedWithItsAccount (PAMv2's Phase 36): a credential a
// shared account attaches is as old as the account's last rotation, which its
// own row never says.
func TestAnAttachmentWasRotatedWithItsAccount(t *testing.T) {
	ctx := context.Background()
	srv := servermem.New()
	tg := &serverstore.Target{Name: "web-01", Host: "10.0.0.8", Port: 22, OSType: "linux", Protocol: "ssh"}
	if err := srv.CreateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	acct := &serverstore.SharedAccount{Name: "svc", Username: "svc"}
	if err := srv.CreateSharedAccount(ctx, acct); err != nil {
		t.Fatal(err)
	}
	c, err := srv.AttachSharedAccount(ctx, acct.ID, tg.ID)
	if err != nil {
		t.Fatal(err)
	}
	inv := inventory.Over(memstore.New(), srv)
	rotatedAt := func() *time.Time {
		t.Helper()
		cs, err := inv.ListCredentials(ctx, tg.ID)
		if err != nil || len(cs) != 1 || cs[0].ID != c.ID {
			t.Fatalf("the attachment: %+v %v", cs, err)
		}
		return cs[0].RotatedAt
	}
	if at := rotatedAt(); at != nil {
		t.Fatalf("never rotated, and it says %v", at)
	}
	when := time.Now().UTC().Truncate(time.Second)
	if err := srv.RotateCredentialSecret(ctx, c.ID, "v2:new", when); err != nil {
		t.Fatal(err)
	}
	if at := rotatedAt(); at == nil || !at.Equal(when) {
		t.Fatalf("rotated at %v, and it says %v", when, at)
	}
}
