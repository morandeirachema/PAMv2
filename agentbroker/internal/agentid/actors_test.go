package agentid

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// TestDelegationChainKeepsItsActors (Phase 62): the actors the root session's
// token named travel down a chain of delegations with its user. A delegated
// identity reads them from its row; a link that names others, or none, does
// not continue the chain; and they do not change what a session is bound to.
func TestDelegationChainKeepsItsActors(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	for _, a := range [][2]string{{"orch", "olivia"}, {"worker", "wendy"}, {"helper", "hank"}} {
		mkAgent(t, st, a[0], a[1], nil)
	}
	const actors = `[{"sub":"orchestrator","iss":"https://agents.example"},{"sub":"portal"}]`
	later := time.Now().Add(time.Hour)
	mk := func(parentDel int64, parent, child, chain, token, actors string) *store.Delegation {
		t.Helper()
		d := &store.Delegation{TokenHash: auth.TokenHash(token), Parent: parent, ParentDelegation: parentDel, Child: child,
			Tools: []string{"list_targets"}, ActorChain: chain, RootOwner: "olivia", ExpiresAt: later,
			SessionUser: "dana", SessionUserIssuer: "https://idp.example", Actors: actors}
		if err := st.CreateDelegation(ctx, d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	root := mk(0, "orch", "worker", "orch>worker", "pamd_root", actors)
	mk(root.ID, "worker", "helper", "orch>worker>helper", "pamd_same", actors)
	mk(root.ID, "worker", "helper", "orch>worker>helper", "pamd_other", `[{"sub":"portal"}]`)
	mk(root.ID, "worker", "helper", "orch>worker>helper", "pamd_none", "")
	v := NewDelegationVerifier(st)

	id, err := v.Verify(ctx, "pamd_root")
	if err != nil || id.Actors != actors || id.User != "dana" {
		t.Fatalf("the child: %+v %v", id, err)
	}
	if id, err := v.Verify(ctx, "pamd_same"); err != nil || id.Actors != actors || id.Chain() != "orch>worker>helper" {
		t.Fatalf("a grandchild through the same actors: %+v %v", id, err)
	}
	for _, bearer := range []string{"pamd_other", "pamd_none"} {
		if _, err := v.Verify(ctx, bearer); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("%s continues a chain that came through other actors: %v", bearer, err)
		}
	}
	// A chain with none on any link resolves as it always did.
	plain := mk(0, "orch", "worker", "orch>worker", "pamd_plain", "")
	mk(plain.ID, "worker", "helper", "orch>worker>helper", "pamd_plain_child", "")
	if id, err := v.Verify(ctx, "pamd_plain_child"); err != nil || id.Actors != "" {
		t.Fatalf("a chain with no actors: %+v %v", id, err)
	}
	// A record, never a decision: the subject a session is bound to is the
	// same with them and without.
	with, without := &Identity{AgentName: "orch", KeyID: 7, User: "dana", Actors: actors}, &Identity{AgentName: "orch", KeyID: 7, User: "dana"}
	if with.Subject() != without.Subject() {
		t.Fatalf("subjects: %q %q", with.Subject(), without.Subject())
	}
}
