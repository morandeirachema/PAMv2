package agentid

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// TestSubjectCarriesTheUser (Phase 47): what a session and a resume token are
// bound to is the agent and the human together, so two people behind one
// agent are two subjects; an agent on its own keeps the subject it always
// had; no user's name can spell another subject; and a delegation's subject
// is its row, which holds the user already.
func TestSubjectCarriesTheUser(t *testing.T) {
	own := &Identity{AgentName: "copilot", KeyID: 7}
	alice := &Identity{AgentName: "copilot", KeyID: 7, User: "alice"}
	erin := &Identity{AgentName: "copilot", KeyID: 7, User: "erin"}
	if own.Subject() != "agent-key:7" {
		t.Fatalf("an agent on its own: %q", own.Subject())
	}
	if alice.Subject() == own.Subject() || alice.Subject() == erin.Subject() || alice.Subject() != (&Identity{KeyID: 7, User: "alice"}).Subject() {
		t.Fatalf("subjects: %q %q %q", own.Subject(), alice.Subject(), erin.Subject())
	}
	// A user cannot name their way into another agent's or another user's
	// subject, nor into a delegation's: the key id ends at the first
	// separator, and a delegation's subject never starts with `agent-key:`.
	seen := map[string]string{}
	for _, id := range []*Identity{
		{KeyID: 7}, {KeyID: 71}, {KeyID: 7, User: "1"}, {KeyID: 7, User: ";user=alice"}, {KeyID: 7, User: "alice"},
		{KeyID: 7, User: "alice;user=erin"}, {KeyID: 71, User: "alice"}, {KeyID: 7, User: "delegation:3"}, {Delegation: 3}, {Delegation: 3, User: "alice", KeyID: 7},
	} {
		s := id.Subject()
		if prev, dup := seen[s]; dup && prev != "delegation" {
			t.Fatalf("two identities share the subject %q", s)
		}
		seen[s] = "identity"
		if id.Delegation > 0 {
			seen[s] = "delegation"
			if s != "delegation:3" || DelegationOf(s) != 3 {
				t.Fatalf("a delegation's subject: %q", s)
			}
		} else if DelegationOf(s) != 0 {
			t.Fatalf("%q reads as a delegation", s)
		}
	}
}

// TestDelegationChainKeepsOneUser (Phase 47): a delegated identity is for the
// human its row names, a link minted under one user does not continue a chain
// minted under another, and the child's own key carries nobody.
func TestDelegationChainKeepsOneUser(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	for _, a := range [][2]string{{"orch", "olivia"}, {"worker", "wendy"}, {"helper", "hank"}} {
		mkAgent(t, st, a[0], a[1], nil)
	}
	later := time.Now().Add(time.Hour)
	mk := func(parent string, parentDel int64, chain, token, user string) *store.Delegation {
		t.Helper()
		d := &store.Delegation{TokenHash: auth.TokenHash(token), Parent: parent, ParentDelegation: parentDel, Child: chain[len(chain)-len("worker"):],
			Tools: []string{"list_targets"}, ActorChain: chain, RootOwner: "olivia", ExpiresAt: later, SessionUser: user}
		if chain == "orch>worker>helper" {
			d.Child = "helper"
		}
		if err := st.CreateDelegation(ctx, d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	root := mk("orch", 0, "orch>worker", "pamd_root", "alice")
	mk("worker", root.ID, "orch>worker>helper", "pamd_same", "alice")
	mk("worker", root.ID, "orch>worker>helper", "pamd_other", "mallory")
	mk("worker", root.ID, "orch>worker>helper", "pamd_none", "")
	v := NewDelegationVerifier(st)

	id, err := v.Verify(ctx, "pamd_root")
	if err != nil || id.User != "alice" || id.AgentName != "worker" || id.OnBehalfOf != "olivia" {
		t.Fatalf("the child of alice's session: %+v %v", id, err)
	}
	if c := policyCaller(id); c.User != "alice" {
		t.Fatalf("policy reads %q", c.User)
	}
	if id, err := v.Verify(ctx, "pamd_same"); err != nil || id.User != "alice" || id.Chain() != "orch>worker>helper" {
		t.Fatalf("a grandchild under the same user: %+v %v", id, err)
	}
	for _, bearer := range []string{"pamd_other", "pamd_none"} {
		if _, err := v.Verify(ctx, bearer); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("%s continues a chain minted for another user: %v", bearer, err)
		}
	}
	// worker's own key is worker acting on its own.
	own, err := NewStaticVerifier(st).Verify(ctx, "key-worker")
	if err != nil || own.User != "" || own.Subject() != "agent-key:"+itoa(own.KeyID) {
		t.Fatalf("worker's own key: %+v %v", own, err)
	}
}

// policyCaller is the projection the broker makes, restated here so the test
// reads the user where policy does.
func policyCaller(id *Identity) policy.Caller {
	return policy.Caller{Agent: id.AgentName, OnBehalfOf: id.OnBehalfOf, Kind: id.Kind, Delegator: id.Delegator, Chain: id.ActorChain, User: id.User}
}

// TestDelegationChainKeepsOneIssuer (Phase 50): the issuer that named the
// session's user travels with the user. A delegated identity reads it from
// its row; a link that names the same `sub` under another issuer, or under
// none, does not continue the chain, because the same name at another
// identity provider is another person; and the subject a session is bound to
// does not change with it.
func TestDelegationChainKeepsOneIssuer(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	for _, a := range [][2]string{{"orch", "olivia"}, {"worker", "wendy"}, {"helper", "hank"}} {
		mkAgent(t, st, a[0], a[1], nil)
	}
	const idp = "https://idp.example"
	later := time.Now().Add(time.Hour)
	mk := func(parent string, parentDel int64, child, chain, token, issuer string) *store.Delegation {
		t.Helper()
		d := &store.Delegation{TokenHash: auth.TokenHash(token), Parent: parent, ParentDelegation: parentDel, Child: child,
			Tools: []string{"list_targets"}, ActorChain: chain, RootOwner: "olivia", ExpiresAt: later, SessionUser: "00u1", SessionUserIssuer: issuer}
		if err := st.CreateDelegation(ctx, d); err != nil {
			t.Fatal(err)
		}
		return d
	}
	root := mk("orch", 0, "worker", "orch>worker", "pamd_root", idp)
	mk("worker", root.ID, "helper", "orch>worker>helper", "pamd_same", idp)
	mk("worker", root.ID, "helper", "orch>worker>helper", "pamd_other", "https://other.example")
	mk("worker", root.ID, "helper", "orch>worker>helper", "pamd_none", "")
	v := NewDelegationVerifier(st)

	id, err := v.Verify(ctx, "pamd_root")
	if err != nil || id.User != "00u1" || id.UserIssuer != idp {
		t.Fatalf("the child: %+v %v", id, err)
	}
	if id, err := v.Verify(ctx, "pamd_same"); err != nil || id.UserIssuer != idp || id.Chain() != "orch>worker>helper" {
		t.Fatalf("a grandchild under the same issuer: %+v %v", id, err)
	}
	for _, bearer := range []string{"pamd_other", "pamd_none"} {
		if _, err := v.Verify(ctx, bearer); !errors.Is(err, ErrUnauthenticated) {
			t.Fatalf("%s continues a chain whose user another issuer named: %v", bearer, err)
		}
	}
	// A chain written before the issuer was kept has none on any link, and
	// still resolves: the links agree.
	old := mk("orch", 0, "worker", "orch>worker", "pamd_old", "")
	mk("worker", old.ID, "helper", "orch>worker>helper", "pamd_old_child", "")
	if id, err := v.Verify(ctx, "pamd_old_child"); err != nil || id.User != "00u1" || id.UserIssuer != "" {
		t.Fatalf("a chain that predates the issuer: %+v %v", id, err)
	}
	// What a session is bound to is the agent and the `sub`, as before.
	with, without := &Identity{KeyID: 7, User: "00u1", UserIssuer: idp}, &Identity{KeyID: 7, User: "00u1"}
	if with.Subject() != without.Subject() || with.Subject() != "agent-key:7;user=00u1" {
		t.Fatalf("subjects: %q %q", with.Subject(), without.Subject())
	}
	if c := policyCaller(with); c.User != "00u1" {
		t.Fatalf("policy reads %q", c.User)
	}
}
