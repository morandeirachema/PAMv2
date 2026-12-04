package agentid

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/redact"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

func mkAgent(t *testing.T, st *memstore.Memstore, name, owner string, exp *time.Time) *store.AgentKey {
	t.Helper()
	k := &store.AgentKey{Name: name, Owner: owner, TokenHash: auth.TokenHash("key-" + name), ExpiresAt: exp}
	if err := st.CreateAgentKey(context.Background(), k); err != nil {
		t.Fatal(err)
	}
	return k
}

func mkDelegation(t *testing.T, st *memstore.Memstore, parent string, parentDel int64, chain, token string, exp time.Time) *store.Delegation {
	t.Helper()
	agents := strings.Split(chain, ">")
	d := &store.Delegation{TokenHash: auth.TokenHash(token), Parent: parent, ParentDelegation: parentDel, Child: agents[len(agents)-1],
		Tools: []string{"list_targets"}, ActorChain: chain, RootOwner: "olivia", ExpiresAt: exp}
	if err := st.CreateDelegation(context.Background(), d); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestDelegationVerifier proves the rules a delegated bearer is held to on
// every request: every link live, every agent in the chain active, the chain
// consistent with the ancestry and at most three hops; the identity it yields
// is the child's, on behalf of the root agent's current owner.
func TestDelegationVerifier(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	soon := time.Now().Add(20 * time.Minute)
	orch := mkAgent(t, st, "orch", "olivia", nil)
	worker := mkAgent(t, st, "worker", "wendy", &soon)
	mkAgent(t, st, "helper", "Olivia", nil)
	mkAgent(t, st, "h3", "sam", nil)
	mkAgent(t, st, "h4", "sam", nil)
	later := time.Now().Add(time.Hour)
	root := mkDelegation(t, st, "orch", 0, "orch>worker", "pamd_root", later)
	nested := mkDelegation(t, st, "worker", root.ID, "orch>worker>helper", "pamd_nested", later)
	v := NewDelegationVerifier(st)

	id, err := v.Verify(ctx, " pamd_root ")
	if err != nil {
		t.Fatal(err)
	}
	if id.AgentName != "worker" || id.KeyID != worker.ID || id.OnBehalfOf != "olivia" || id.Kind != KindDelegated || id.Delegator != "orch" ||
		id.Chain() != "orch>worker" || id.Subject() != "delegation:"+itoa(root.ID) || strings.Join(id.Owners, ",") != "olivia,wendy" ||
		!id.ExpiresAt.Equal(soon) || !id.MayUse("list_targets") || id.MayUse("ssh_exec") || id.Principal().Role != auth.RoleAgent {
		t.Fatalf("identity: %+v", id)
	}
	if DelegationOf(id.Subject()) != root.ID {
		t.Fatal("subject does not round-trip")
	}
	if got, _ := st.GetAgentKey(ctx, worker.ID); got.LastUsedAt == nil {
		t.Fatal("the child's dormancy stamp was not written")
	}
	nid, err := v.Verify(ctx, "pamd_nested")
	if err != nil || nid.Chain() != "orch>worker>helper" || nid.Delegator != "worker" || strings.Join(nid.Owners, ",") != "olivia,wendy" {
		t.Fatalf("nested (owners deduplicated case-insensitively): %+v %v", nid, err)
	}

	// The root agent's owner is read now, not at issue.
	if err := st.SetAgentKeyOwner(ctx, orch.ID, "sam"); err != nil {
		t.Fatal(err)
	}
	if id, _ := v.Verify(ctx, "pamd_root"); id.OnBehalfOf != "sam" {
		t.Fatalf("owner transfer not followed: %+v", id)
	}

	refused := func(why, bearer string) {
		t.Helper()
		if _, err := v.Verify(ctx, bearer); err != ErrUnauthenticated {
			t.Fatalf("%s: %v", why, err)
		}
	}
	refused("unknown", "pamd_nope")
	refused("unprefixed", "root")
	refused("empty", "")

	// Any agent in the chain stopped: the child and everything below it refused.
	_ = st.SetAgentKeyDisabled(ctx, orch.ID, true)
	refused("root agent disabled", "pamd_root")
	refused("root agent disabled, nested", "pamd_nested")
	_ = st.SetAgentKeyDisabled(ctx, orch.ID, false)
	if _, err := v.Verify(ctx, "pamd_nested"); err != nil {
		t.Fatal("re-enabled root not followed")
	}
	// The parent link revoked: the nested bearer is refused, the root's too.
	if err := st.RevokeDelegation(ctx, root.ID, "carol", time.Now()); err != nil {
		t.Fatal(err)
	}
	refused("ancestor revoked", "pamd_nested")
	refused("revoked", "pamd_root")
	if _, err := CheckDelegation(ctx, st, nested.ID, time.Now()); err != ErrUnauthenticated {
		t.Fatal("CheckDelegation disagrees with Verify")
	}

	// Expired, an ancestry that does not match the chain, and too many hops.
	mkDelegation(t, st, "orch", 0, "orch>worker", "pamd_old", time.Now().Add(-time.Second))
	refused("expired", "pamd_old")
	live := mkDelegation(t, st, "orch", 0, "orch>worker", "pamd_live", later)
	mkDelegation(t, st, "helper", live.ID, "orch>helper>h3", "pamd_forged", later) // live's child is worker, not helper
	refused("ancestry mismatch", "pamd_forged")
	mkDelegation(t, st, "orch", live.ID, "orch>worker>helper", "pamd_skip", later) // parent orch is not live's child
	refused("parent is not the ancestor's child", "pamd_skip")
	d2 := mkDelegation(t, st, "worker", live.ID, "orch>worker>helper", "pamd_d2", later)
	d3 := mkDelegation(t, st, "helper", d2.ID, "orch>worker>helper>h3", "pamd_d3", later)
	if _, err := v.Verify(ctx, "pamd_d3"); err != nil {
		t.Fatalf("three hops refused: %v", err)
	}
	mkDelegation(t, st, "h3", d3.ID, "orch>worker>helper>h3>h4", "pamd_d4", later)
	refused("four hops", "pamd_d4")
	// The child's own expiry bounds the identity too.
	past := time.Now().Add(-time.Minute)
	if err := st.DeleteAgentKey(ctx, worker.ID); err != nil {
		t.Fatal(err)
	}
	mkAgent(t, st, "worker", "wendy", &past)
	refused("child key expired", "pamd_live")
}

// TestWithDelegations: a prefixed bearer is tried as a delegation first and
// still reaches the next verifier when it is none; anything else never
// touches the delegation table.
func TestWithDelegations(t *testing.T) {
	ctx := context.Background()
	st := memstore.New()
	mkAgent(t, st, "orch", "olivia", nil)
	mkAgent(t, st, "worker", "wendy", nil)
	mkDelegation(t, st, "orch", 0, "orch>worker", "pamd_tok", time.Now().Add(time.Hour))
	odd := &store.AgentKey{Name: "odd", Owner: "olivia", TokenHash: auth.TokenHash("pamd_static-key")}
	if err := st.CreateAgentKey(ctx, odd); err != nil {
		t.Fatal(err)
	}
	counting := &countingVerifier{next: NewDelegationVerifier(st)}
	v := WithDelegations(NewStaticVerifier(st), counting)
	if id, err := v.Verify(ctx, "pamd_tok"); err != nil || id.AgentName != "worker" || !id.Delegated() {
		t.Fatalf("delegated: %+v %v", id, err)
	}
	if id, err := v.Verify(ctx, "pamd_static-key"); err != nil || id.AgentName != "odd" || id.Delegated() {
		t.Fatalf("a prefixed static key: %+v %v", id, err)
	}
	if id, err := v.Verify(ctx, "key-orch"); err != nil || id.AgentName != "orch" || id.Subject() != "agent-key:1" {
		t.Fatalf("static: %+v %v", id, err)
	}
	if counting.n != 2 {
		t.Fatalf("delegation verifier consulted %d times, want 2", counting.n)
	}
	if _, err := v.Verify(ctx, "nothing"); err != ErrUnauthenticated {
		t.Fatal(err)
	}
}

type countingVerifier struct {
	next Verifier
	n    int
}

func (c *countingVerifier) Verify(ctx context.Context, bearer string) (*Identity, error) {
	c.n++
	return c.next.Verify(ctx, bearer)
}

// TestDelegationTokenShape: the bearer is prefix + 64 lowercase hex, which no
// built-in redaction pattern matches, so the parent receives it intact.
func TestDelegationTokenShape(t *testing.T) {
	seen := map[string]bool{}
	for range 2000 {
		tok := NewDelegationToken()
		if len(tok) != len(DelegationTokenPrefix)+64 || strings.Trim(tok[len(DelegationTokenPrefix):], "0123456789abcdef") != "" || seen[tok] {
			t.Fatalf("token shape: %q", tok)
		}
		seen[tok] = true
		if out, n := redact.Builtin().ScrubString(tok, nil); n != 0 || out != tok {
			t.Fatalf("the redactor took %q", tok)
		}
	}
	for subject, want := range map[string]int64{"delegation:12": 12, "agent-key:12": 0, "delegation:": 0, "delegation:1x": 0, "delegation:99999999999999999999": 0} {
		if got := DelegationOf(subject); got != want {
			t.Fatalf("DelegationOf(%q) = %d", subject, got)
		}
	}
}
