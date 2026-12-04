package storetest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testSessionUser (Phase 47): a parked call and a delegation keep the human
// behind the session that made them, on every path that reads them back; a
// row made by an agent acting on its own has none; and the value is kept as
// given, whatever an issuer put in `sub` (an e-mail, a quoted string, a
// provider-prefixed id, the 255 characters OIDC allows).
func testSessionUser(t *testing.T, st store.Store) {
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Microsecond)
	users := []string{
		"alice",
		"alice@example.com",
		"auth0|6a1f 'quoted' \"twice\" ; -- x",
		"Ünïcödé 用户",
		strings.Repeat("u", 255),
	}
	for i, u := range users {
		id := string(rune('a' + i))
		p := &store.ParkedCall{CallID: "u-" + id, Agent: "bot", Owner: "olivia", KeyID: 7, Subject: "agent-key:7;user=" + u, Tool: "ssh_exec",
			Args: []byte(`{}`), Approvers: []string{"sre"}, JTI: "j-" + id, RequestedAt: now.Add(time.Duration(i) * time.Millisecond), ExpiresAt: now.Add(time.Minute), SessionUser: u}
		must(t, st.CreateParkedCall(ctx, p))
		got, err := st.GetParkedCall(ctx, p.CallID)
		must(t, err)
		if got.SessionUser != u || got.Owner != "olivia" {
			t.Fatalf("parked call %d read back with user %q, want %q", i, got.SessionUser, u)
		}
		// The subject is the agent's and the user's together, so the per-subject
		// cap counts one human's calls and not another's.
		if n, err := st.CountParkedCalls(ctx, p.Subject, now); err != nil || n != 1 {
			t.Fatalf("calls parked under %q: %d %v", p.Subject, n, err)
		}
	}
	own := &store.ParkedCall{CallID: "u-own", Agent: "bot", Owner: "olivia", KeyID: 7, Subject: "agent-key:7", Tool: "ssh_exec",
		Args: []byte(`{}`), Approvers: []string{"sre"}, JTI: "j-own", RequestedAt: now.Add(time.Second), ExpiresAt: now.Add(time.Minute)}
	must(t, st.CreateParkedCall(ctx, own))
	if n, err := st.CountParkedCalls(ctx, "agent-key:7", now); err != nil || n != 1 {
		t.Fatalf("the agent's own calls counted with its users': %d %v", n, err)
	}
	live, err := st.ListParkedCalls(ctx, now)
	must(t, err)
	if len(live) != len(users)+1 {
		t.Fatalf("%d live parked calls, want %d", len(live), len(users)+1)
	}
	for i, p := range live {
		want := ""
		if i < len(users) {
			want = users[i]
		}
		if p.SessionUser != want {
			t.Fatalf("listed call %s carries user %q, want %q", p.CallID, p.SessionUser, want)
		}
	}
	expired, err := st.ListExpiredParkedCalls(ctx, now.Add(time.Hour))
	must(t, err)
	if len(expired) != len(users)+1 || expired[0].SessionUser != users[0] || expired[len(users)].SessionUser != "" {
		t.Fatalf("the expiry listing lost the users: %+v", expired)
	}

	// Delegations: the root's, a nested one's, and one with none.
	root := &store.Delegation{TokenHash: "u-root", Parent: "orch", Child: "worker", Tools: []string{"ssh_exec"}, ActorChain: "orch>worker",
		RootOwner: "olivia", ExpiresAt: now.Add(time.Hour), SessionUser: users[2]}
	must(t, st.CreateDelegation(ctx, root))
	nested := &store.Delegation{TokenHash: "u-nested", Parent: "worker", ParentDelegation: root.ID, Child: "helper", Tools: []string{"ssh_exec"},
		ActorChain: "orch>worker>helper", RootOwner: "olivia", ExpiresAt: now.Add(time.Hour), SessionUser: users[2]}
	must(t, st.CreateDelegation(ctx, nested))
	plain := &store.Delegation{TokenHash: "u-plain", Parent: "orch", Child: "other", ActorChain: "orch>other", RootOwner: "olivia", ExpiresAt: now.Add(-time.Minute)}
	must(t, st.CreateDelegation(ctx, plain))
	byID, err := st.GetDelegation(ctx, root.ID)
	must(t, err)
	byHash, err := st.GetDelegationByTokenHash(ctx, "u-nested")
	must(t, err)
	if byID.SessionUser != users[2] || byHash.SessionUser != users[2] || byHash.ParentDelegation != root.ID {
		t.Fatalf("delegations read back: %q and %q, want %q", byID.SessionUser, byHash.SessionUser, users[2])
	}
	all, err := st.ListDelegations(ctx)
	must(t, err)
	seen := map[string]string{}
	for _, d := range all {
		seen[d.TokenHash] = d.SessionUser
	}
	if seen["u-root"] != users[2] || seen["u-nested"] != users[2] || seen["u-plain"] != "" {
		t.Fatalf("listed delegations: %v", seen)
	}
	// Revoking and sweeping return the row whole.
	must(t, st.RevokeDelegation(ctx, root.ID, "bob", now))
	if got, _ := st.GetDelegation(ctx, root.ID); got.SessionUser != users[2] || got.RevokedBy != "bob" {
		t.Fatalf("a revoked delegation: %+v", got)
	}
	gone, err := st.SweepExpiredDelegations(ctx, now.Add(2*time.Hour))
	must(t, err)
	swept := map[string]string{}
	for _, d := range gone {
		swept[d.TokenHash] = d.SessionUser
	}
	if len(gone) != 3 || swept["u-root"] != users[2] || swept["u-nested"] != users[2] || swept["u-plain"] != "" {
		t.Fatalf("the sweep returned: %v", swept)
	}
}
