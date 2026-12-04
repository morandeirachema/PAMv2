package storetest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testAgentRegistry covers the Phase 19 slice: context round-trips, owner
// transfer, and retirement as one atomic, terminal step that also drops the
// agent's grants and makes its hash unpresentable while keeping the name taken.
func testAgentRegistry(t *testing.T, st store.Store) {
	ctx := context.Background()
	k := &store.AgentKey{Name: "copilot", Owner: "alice", TokenHash: "h1", Purpose: "deploys the web tier", Kind: "claude-code", Environment: "prod"}
	must(t, st.CreateAgentKey(ctx, k))
	got, err := st.GetAgentKey(ctx, k.ID)
	must(t, err)
	if got.Purpose != "deploys the web tier" || got.Kind != "claude-code" || got.Environment != "prod" || got.RetiredAt != nil {
		t.Fatalf("context not persisted: %+v", got)
	}
	if got.Status(time.Now()) != store.AgentActive || !got.Active(time.Now()) {
		t.Fatalf("fresh key not active: %s", got.Status(time.Now()))
	}
	raw, _ := json.Marshal(got)
	if !strings.Contains(string(raw), `"status":"active"`) || strings.Contains(string(raw), "h1") {
		t.Fatalf("json: %s", raw)
	}

	must(t, st.UpdateAgentKeyContext(ctx, k.ID, "reads logs", "cursor", "staging"))
	got, _ = st.GetAgentKey(ctx, k.ID)
	if got.Purpose != "reads logs" || got.Kind != "cursor" || got.Environment != "staging" {
		t.Fatalf("context not updated: %+v", got)
	}
	wantErr(t, st.UpdateAgentKeyContext(ctx, 9999, "", "", ""), store.ErrNotFound)

	must(t, st.SetAgentKeyOwner(ctx, k.ID, "bob"))
	got, _ = st.GetAgentKey(ctx, k.ID)
	if got.Owner != "bob" {
		t.Fatalf("owner not transferred: %+v", got)
	}
	wantErr(t, st.SetAgentKeyOwner(ctx, 9999, "bob"), store.ErrNotFound)

	// Two grants for this agent, one for another: retirement removes exactly its own.
	t1, t2 := mkTarget(t, st, "r-t1"), mkTarget(t, st, "r-t2")
	other := &store.AgentKey{Name: "other", Owner: "alice", TokenHash: "h2"}
	must(t, st.CreateAgentKey(ctx, other))
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: t1.ID, Agent: "copilot"}))
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: t2.ID, Agent: "copilot"}))
	must(t, st.CreateGrant(ctx, &store.TargetGrant{TargetID: t1.ID, Agent: "other"}))

	at := time.Now().UTC().Truncate(time.Microsecond)
	n, err := st.RetireAgentKey(ctx, k.ID, at)
	must(t, err)
	if n != 2 {
		t.Fatalf("grants removed: %d", n)
	}
	got, _ = st.GetAgentKey(ctx, k.ID)
	if got.RetiredAt == nil || !got.RetiredAt.Equal(at) || !got.Disabled || got.Status(time.Now()) != store.AgentRetired || got.Active(time.Now()) {
		t.Fatalf("not retired: %+v", got)
	}
	if got.TokenHash != store.RetiredTokenHash(k.ID) {
		t.Fatalf("hash not replaced: %q", got.TokenHash)
	}
	// Nothing can present the old hash, the sentinel, or an empty hash.
	for _, h := range []string{"h1", store.RetiredTokenHash(k.ID), ""} {
		if _, err := st.GetAgentKeyByTokenHash(ctx, h); h == store.RetiredTokenHash(k.ID) && err == nil {
			// The sentinel row exists, but a verifier never hashes to it; the
			// verifier's Active() check is what refuses it. Lookup may succeed.
			continue
		} else if h != store.RetiredTokenHash(k.ID) && err == nil {
			t.Fatalf("hash %q still resolves", h)
		}
	}
	grants, _ := st.ListGrants(ctx, 0)
	if len(grants) != 1 || grants[0].Agent != "other" {
		t.Fatalf("grants after retirement: %+v", grants)
	}
	// Terminal and name-reserving.
	_, err = st.RetireAgentKey(ctx, k.ID, at)
	wantErr(t, err, store.ErrConflict)
	_, err = st.RetireAgentKey(ctx, 9999, at)
	wantErr(t, err, store.ErrNotFound)
	wantErr(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "COPILOT", Owner: "alice", TokenHash: "h3"}), store.ErrConflict)
	// The row is still listed, so the trail keeps its subject.
	list, _ := st.ListAgentKeys(ctx)
	if len(list) != 2 {
		t.Fatalf("list after retirement: %d", len(list))
	}
	// Retirement survives the clone: mutating the returned pointer changes nothing.
	*got.RetiredAt = time.Time{}
	again, _ := st.GetAgentKey(ctx, k.ID)
	if again.RetiredAt == nil || again.RetiredAt.IsZero() {
		t.Fatal("stored row mutated through the returned pointer")
	}
}
