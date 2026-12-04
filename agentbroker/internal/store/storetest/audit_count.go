package storetest

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testAuditCount proves CountAuditActions (Phase 24): attributed by actor,
// filtered by the action set and by time, zero for nothing, never an error for
// an unknown actor or an empty set.
func testAuditCount(t *testing.T, st store.Store) {
	ctx := context.Background()
	for _, e := range []struct{ actor, action string }{
		{"bot", "command.blocked"}, {"bot", "command.blocked"}, {"bot", "agent.rate_limited"},
		{"other", "command.blocked"}, {"bot", "agent.create"},
	} {
		must(t, st.AppendAudit(ctx, &store.AuditEvent{Actor: e.actor, Action: e.action, Detail: "d"}))
	}
	past := time.Now().Add(-time.Hour)
	n, err := st.CountAuditActions(ctx, "bot", []string{"command.blocked", "agent.rate_limited"}, past)
	must(t, err)
	if n != 3 {
		t.Fatalf("bot blocked+rate: want 3, got %d", n)
	}
	if n, _ = st.CountAuditActions(ctx, "bot", []string{"command.blocked"}, past); n != 2 {
		t.Fatalf("bot blocked: want 2, got %d", n)
	}
	if n, _ = st.CountAuditActions(ctx, "other", []string{"command.blocked"}, past); n != 1 {
		t.Fatalf("other blocked: want 1, got %d", n)
	}
	if n, _ = st.CountAuditActions(ctx, "nobody", []string{"command.blocked"}, past); n != 0 {
		t.Fatalf("unknown actor: want 0, got %d", n)
	}
	if n, _ = st.CountAuditActions(ctx, "bot", nil, past); n != 0 {
		t.Fatalf("empty action set: want 0, got %d", n)
	}
	// The window is inclusive of since and excludes everything before it.
	if n, _ = st.CountAuditActions(ctx, "bot", []string{"command.blocked"}, time.Now().Add(time.Hour)); n != 0 {
		t.Fatalf("future since: want 0, got %d", n)
	}
}
