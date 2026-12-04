package agentid

import (
	"context"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

func TestStaticVerifier(t *testing.T) {
	st := memstore.New()
	ctx := context.Background()
	exp := time.Now().Add(time.Hour)
	k := &store.AgentKey{Name: "bot", Owner: "alice", TokenHash: auth.TokenHash("k1"), ExpiresAt: &exp}
	if err := st.CreateAgentKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	v := NewStaticVerifier(st)
	id, err := v.Verify(ctx, " k1 ")
	if err != nil || id.AgentName != "bot" || id.OnBehalfOf != "alice" || id.KeyID != k.ID || id.ExpiresAt.IsZero() {
		t.Fatalf("verify: %+v %v", id, err)
	}
	if id.Principal().Role != auth.RoleAgent || id.Subject() != "agent-key:1" {
		t.Fatalf("principal/subject: %v %s", id.Principal(), id.Subject())
	}
	got, _ := st.GetAgentKey(ctx, k.ID)
	if got.LastUsedAt == nil {
		t.Fatal("last_used_at not stamped")
	}
	first := *got.LastUsedAt
	v.now = func() time.Time { return first.Add(10 * time.Second) }
	_, _ = v.Verify(ctx, "k1")
	if again, _ := st.GetAgentKey(ctx, k.ID); !again.LastUsedAt.Equal(first) {
		t.Fatal("last_used_at rewritten within a minute")
	}
	v.now = func() time.Time { return first.Add(2 * time.Minute) }
	_, _ = v.Verify(ctx, "k1")
	if again, _ := st.GetAgentKey(ctx, k.ID); again.LastUsedAt.Equal(first) {
		t.Fatal("last_used_at not refreshed after a minute")
	}
	v.now = time.Now
	for _, bad := range []string{"", "k2"} {
		if _, err := v.Verify(ctx, bad); err != ErrUnauthenticated {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	_ = st.SetAgentKeyDisabled(ctx, k.ID, true)
	if _, err := v.Verify(ctx, "k1"); err != ErrUnauthenticated {
		t.Fatal("disabled key accepted")
	}
	_ = st.SetAgentKeyDisabled(ctx, k.ID, false)
	v.now = func() time.Time { return exp.Add(time.Second) }
	if _, err := v.Verify(ctx, "k1"); err != ErrUnauthenticated {
		t.Fatal("expired key accepted")
	}
}
