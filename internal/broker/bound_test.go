package broker

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamvmcp/internal/store/memstore"
)

// A tool name outside the MCP shape is refused before any work and never
// retained at the caller's length (gap G32); a well-formed unknown name is
// still a policy denial, not a validation failure (invariant 6).
func TestToolNameShapeRefused(t *testing.T) {
	ms := memstore.New()
	b, tool := newBroker(t, basePolicy, ms)
	ctx := context.Background()
	out := b.ProcessCall(ctx, bot, Call{Tool: strings.Repeat("t", 100*1024), Args: Args{}})
	if out.Status != StatusFailed || tool.ran != 0 || len([]rune(out.Tool)) != 64 || !strings.Contains(out.Reason, "tool name must match") {
		t.Fatalf("%s %q tool=%d", out.Status, out.Reason, len(out.Tool))
	}
	if cached, ok := b.Lookup(out.CallID); !ok || len(cached.Tool) != 64 {
		t.Fatalf("cache holds %d bytes", len(cached.Tool))
	}
	evs, _ := ms.ListChain(ctx, 0)
	if last := evs[len(evs)-1]; last.Action != ActionToolCallFailed || len(last.Detail) > 1024 {
		t.Fatalf("%+v", last)
	}
	for _, bad := range []string{"", "a b", "x/y", "ünïcode"} {
		if out := b.ProcessCall(ctx, bot, Call{Tool: bad, Args: Args{}}); out.Status != StatusFailed {
			t.Fatalf("%q: %s", bad, out.Status)
		}
	}
	if out := b.ProcessCall(ctx, bot, Call{Tool: "no-such-tool", Args: Args{}}); out.Status != StatusDenied {
		t.Fatalf("unknown well-formed tool: %+v", out)
	}
}
