package broker

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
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

// A require_approval call whose pending row cannot be chained is un-parked and
// refused; no token is handed out (gap G35).
func TestPendingRowFailsClosed(t *testing.T) {
	ms := memstore.New()
	b, tool := newBroker(t, approvalPolicy, failingChain{ms})
	b.WithApproval(ms, testSealer(t), time.Hour)
	ctx := context.Background()
	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if out.Status != StatusFailed || out.ResumeToken != "" || out.ApprovalID != "" || tool.ran != 0 || !strings.Contains(out.Reason, "audit log unavailable") {
		t.Fatalf("%+v", out)
	}
	if n, _ := ms.CountParkedCalls(ctx, "", time.Now()); n != 0 {
		t.Fatalf("%d parked rows left behind", n)
	}
	if q, _ := b.PendingApprovals(ctx); len(q) != 0 {
		t.Fatal("queue not empty")
	}
	if cached, ok := b.Lookup(out.CallID); !ok || cached.Status != StatusFailed {
		t.Fatalf("%+v %v", cached, ok)
	}
}

// TestArgsSummaryBounded (gap G51): a chain row summarises at most
// maxSummaryPairs arguments, so the row of a call refused for oversized
// arguments no longer grows with what it refused.
func TestArgsSummaryBounded(t *testing.T) {
	few := Args{"b": "x", "a": 1}
	if got := argsSummary(few); got != `{"a"="1","b"="\"x\""}` {
		t.Fatalf("a small summary changed: %s", got)
	}
	many := Args{}
	for i := 0; i < maxSummaryPairs+8; i++ {
		many[fmt.Sprintf("k%03d", i)] = i
	}
	got := argsSummary(many)
	if !strings.HasPrefix(got, `{"k000"="0","k001"="1",`) || !strings.HasSuffix(got, `,"k031"="31",…+8}`) {
		t.Fatalf("summary of %d arguments: %s", len(many), got)
	}

	// The whole path: 100,000 arguments against a 16 KiB cap.
	st := memstore.New()
	b, _ := newBroker(t, basePolicy, st)
	b.WithArgCap(16 * 1024)
	huge := Args{}
	for i := 0; i < 100000; i++ {
		huge[fmt.Sprintf("k%d", i)] = 1
	}
	out := b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: huge})
	if out.Status != StatusFailed || !strings.Contains(out.Reason, "exceed") {
		t.Fatalf("%+v", out)
	}
	evs, _ := st.ListChain(context.Background(), 0)
	row := evs[len(evs)-1]
	if len(row.Detail) > 4096 {
		t.Fatalf("the refusal row is %d bytes for a 16 KiB cap", len(row.Detail))
	}
	// The summary stays one field: what follows it still parses.
	f := ParseFields(row.Detail)
	if !strings.HasSuffix(f["args"], fmt.Sprintf("…+%d}", 100000-maxSummaryPairs)) || len(f["args_sha256"]) != 64 || !strings.Contains(f["reason"], "exceed") {
		t.Fatalf("row does not parse past the summary: %v", f)
	}
}
