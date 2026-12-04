package broker

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// TestKillSwitchGate: while the switch is engaged a call is denied before
// policy (the tool never runs, the denial is chained with the reason), and
// like every verdict it is fail-closed when the chain is down; released, the
// same call executes.
func TestKillSwitchGate(t *testing.T) {
	ms := memstore.New()
	b, tool := newBroker(t, basePolicy, ms)
	engaged, why := true, "incident 42"
	b.WithKillSwitch(func(context.Context) (bool, string) { return engaged, why })
	ctx := context.Background()

	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	if out.Status != StatusDenied || out.Reason != "kill switch engaged: incident 42" || tool.ran != 0 {
		t.Fatalf("%+v ran=%d", out, tool.ran)
	}
	evs, _ := ms.ListChain(ctx, 10)
	if len(evs) != 1 || evs[0].Action != ActionToolCallStopped {
		t.Fatalf("chain: %+v", evs)
	}
	why = ""
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Reason != KillSwitchReason {
		t.Fatalf("bare reason: %+v", out)
	}
	engaged = false
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusExecuted || tool.ran != 1 {
		t.Fatalf("released: %+v", out)
	}

	// Fail-closed: an engaged switch whose denial cannot be chained is not
	// handed out as "denied" either.
	fb, ftool := newBroker(t, basePolicy, failingChain{memstore.New()})
	fb.WithKillSwitch(func(context.Context) (bool, string) { return true, "x" })
	if out := fb.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusFailed || out.Reason != "audit log unavailable; verdict not recorded" || ftool.ran != 0 {
		t.Fatalf("chain down: %+v", out)
	}
}
