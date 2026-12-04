package broker

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// TestRefusedCallsKeepTheirArguments (gap G52): a chain row's args_sha256 must
// point at arguments a reviewer can fetch, and most of all for a call that was
// refused. The arguments are stored before the delegated-subset, schema and
// bounds gates; only a malformed tool name, a kill-switch stop and arguments
// over the cap are chained with a digest and nothing behind it.
func TestRefusedCallsKeepTheirArguments(t *testing.T) {
	ctx := context.Background()
	child := &agentid.Identity{AgentName: "bot", OnBehalfOf: "alice", KeyID: 1, Kind: agentid.KindDelegated,
		Delegation: 7, Delegator: "orch", ActorChain: []string{"orch", "bot"}, Tools: []string{"other"}}

	for _, c := range []struct {
		name     string
		id       *agentid.Identity
		call     Call
		stopped  bool
		status   Status
		reason   string
		resolves bool
	}{
		{"an undeclared argument", bot, Call{Tool: "echo", Args: Args{"target": "web", "extra": "x"}}, false, StatusFailed, "not declared", true},
		{"a mistyped argument", bot, Call{Tool: "echo", Args: Args{"target": 7}}, false, StatusFailed, "must be a string", true},
		{"a tool outside a delegated subset", child, Call{Tool: "echo", Args: Args{"target": "web"}}, false, StatusDenied, ReasonNotDelegated, true},
		{"a policy denial", bot, Call{Tool: "echo", Args: Args{"target": "elsewhere"}}, false, StatusDenied, "no matching policy rule", true},

		{"a malformed tool name", bot, Call{Tool: "no such tool!", Args: Args{"target": "web"}}, false, StatusFailed, "tool name must match", false},
		{"a kill-switch stop", bot, Call{Tool: "echo", Args: Args{"target": "web"}}, true, StatusDenied, KillSwitchReason, false},
		{"arguments over the cap", bot, Call{Tool: "echo", Args: Args{"target": strings.Repeat("x", 400)}}, false, StatusFailed, "exceed", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			st := memstore.New()
			b, tool := newBroker(t, basePolicy, st) // argument cap: 256 bytes
			b.WithArgsStore(st)
			if c.stopped {
				b.WithKillSwitch(func(context.Context) (bool, string) { return true, "" })
			}
			out := b.ProcessCall(ctx, c.id, c.call)
			if out.Status != c.status || !strings.Contains(out.Reason, c.reason) || tool.ran != 0 {
				t.Fatalf("outcome %+v (ran %d)", out, tool.ran)
			}
			evs, _ := st.ListChain(ctx, 0)
			if len(evs) != 1 {
				t.Fatalf("want one chain row, got %d", len(evs))
			}
			hash := ParseFields(evs[0].Detail)["args_sha256"]
			if len(hash) != 64 {
				t.Fatalf("row carries no digest: %s", evs[0].Detail)
			}
			_, err := st.GetCallArgs(ctx, hash)
			if c.resolves && err != nil {
				t.Fatalf("the refused call's arguments must be stored: %v", err)
			}
			if !c.resolves && !errors.Is(err, store.ErrNotFound) {
				t.Fatalf("this refusal stores nothing by design, got err=%v", err)
			}
		})
	}
}
