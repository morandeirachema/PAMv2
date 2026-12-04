package broker

import (
	"context"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// callIDTool records the call id its execution context carries.
type callIDTool struct{ seen []string }

func (t *callIDTool) Name() string                   { return "echo" }
func (t *callIDTool) Description() string            { return "records its call id" }
func (t *callIDTool) InputSchema() map[string]string { return map[string]string{"target": "string"} }
func (t *callIDTool) Capability() auth.Capability    { return auth.CapCallTool }
func (t *callIDTool) Execute(ctx context.Context, _ *auth.Principal, _ Args) (Result, error) {
	t.seen = append(t.seen, CallIDOf(ctx))
	return Result{Data: map[string]any{"ok": true}}, nil
}

// TestCallIDOf: a tool sees the id of the call it executes, on a direct allow
// and at decision time alike, so what it names after the call (an ephemeral
// database role, Phase 35) joins the chain row by that id. Outside an
// execution there is none.
func TestCallIDOf(t *testing.T) {
	if CallIDOf(context.Background()) != "" {
		t.Fatal("a call id outside an execution")
	}
	ctx := context.Background()
	tool := &callIDTool{}
	allow, _ := newBroker(t, basePolicy, memstore.New())
	allow.registry.Register(tool)
	direct := allow.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	if direct.Status != StatusExecuted || len(tool.seen) != 1 || tool.seen[0] != direct.CallID {
		t.Fatalf("direct: %+v %v", direct, tool.seen)
	}
	b, _, _ := newApprovalBroker(t)
	b.registry.Register(tool)
	parked := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if parked.Status != StatusPendingApproval {
		t.Fatalf("%+v", parked)
	}
	decided, err := b.Decide(ctx, parked.CallID, bob, true, "")
	if err != nil || decided.Status != StatusExecuted || len(tool.seen) != 2 || tool.seen[1] != parked.CallID {
		t.Fatalf("decided: %+v %v %v", decided, err, tool.seen)
	}
}
