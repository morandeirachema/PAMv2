package broker

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/store/memstore"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/vault"
)

type leakyTool struct {
	*echoTool
	ctx context.Context
}

func (t *leakyTool) Name() string { return "leaky" }
func (t *leakyTool) Execute(ctx context.Context, _ *auth.Principal, _ Args) (Result, error) {
	t.ctx = ctx
	MarkOpened(ctx, "s3cret-value-xyz")
	MarkOpened(ctx, "short")
	return Result{Data: map[string]any{"out": "token s3cret-value-xyz here", "list": []any{"AKIAIOSFODNN7EXAMPLE"}, "n": 7}}, nil
}

const leakyPolicy = `
rules:
  - id: leaky
    tool: leaky
    effect: allow
  - id: echo
    tool: echo
    effect: allow
`

// The values a tool marks as opened are scrubbed from its result and forgotten
// before ProcessCall returns; the count reaches the outcome, the chain and the
// hook (Phase 21).
func TestOpenedSecretsScrubbedAndForgotten(t *testing.T) {
	ms := memstore.New()
	b, _ := newBroker(t, leakyPolicy, ms)
	lt := &leakyTool{echoTool: &echoTool{}}
	b.Registry().Register(lt)
	var hooked []any
	b.WithOnRedacted(func(_ context.Context, agent, tool, _ string, n int) { hooked = append(hooked, agent, tool, n) })
	out := b.ProcessCall(context.Background(), bot, Call{Tool: "leaky", Args: Args{"target": "web"}})
	if out.Status != StatusExecuted || out.Redactions != 2 || out.Result["out"] != "token [REDACTED:credential] here" || out.Result["list"].([]any)[0] != "[REDACTED:aws_access_key]" || out.Result["n"] != 7 {
		t.Fatalf("%+v", out)
	}
	if o := vault.OpenedFrom(lt.ctx); o == nil || len(o.Take()) != 0 {
		t.Fatal("opened values kept after the call")
	}
	if len(hooked) != 3 || hooked[0] != "bot" || hooked[1] != "leaky" || hooked[2] != 2 {
		t.Fatalf("%v", hooked)
	}
	evs, _ := ms.ListChain(context.Background(), 0)
	last := evs[len(evs)-1]
	if last.Action != ActionToolCallExecuted || !strings.Contains(last.Detail, " redactions:2") || strings.Contains(last.Detail, "s3cret-value-xyz") {
		t.Fatalf("%+v", last)
	}
	if cached, ok := b.Lookup(out.CallID); !ok || cached.Redactions != 2 || cached.Result != nil {
		t.Fatalf("%+v %v", cached, ok)
	}
	// A clean result says zero, and MarkOpened outside an execution is a no-op.
	MarkOpened(context.Background(), "whatever")
	out = b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	evs, _ = ms.ListChain(context.Background(), 0)
	if out.Status != StatusExecuted || out.Redactions != 0 || !strings.Contains(evs[len(evs)-1].Detail, " redactions:0") {
		t.Fatalf("%+v %s", out, evs[len(evs)-1].Detail)
	}
}
