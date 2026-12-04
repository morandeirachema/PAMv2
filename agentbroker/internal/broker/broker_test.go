package broker

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

type echoTool struct {
	ran  int
	fail bool
}

func (t *echoTool) Name() string        { return "echo" }
func (t *echoTool) Description() string { return "echoes" }
func (t *echoTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "n": "int?", "loud": "bool?"}
}
func (t *echoTool) Capability() auth.Capability { return auth.CapCallTool }
func (t *echoTool) Execute(_ context.Context, _ *auth.Principal, a Args) (Result, error) {
	t.ran++
	if t.fail {
		return Result{}, errors.New("boom")
	}
	return Result{Data: map[string]any{"target": a["target"], "output": strings.Repeat("x", 200)}}, nil
}

type adminTool struct{ *echoTool }

func (adminTool) Name() string                { return "admin_only" }
func (adminTool) Capability() auth.Capability { return auth.CapManageUsers }

// failingChain refuses every append.
type failingChain struct{ *memstore.Memstore }

func (failingChain) AppendChainLinked(context.Context, func(*store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	return store.ChainEvent{}, errors.New("db down")
}

func newBroker(t *testing.T, yaml string, cs store.ChainStore) (*Broker, *echoTool) {
	t.Helper()
	eng, err := policy.Load(strings.NewReader(yaml))
	if err != nil {
		t.Fatal(err)
	}
	kt, _ := auditchain.GenerateKeyText()
	key, _ := auditchain.ParseKeyText(kt)
	st, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(st)
	ch, err := auditchain.New(key, sk, cs)
	if err != nil {
		t.Fatal(err)
	}
	reg := NewRegistry()
	tool := &echoTool{}
	reg.Register(tool)
	reg.Register(adminTool{&echoTool{}})
	return New(eng, reg, ch).WithArgCap(256).WithResultCap(120), tool
}

const basePolicy = `
rules:
  - id: allow-echo
    tool: echo
    agents: [bot]
    when: { args.target: { in: [web] } }
    effect: allow
    scope: "echo:{target}"
  - id: admin-tool
    tool: admin_only
    effect: allow
  - id: approve-db
    tool: echo
    when: { args.target: db }
    effect: require_approval
    approvers: [sre]
`

var bot = &agentid.Identity{AgentName: "bot", OnBehalfOf: "alice", KeyID: 1}

func TestLoop(t *testing.T) {
	ms := memstore.New()
	b, tool := newBroker(t, basePolicy, ms)
	ctx := context.Background()

	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}, SessionID: "run-1", Client: "claude-code/2"})
	if out.Status != StatusExecuted || out.RuleID != "allow-echo" || out.Scope != "echo:web" || tool.ran != 1 {
		t.Fatalf("%+v", out)
	}
	if out.Result["truncated"] != true || len(out.Result["output"].(string)) >= 200 {
		t.Fatalf("result not capped: %v", out.Result)
	}
	// Chain: requested BEFORE executed, both present, with run fields.
	evs, _ := ms.ListChain(ctx, 0)
	if len(evs) != 2 || evs[0].Action != ActionToolCallRequested || evs[1].Action != ActionToolCallExecuted {
		t.Fatalf("chain: %+v", evs)
	}
	if evs[1].SessionID != "run-1" || evs[1].Client != "claude-code/2" {
		t.Fatalf("run columns not stamped: %+v", evs[1])
	}
	// Full digests (gap G1): a 64-hex args digest on every row that resolves
	// through the args store to the complete arguments, and a 64-hex result digest.
	b.WithArgsStore(ms)
	out = b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web", "n": float64(2)}})
	evs, _ = ms.ListChain(ctx, 0)
	last := evs[len(evs)-1]
	argsHash := strings.SplitN(strings.SplitN(last.Detail, "args_sha256:", 2)[1], " ", 2)[0]
	resHash := strings.SplitN(strings.SplitN(last.Detail, "result_sha256:", 2)[1], " ", 2)[0]
	if len(argsHash) != 64 || len(resHash) != 64 {
		t.Fatalf("digests not full length: %s", last.Detail)
	}
	full, err := ms.GetCallArgs(ctx, argsHash)
	if err != nil || !strings.Contains(string(full), `"n":2`) || !strings.Contains(string(full), `"target":"web"`) {
		t.Fatalf("full args not stored under the chained digest: %s %v", full, err)
	}
	evs, _ = ms.ListChain(ctx, 0)
	if !strings.Contains(evs[1].Detail, `session:"run-1"`) || !strings.Contains(evs[1].Detail, "result_sha256:") || evs[1].OnBehalfOf != "alice" || evs[1].Scope != "echo:web" {
		t.Fatalf("detail: %s", evs[1].Detail)
	}

	// Denied: other agent; unknown tool; and nothing ran.
	if out := b.ProcessCall(ctx, &agentid.Identity{AgentName: "other"}, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusDenied {
		t.Fatalf("%+v", out)
	}
	if out := b.ProcessCall(ctx, bot, Call{Tool: "ghost"}); out.Status != StatusDenied {
		t.Fatalf("unknown tool must be a denial: %+v", out)
	}
	// Capability backstop: policy allows, the agent role does not hold it.
	if out := b.ProcessCall(ctx, bot, Call{Tool: "admin_only", Args: Args{"target": "web"}}); out.Status != StatusDenied || !strings.Contains(out.Reason, "capability") {
		t.Fatalf("%+v", out)
	}
	// Schema: undeclared, missing, mistyped, empty.
	for _, args := range []Args{{"target": "web", "bogus": 1}, {}, {"target": 5}, {"target": ""}, {"target": "web", "n": 1.5}, {"target": "web", "loud": "yes"}} {
		if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: args}); out.Status != StatusFailed {
			t.Fatalf("args %v: %+v", args, out)
		}
	}
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web", "n": float64(3), "loud": true}}); out.Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
	// Arg cap.
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": strings.Repeat("a", 300)}}); out.Status != StatusFailed || !strings.Contains(out.Reason, "limit") {
		t.Fatalf("%+v", out)
	}
	// Pending (approvals wired through the same store).
	b.WithApproval(ms, testSealer(t), time.Hour)
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}}); out.Status != StatusPendingApproval || out.ApprovalID == "" || out.ResumeToken == "" {
		t.Fatalf("%+v", out)
	}
	if tool.ran != 3 {
		t.Fatalf("tool ran %d times", tool.ran)
	}
	// Tool failure is a failed outcome, chained.
	tool.fail = true
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusFailed || out.Reason != "boom" {
		t.Fatalf("%+v", out)
	}
	res, _ := b.chain.Verify(ctx, 0)
	if !res.OK {
		t.Fatalf("chain broken: %+v", res)
	}
	if o, ok := b.Lookup(out.CallID); !ok || o.CallID != out.CallID {
		t.Fatal("lookup")
	}
}

func TestUnrecordedVerdictIsReportedAsSuch(t *testing.T) {
	ms := memstore.New()
	fc := &flakyChain{Memstore: ms}
	b, tool := newBroker(t, basePolicy, fc)
	ctx := context.Background()
	fc.fail = true
	// A denial that cannot be chained is not handed out as a denial.
	out := b.ProcessCall(ctx, &agentid.Identity{AgentName: "other"}, Call{Tool: "echo", Args: Args{"target": "web"}})
	if out.Status != StatusFailed || !strings.Contains(out.Reason, "not recorded") || tool.ran != 0 {
		t.Fatalf("%+v", out)
	}
	fc.fail = false
	if out := b.ProcessCall(ctx, &agentid.Identity{AgentName: "other"}, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusDenied {
		t.Fatalf("%+v", out)
	}
}

func TestChainDownRefusesExecution(t *testing.T) {
	b, tool := newBroker(t, basePolicy, failingChain{memstore.New()})
	out := b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	if out.Status != StatusFailed || tool.ran != 0 || !strings.Contains(out.Reason, "audit") {
		t.Fatalf("executed without an audit chain: %+v ran=%d", out, tool.ran)
	}
}

func TestToolsFor(t *testing.T) {
	b, _ := newBroker(t, basePolicy, memstore.New())
	names := func(ts []Tool) []string {
		var out []string
		for _, t := range ts {
			out = append(out, t.Name())
		}
		return out
	}
	if got := names(b.ToolsFor(bot)); len(got) != 2 {
		t.Fatalf("bot sees %v", got)
	}
	// "other" cannot match allow-echo (agents) but can match approve-db and admin-tool.
	if got := names(b.ToolsFor(&agentid.Identity{AgentName: "other"})); len(got) != 2 {
		t.Fatalf("other sees %v", got)
	}
}

// namedTool is an echo under another name.
type namedTool struct {
	*echoTool
	name string
}

func (n namedTool) Name() string { return n.name }

// TestRegistryRefusesReservedNames (Phase 45): nothing is registered under a
// name the front door answers itself, so no tool can be listed there and
// never called, under a policy that would allow anything.
func TestRegistryRefusesReservedNames(t *testing.T) {
	b, _ := newBroker(t, "rules:\n  - id: anything\n    effect: allow\n", memstore.New())
	before := len(b.Registry().List())
	for _, name := range []string{policy.ToolCollectResult, policy.ToolWithdrawCall} {
		b.Registry().Register(namedTool{&echoTool{}, name})
		if _, ok := b.Registry().Get(name); ok {
			t.Errorf("%s was registered", name)
		}
	}
	b.Registry().Register(namedTool{&echoTool{}, "billing__collect_result"}) // an upstream's own tool of that name is its own
	if got := len(b.Registry().List()); got != before+1 {
		t.Fatalf("registry holds %d tools, want %d", got, before+1)
	}
	for _, tl := range b.ToolsFor(bot) {
		if policy.ReservedTool(tl.Name()) {
			t.Errorf("ToolsFor lists %s", tl.Name())
		}
	}
}

// stoppedTool refuses as a tool does when an operator's stop is in its way.
type stoppedTool struct{ *echoTool }

func (stoppedTool) Name() string { return "echo" }
func (stoppedTool) Execute(context.Context, *auth.Principal, Args) (Result, error) {
	return Result{}, fmt.Errorf("resolving: %w", Stopped(errors.New("agent not authorized for target"), "target web is disabled: incident 46"))
}

// TestStoppedIsNotTheAgentsFailure (Phase 46): a tool error that wraps
// Stopped, at any depth, is told to the agent word for word and recorded as
// `stopped` with the stop's reason; the outcome says it is an operator's
// stop; and a plain error stays the failure it is.
func TestStoppedIsNotTheAgentsFailure(t *testing.T) {
	st := memstore.New()
	b, _ := newBroker(t, basePolicy, st)
	ok := b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	if ok.Status != StatusExecuted || IsOperatorStop(ok) || ActionOf(ok) != ActionToolCallExecuted {
		t.Fatalf("an executed call: %+v", ok)
	}
	b.Registry().Register(stoppedTool{&echoTool{}})
	out := b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	if out.Status != StatusFailed || out.Reason != "resolving: agent not authorized for target" {
		t.Fatalf("the agent is told: %+v", out)
	}
	if !IsOperatorStop(out) || IsKillSwitchRefusal(out) || ActionOf(out) != ActionToolCallStopped || RecordReason(out) != "target web is disabled: incident 46" {
		t.Fatalf("the outcome: stop=%v action=%s record=%q", IsOperatorStop(out), ActionOf(out), RecordReason(out))
	}
	evs, _ := st.ListChain(context.Background(), 0)
	last := evs[len(evs)-1]
	if last.Action != ActionToolCallStopped || !strings.Contains(last.Detail, `reason:"target web is disabled: incident 46"`) || strings.Contains(last.Detail, "not authorized") {
		t.Fatalf("the row: %+v", last)
	}
	if evs[len(evs)-2].Action != ActionToolCallRequested {
		t.Fatalf("the row before it: %+v", evs[len(evs)-2])
	}
	// What the agent reads carries nothing of the stop.
	raw, _ := json.Marshal(out)
	if strings.Contains(string(raw), "disabled") || strings.Contains(string(raw), "incident") {
		t.Fatalf("the outcome as sent: %s", raw)
	}
	// A plain failure is the agent's own.
	plain := Outcome{Status: StatusFailed, Reason: "x"}
	if IsOperatorStop(plain) || ActionOf(plain) != ActionToolCallFailed || RecordReason(plain) != "x" {
		t.Fatalf("a plain failure: %+v", plain)
	}
}

func TestFieldEscapes(t *testing.T) {
	if f := Field("a b:c \"q\" \n", 100); strings.Contains(f, "\n") || !strings.HasPrefix(f, `"`) {
		t.Fatal(f)
	}
	if f := Field(strings.Repeat("x", 10), 3); f != `"xxx…"` {
		t.Fatal(f)
	}
	if s := JSONSchema(&echoTool{}); s["required"].([]string)[0] != "target" {
		t.Fatal(s)
	}
}

type rawTool struct{ *echoTool }

func (rawTool) Name() string { return "up__query" }
func (rawTool) RawSchema() map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			"sql":   map[string]any{"type": "string"},
			"limit": map[string]any{"type": "integer"},
			"mode":  map[string]any{"type": "string", "enum": []any{"ro", "rw"}},
			"opts":  map[string]any{"type": "object", "properties": map[string]any{"dry": map[string]any{"type": "boolean"}}},
			"any":   map[string]any{},
		},
		"required": []any{"sql"},
	}
}

func TestRawSchemaValidation(t *testing.T) {
	tl := rawTool{&echoTool{}}
	good := []Args{{"sql": "select 1"}, {"sql": "x", "limit": float64(5), "mode": "ro"}, {"sql": "x", "opts": map[string]any{"dry": true}}, {"sql": "x", "any": []any{1}}}
	for _, a := range good {
		if err := ValidateArgs(tl, a); err != nil {
			t.Errorf("%v: %v", a, err)
		}
	}
	bad := []Args{{}, {"sql": ""}, {"sql": 1}, {"sql": "x", "limit": 1.5}, {"sql": "x", "mode": "yolo"}, {"sql": "x", "bogus": 1}, {"sql": "x", "opts": map[string]any{"dry": "yes"}}, {"sql": "x", "opts": map[string]any{"nope": 1}}}
	for _, a := range bad {
		if err := ValidateArgs(tl, a); err == nil {
			t.Errorf("%v accepted", a)
		}
	}
	if s := JSONSchema(tl); s["required"].([]any)[0] != "sql" {
		t.Fatal("raw schema not advertised verbatim")
	}
	// additionalProperties: true opens the door explicitly.
	open := map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}}, "additionalProperties": true}
	if err := validateRaw("t", open, Args{"a": "x", "b": 1}); err != nil {
		t.Fatal(err)
	}
	// additionalProperties as a sub-schema validates the undeclared keys (G20).
	typed := map[string]any{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "string"}}, "additionalProperties": map[string]any{"type": "integer"}}
	if err := validateRaw("t", typed, Args{"a": "x", "b": float64(2)}); err != nil {
		t.Fatal(err)
	}
	if err := validateRaw("t", typed, Args{"a": "x", "b": "two"}); err == nil {
		t.Fatal("undeclared key not validated against additionalProperties")
	}
	// items, bounds.
	arr := map[string]any{"type": "object", "properties": map[string]any{
		"ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer", "minimum": float64(1)}, "maxItems": float64(2)},
		"n":   map[string]any{"type": "integer", "maximum": float64(10)},
		"s":   map[string]any{"type": "string", "maxLength": float64(3)},
	}}
	if err := validateRaw("t", arr, Args{"ids": []any{float64(1), float64(2)}, "n": float64(10), "s": "abc"}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []Args{{"ids": []any{"x"}}, {"ids": []any{float64(0)}}, {"ids": []any{float64(1), float64(2), float64(3)}}, {"n": float64(11)}, {"s": "abcd"}} {
		if err := validateRaw("t", arr, bad); err == nil {
			t.Fatalf("%v accepted", bad)
		}
	}
	// Unsupported keywords are named, at any depth.
	for _, sch := range []map[string]any{
		{"type": "object", "oneOf": []any{}},
		{"type": "object", "properties": map[string]any{"a": map[string]any{"$ref": "#/x"}}},
		{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "array", "items": map[string]any{"anyOf": []any{}}}}},
		{"type": "object", "properties": map[string]any{"a": map[string]any{"type": "array", "items": []any{map[string]any{"type": "string"}}}}}, // tuple form (G37)
	} {
		if UnsupportedSchema(sch) == "" {
			t.Fatalf("%v not flagged", sch)
		}
	}
	if UnsupportedSchema(arr) != "" {
		t.Fatal("supported schema flagged")
	}
}

func TestCapDropsArrays(t *testing.T) {
	rows := make([][]any, 0, 100)
	for i := 0; i < 100; i++ {
		rows = append(rows, []any{i, strings.Repeat("x", 50)})
	}
	res, cut := capResult(Result{Data: map[string]any{"target": "db", "row_count": 100, "rows": rows}}, 200)
	if !cut || res.Data["truncated"] != true || res.Data["rows"] != nil || res.Data["row_count"] != 100 || res.Data["dropped"].([]string)[0] != "rows" {
		t.Fatalf("%+v", res.Data)
	}
	if raw, _ := json.Marshal(res.Data); len(raw) > 200 {
		t.Fatalf("still over the cap: %d", len(raw))
	}
}

func TestExecutionSurvivesCancel(t *testing.T) {
	ms := memstore.New()
	b, tool := newBroker(t, basePolicy, ms)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}})
	if out.Status != StatusExecuted || tool.ran != 1 {
		t.Fatalf("a cancelled requester must not turn the execution into a failure: %+v", out)
	}
	// Results are not cached.
	if o, ok := b.Lookup(out.CallID); !ok || o.Result != nil {
		t.Fatal("result retained in the cache")
	}
}

func TestSetEngine(t *testing.T) {
	ms := memstore.New()
	b, tool := newBroker(t, basePolicy, ms)
	ctx := context.Background()
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
	deny, _ := policy.Load(strings.NewReader("rules:\n  - id: lockdown\n    effect: deny\n"))
	b.SetEngine(deny)
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusDenied || out.RuleID != "lockdown" || tool.ran != 1 {
		t.Fatalf("new policy not in force: %+v", out)
	}
	if len(b.ToolsFor(bot)) != 0 {
		t.Fatal("listing still uses the old policy")
	}
}
