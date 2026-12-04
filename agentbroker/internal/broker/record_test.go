package broker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// sensitiveTool returns a result it marks Sensitive.
type sensitiveTool struct{ *echoTool }

func (sensitiveTool) Name() string { return "sensitive" }
func (sensitiveTool) Execute(context.Context, *auth.Principal, Args) (Result, error) {
	return Result{Data: map[string]any{"bearer": "a deliberately handed-out value"}, Sensitive: true}, nil
}

const recordPolicy = `
rules:
  - id: leaky
    tool: leaky
    effect: allow
  - id: echo
    tool: echo
    when: { args.target: web }
    effect: allow
  - id: sensitive
    tool: sensitive
    effect: allow
`

// The recording hook (Phase 32) receives what the agent receives — redacted
// and capped — as the exact bytes the executed chain row digests; a denied or
// failed call and a result the tool marked Sensitive never reach it.
func TestOnExecutedSeesWhatTheAgentSees(t *testing.T) {
	ms := memstore.New()
	b, echo := newBroker(t, recordPolicy, ms)
	b.Registry().Register(&leakyTool{echoTool: &echoTool{}})
	b.Registry().Register(sensitiveTool{&echoTool{}})
	var got []Executed
	b.WithOnExecuted(func(_ context.Context, e Executed) { got = append(got, e) })
	ctx := context.Background()

	// Redacted: the hook never sees the opened value.
	out := b.ProcessCall(ctx, bot, Call{SessionID: "run-1", Tool: "leaky", Args: Args{"target": "web"}})
	if out.Status != StatusExecuted || len(got) != 1 {
		t.Fatalf("%+v %d", out, len(got))
	}
	e := got[0]
	if e.CallID != out.CallID || e.SessionID != "run-1" || e.Agent != "bot" || e.Tool != "leaky" || strings.Contains(string(e.Result), "s3cret-value-xyz") {
		t.Fatalf("%+v %s", e, e.Result)
	}
	var back map[string]any
	if err := json.Unmarshal(e.Result, &back); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(out.Result)
	if string(want) != string(e.Result) {
		t.Fatalf("hook bytes differ from the agent's result:\n%s\n%s", e.Result, want)
	}
	sum := sha256.Sum256(e.Result)
	if hex.EncodeToString(sum[:]) != e.SHA256 {
		t.Fatal("digest is not the digest of the bytes")
	}
	evs, _ := ms.ListChain(ctx, 0)
	last := evs[len(evs)-1]
	if f := ParseFields(last.Detail); f["call"] != out.CallID || f["result_sha256"] != e.SHA256 || f["result_bytes"] != itoa(len(e.Result)) {
		t.Fatalf("chain row and hook disagree: %s vs %s/%d", last.Detail, e.SHA256, len(e.Result))
	}

	// Capped: echo's 200-byte output is cut to the 120-byte cap, and that is
	// what the hook gets.
	out = b.ProcessCall(ctx, bot, Call{SessionID: "run-1", Tool: "echo", Args: Args{"target": "web"}})
	if len(got) != 2 || out.Result["truncated"] != true {
		t.Fatalf("%+v %d", out, len(got))
	}
	var capped map[string]any
	_ = json.Unmarshal(got[1].Result, &capped)
	agentSaw, _ := json.Marshal(out.Result)
	if capped["truncated"] != true || len(capped["output"].(string)) >= 200 || !reflect.DeepEqual(capped["output"], out.Result["output"]) || string(agentSaw) != string(got[1].Result) {
		t.Fatalf("hook got %s", got[1].Result)
	}

	// Denied, failed and Sensitive: nothing.
	b.ProcessCall(ctx, bot, Call{SessionID: "run-1", Tool: "echo", Args: Args{"target": "db"}})
	echo.fail = true
	if out := b.ProcessCall(ctx, bot, Call{SessionID: "run-1", Tool: "echo", Args: Args{"target": "web"}}); out.Status != StatusFailed {
		t.Fatalf("%+v", out)
	}
	if out := b.ProcessCall(ctx, bot, Call{SessionID: "run-1", Tool: "sensitive", Args: Args{"target": "web"}}); out.Status != StatusExecuted {
		t.Fatalf("%+v", out)
	}
	if len(got) != 2 {
		t.Fatalf("hook ran %d times, want 2", len(got))
	}
}

// An approved call reaches the hook at decision time, under the run it was
// parked in (Phase 32).
func TestOnExecutedAtDecision(t *testing.T) {
	ms := memstore.New()
	b, _ := newBroker(t, approvalPolicy, ms)
	b.WithApproval(ms, testSealer(t), time.Hour)
	var got []Executed
	b.WithOnExecuted(func(_ context.Context, e Executed) { got = append(got, e) })
	ctx := context.Background()
	out := b.ProcessCall(ctx, bot, Call{SessionID: "run-7", Tool: "echo", Args: Args{"target": "prod"}})
	if out.Status != StatusPendingApproval || len(got) != 0 {
		t.Fatalf("%+v %d", out, len(got))
	}
	dec, err := b.Decide(ctx, out.CallID, bob, true, "ok")
	if err != nil || dec.Status != StatusExecuted {
		t.Fatalf("%+v %v", dec, err)
	}
	if len(got) != 1 || got[0].CallID != out.CallID || got[0].SessionID != "run-7" || got[0].Agent != "bot" {
		t.Fatalf("%+v", got)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
