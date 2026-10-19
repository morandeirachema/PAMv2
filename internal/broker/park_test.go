package broker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/agentid"
	"github.com/morandeirachema/pamvmcp/internal/store/memstore"
)

const approvalPolicy = `
rules:
  - id: approve-db
    tool: echo
    agents: [bot]
    effect: require_approval
    approvers: [sre]
    ttl_seconds: 60
    scope: "echo:{target}"
`

var (
	alice = Approver{Name: "alice", Groups: []string{"alice", "approver", "sre"}} // owner of bot
	bob   = Approver{Name: "bob", Groups: []string{"bob", "approver", "sre"}}
	carol = Approver{Name: "carol", Groups: []string{"carol", "auditor"}}
	root  = Approver{Name: "root", IsAdmin: true, Groups: []string{"root", "admin"}}
)

func newApprovalBroker(t *testing.T) (*Broker, *echoTool, *memstore.Memstore) {
	t.Helper()
	ms := memstore.New()
	b, tool := newBroker(t, approvalPolicy, ms)
	b.WithApproval(ms, time.Hour)
	return b, tool, ms
}

func TestApprovalFlow(t *testing.T) {
	b, tool, ms := newApprovalBroker(t)
	ctx := context.Background()
	other := &agentid.Identity{AgentName: "other", OnBehalfOf: "bob", KeyID: 2}

	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}, SessionID: "run"})
	if out.Status != StatusPendingApproval || out.ResumeToken == "" || out.ExpiresAt == nil || tool.ran != 0 {
		t.Fatalf("%+v", out)
	}
	// The rule narrowed the window to 60s.
	if d := time.Until(*out.ExpiresAt); d > 61*time.Second || d < 50*time.Second {
		t.Fatalf("ttl not narrowed: %v", d)
	}
	// Polling before a decision returns pending and keeps the token alive.
	if o, ok := b.Resume(ctx, bot, out.ResumeToken); !ok || o.Status != StatusPendingApproval {
		t.Fatalf("poll: %+v %v", o, ok)
	}
	// A stranger cannot spend it.
	if _, ok := b.Resume(ctx, other, out.ResumeToken); ok {
		t.Fatal("foreign agent spent the token")
	}
	// Approver gates.
	if _, err := b.Decide(ctx, out.CallID, carol, true, ""); err != ErrNotApprover {
		t.Fatalf("carol: %v", err)
	}
	if _, err := b.Decide(ctx, out.CallID, alice, true, ""); err != ErrFourEyes {
		t.Fatalf("owner: %v", err)
	}
	if _, err := b.Decide(ctx, "nope", bob, true, ""); err != ErrNoSuchApproval {
		t.Fatalf("unknown: %v", err)
	}
	if len(b.PendingApprovals()) != 1 || b.PendingApprovals()[0].Owner != "alice" || tool.ran != 0 {
		t.Fatalf("still parked: %+v", b.PendingApprovals())
	}
	// Bob approves: the call executes now, server-side.
	decided, err := b.Decide(ctx, out.CallID, bob, true, "looks fine")
	if err != nil || decided.Status != StatusExecuted || tool.ran != 1 || decided.Scope != "echo:db" {
		t.Fatalf("%+v %v", decided, err)
	}
	if len(b.PendingApprovals()) != 0 {
		t.Fatal("not removed from the queue")
	}
	// The agent collects once.
	got, ok := b.Resume(ctx, bot, out.ResumeToken)
	if !ok || got.Status != StatusExecuted || got.Result["target"] != "db" {
		t.Fatalf("resume: %+v %v", got, ok)
	}
	if _, ok := b.Resume(ctx, bot, out.ResumeToken); ok {
		t.Fatal("token spent twice")
	}
	if o, _ := b.Lookup(out.CallID); o.Result != nil {
		t.Fatal("executed result retained after delivery")
	}

	// Deny path.
	out2 := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if d, err := b.Decide(ctx, out2.CallID, root, false, "not today"); err != nil || d.Status != StatusDenied || d.Reason != "not today" {
		t.Fatalf("%+v %v", d, err)
	}
	if got, ok := b.Resume(ctx, bot, out2.ResumeToken); !ok || got.Status != StatusDenied {
		t.Fatalf("%+v", got)
	}
	// Admin can decide any group but is still bound by four-eyes.
	out3 := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	aliceAdmin := Approver{Name: "alice", IsAdmin: true}
	if _, err := b.Decide(ctx, out3.CallID, aliceAdmin, true, ""); err != ErrFourEyes {
		t.Fatalf("admin owner: %v", err)
	}
	// Withdraw: only the requester.
	if _, ok := b.Withdraw(ctx, out3.CallID, other); ok {
		t.Fatal("stranger withdrew")
	}
	if w, ok := b.Withdraw(ctx, out3.CallID, bot); !ok || w.Status != StatusFailed {
		t.Fatalf("%+v %v", w, ok)
	}
	// Revalidation: a disabled agent's parked call is refused on approval.
	b.WithRevalidator(func(context.Context, *agentid.Identity) bool { return false })
	out4 := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if _, err := b.Decide(ctx, out4.CallID, bob, true, ""); err != ErrAgentInvalid || tool.ran != 1 {
		t.Fatalf("%v ran=%d", err, tool.ran)
	}
	b.WithRevalidator(nil)
	// Expiry sweep.
	out5 := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if ids := b.SweepExpiredParked(ctx, time.Now().Add(2*time.Minute)); len(ids) != 1 || ids[0] != out5.CallID {
		t.Fatalf("sweep: %v", ids)
	}
	if _, err := b.Decide(ctx, out5.CallID, bob, true, ""); err != ErrNoSuchApproval {
		t.Fatalf("expired still decidable: %v", err)
	}

	// Chain: the whole story, intact, with the right action names.
	evs, _ := ms.ListChain(ctx, 0)
	var actions []string
	for _, e := range evs {
		actions = append(actions, e.Action)
		if strings.Contains(e.Detail, out.ResumeToken) {
			t.Fatal("resume token written to the chain")
		}
	}
	joined := strings.Join(actions, " ")
	for _, want := range []string{ActionToolCallPending, ActionApprovalRefused, ActionApprovalGranted, ActionToolCallRequested, ActionToolCallExecuted, ActionToolCallResumed, ActionApprovalDenied, ActionToolCallWithdrawn, ActionApprovalExpired} {
		if !strings.Contains(joined, want) {
			t.Errorf("chain lacks %s: %s", want, joined)
		}
	}
	if res, _ := b.chain.Verify(ctx, 0); !res.OK {
		t.Fatalf("chain broken: %+v", res)
	}
}

func TestParkWithoutApprovalsConfigured(t *testing.T) {
	b, tool := newBroker(t, approvalPolicy, memstore.New())
	out := b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if out.Status != StatusFailed || out.ResumeToken != "" || tool.ran != 0 {
		t.Fatalf("%+v", out)
	}
}
