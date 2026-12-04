package broker

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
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
	b.WithApproval(ms, testSealer(t), time.Hour)
	return b, tool, ms
}

func testSealer(t *testing.T) *vault.Vault {
	t.Helper()
	mk, _ := vault.GenerateMasterKey()
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	return v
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
	if q, _ := b.PendingApprovals(ctx); len(q) != 1 || q[0].Owner != "alice" || q[0].Args["target"] != "db" || tool.ran != 0 {
		t.Fatalf("still parked: %+v", q)
	}
	// Bob approves: the call executes now, server-side.
	decided, err := b.Decide(ctx, out.CallID, bob, true, "looks fine")
	if err != nil || decided.Status != StatusExecuted || tool.ran != 1 || decided.Scope != "echo:db" {
		t.Fatalf("%+v %v", decided, err)
	}
	if q, _ := b.PendingApprovals(ctx); len(q) != 0 {
		t.Fatal("not removed from the queue")
	}
	// The sealed outcome sits in the store until collected; never plaintext.
	if sealed, err := ms.GetCallOutcome(ctx, out.CallID); err != nil || !strings.HasPrefix(sealed, "v1:") {
		t.Fatalf("outcome not sealed in the store: %q %v", sealed, err)
	}
	// The agent collects once.
	got, ok := b.Resume(ctx, bot, out.ResumeToken)
	if !ok || got.Status != StatusExecuted || got.Result["target"] != "db" {
		t.Fatalf("resume: %+v %v", got, ok)
	}
	if _, ok := b.Resume(ctx, bot, out.ResumeToken); ok {
		t.Fatal("token spent twice")
	}
	if _, err := ms.GetCallOutcome(ctx, out.CallID); err == nil {
		t.Fatal("outcome retained after delivery")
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
	// The sweep also pruned the expired token row (G24): resuming it is refused
	// as unknown, not as spent, and the store no longer holds it.
	if _, err := ms.PeekResumeToken(ctx, auth.TokenHash(out5.ResumeToken), bot.Subject(), time.Now().Add(2*time.Minute)); err != store.ErrNotFound {
		t.Fatalf("expired token still stored: %v", err)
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

// TestApprovalAcrossReplicas is the HA proof: three brokers over one store
// (three replicas behind a load balancer). The agent parks on A, a human decides
// on B, the agent collects on C; a second decider on A loses the claim.
func TestApprovalAcrossReplicas(t *testing.T) {
	ms := memstore.New()
	sealer := testSealer(t)
	mk := func() (*Broker, *echoTool) {
		b, tool := newBroker(t, approvalPolicy, ms)
		b.WithApproval(ms, sealer, time.Hour)
		return b, tool
	}
	a, toolA := mk()
	bb, toolB := mk()
	c, _ := mk()
	ctx := context.Background()

	out := a.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if out.Status != StatusPendingApproval {
		t.Fatalf("%+v", out)
	}
	if q, _ := bb.PendingApprovals(ctx); len(q) != 1 || q[0].CallID != out.CallID {
		t.Fatalf("replica B does not see the parked call: %+v", q)
	}
	if o, ok := c.Resume(ctx, bot, out.ResumeToken); !ok || o.Status != StatusPendingApproval {
		t.Fatalf("replica C poll: %+v %v", o, ok)
	}
	decided, err := bb.Decide(ctx, out.CallID, bob, true, "ok")
	if err != nil || decided.Status != StatusExecuted || toolB.ran != 1 || toolA.ran != 0 {
		t.Fatalf("B decide: %+v %v ranA=%d ranB=%d", decided, err, toolA.ran, toolB.ran)
	}
	if _, err := a.Decide(ctx, out.CallID, root, true, "me too"); err != ErrNoSuchApproval {
		t.Fatalf("second decider should lose the claim: %v", err)
	}
	got, ok := c.Resume(ctx, bot, out.ResumeToken)
	if !ok || got.Status != StatusExecuted || got.Result["target"] != "db" {
		t.Fatalf("replica C collect: %+v %v", got, ok)
	}
	if _, ok := a.Resume(ctx, bot, out.ResumeToken); ok {
		t.Fatal("token spent twice across replicas")
	}
}

func TestParkWithoutApprovalsConfigured(t *testing.T) {
	b, tool := newBroker(t, approvalPolicy, memstore.New())
	out := b.ProcessCall(context.Background(), bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if out.Status != StatusFailed || out.ResumeToken != "" || tool.ran != 0 {
		t.Fatalf("%+v", out)
	}
}

// flakyChain fails appends while `fail` is set; used to prove a human decision
// that cannot be chained refuses the execution.
type flakyChain struct {
	*memstore.Memstore
	fail bool
}

func (f *flakyChain) AppendChainLinked(ctx context.Context, link func(*store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	if f.fail {
		return store.ChainEvent{}, errors.New("db down")
	}
	return f.Memstore.AppendChainLinked(ctx, link)
}

func TestDecisionRowFailsClosed(t *testing.T) {
	ms := memstore.New()
	fc := &flakyChain{Memstore: ms}
	b, tool := newBroker(t, approvalPolicy, fc)
	b.WithApproval(ms, testSealer(t), time.Hour)
	ctx := context.Background()
	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if out.Status != StatusPendingApproval {
		t.Fatalf("%+v", out)
	}
	fc.fail = true
	if _, err := b.Decide(ctx, out.CallID, bob, true, "ok"); !errors.Is(err, ErrAuditUnavailable) || tool.ran != 0 {
		t.Fatalf("decision without a chain row must not execute: %v ran=%d", err, tool.ran)
	}
	fc.fail = false
	// The agent learns why.
	got, ok := b.Resume(ctx, bot, out.ResumeToken)
	if !ok || got.Status != StatusFailed || !strings.Contains(got.Reason, "not recorded") {
		t.Fatalf("%+v %v", got, ok)
	}
	// A normal approval names the approver on the execution's requested row and
	// carries the full digests.
	out2 := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if _, err := b.Decide(ctx, out2.CallID, bob, true, ""); err != nil {
		t.Fatal(err)
	}
	evs, _ := ms.ListChain(ctx, 0)
	var sawApprover, sawHash bool
	for _, e := range evs {
		if e.Action == ActionToolCallRequested && strings.Contains(e.Detail, `approver:"bob"`) {
			sawApprover = true
		}
		if strings.Contains(e.Detail, "args_sha256:") && len(strings.SplitN(strings.SplitN(e.Detail, "args_sha256:", 2)[1], " ", 2)[0]) == 64 {
			sawHash = true
		}
	}
	if !sawApprover || !sawHash {
		t.Fatalf("approver=%v hash=%v", sawApprover, sawHash)
	}
}

// slowTool blocks until released, so a Resume can land mid-decision.
type slowTool struct {
	echoTool
	release chan struct{}
	started chan struct{}
}

func (t *slowTool) Execute(ctx context.Context, p *auth.Principal, a Args) (Result, error) {
	close(t.started)
	<-t.release
	return t.echoTool.Execute(ctx, p, a)
}

func TestResumeDuringDecisionAndGrace(t *testing.T) {
	ms := memstore.New()
	b, _ := newBroker(t, approvalPolicy, ms)
	slow := &slowTool{release: make(chan struct{}), started: make(chan struct{})}
	b.registry.Register(slow) // replaces echo
	b.WithApproval(ms, testSealer(t), time.Hour).WithApprovalGrace(30 * time.Minute)
	ctx := context.Background()
	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	done := make(chan Outcome, 1)
	go func() { o, _ := b.Decide(ctx, out.CallID, bob, true, ""); done <- o }()
	<-slow.started
	// Claimed, executing, nothing stored yet: the token is alive and the answer is "pending".
	if o, ok := b.Resume(ctx, bot, out.ResumeToken); !ok || o.Status != StatusPendingApproval || !strings.Contains(o.Reason, "executing") {
		t.Fatalf("mid-decision resume: %+v %v", o, ok)
	}
	close(slow.release)
	if o := <-done; o.Status != StatusExecuted {
		t.Fatalf("%+v", o)
	}
	// Grace: the token's expiry was extended at decision time.
	tok := store.ResumeToken{}
	_ = tok
	if o, ok := b.Resume(ctx, bot, out.ResumeToken); !ok || o.Status != StatusExecuted {
		t.Fatalf("collect after decision: %+v %v", o, ok)
	}
}

func TestPerAgentParkedCap(t *testing.T) {
	b, _, _ := newApprovalBroker(t)
	ctx := context.Background()
	for i := 0; i < maxParkedPerAgent; i++ {
		if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}}); out.Status != StatusPendingApproval {
			t.Fatalf("park %d: %+v", i, out)
		}
	}
	if out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}}); out.Status != StatusFailed || !strings.Contains(out.Reason, "awaiting approval") {
		t.Fatalf("cap not enforced: %+v", out)
	}
	// Another agent is unaffected by bot's share.
	other := &agentid.Identity{AgentName: "bot", OnBehalfOf: "alice", KeyID: 99} // same name, different key: a different subject
	if out := b.ProcessCall(ctx, other, Call{Tool: "echo", Args: Args{"target": "db"}}); out.Status != StatusPendingApproval {
		t.Fatalf("other subject blocked: %+v", out)
	}
}
