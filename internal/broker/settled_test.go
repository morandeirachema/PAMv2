package broker

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/store"
	"github.com/morandeirachema/pamvmcp/internal/store/memstore"
)

// strictStore gives memstore the one behaviour of pgstore these tests need:
// pgx refuses a call whose context is already done, memstore ignores the
// context. Without it a requester that hangs up is invisible to a test (gap
// G50). afterClaim runs once a parked row has been deleted, the claim.
type strictStore struct {
	*memstore.Memstore
	afterClaim func()
}

func (s *strictStore) AppendChainLinked(ctx context.Context, link func(*store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	if err := ctx.Err(); err != nil {
		return store.ChainEvent{}, err
	}
	return s.Memstore.AppendChainLinked(ctx, link)
}

func (s *strictStore) PutCallOutcome(ctx context.Context, id, sealed string, exp time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memstore.PutCallOutcome(ctx, id, sealed, exp)
}

func (s *strictStore) ExtendResumeToken(ctx context.Context, jti string, until time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memstore.ExtendResumeToken(ctx, jti, until)
}

func (s *strictStore) DeleteCallOutcome(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memstore.DeleteCallOutcome(ctx, id)
}

func (s *strictStore) DeleteParkedCall(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	err := s.Memstore.DeleteParkedCall(ctx, id)
	if err == nil && s.afterClaim != nil {
		s.afterClaim()
	}
	return err
}

// hangUpTool is `echo` with a requester that goes away while it runs.
type hangUpTool struct {
	hangUp func()
	ran    int
}

func (t *hangUpTool) Name() string                   { return "echo" }
func (t *hangUpTool) Description() string            { return "echoes; its requester hangs up meanwhile" }
func (t *hangUpTool) InputSchema() map[string]string { return map[string]string{"target": "string"} }
func (t *hangUpTool) Capability() auth.Capability    { return auth.CapCallTool }
func (t *hangUpTool) Execute(_ context.Context, _ *auth.Principal, a Args) (Result, error) {
	t.ran++
	if t.hangUp != nil {
		t.hangUp()
	}
	return Result{Data: map[string]any{"target": a["target"]}}, nil
}

func chainActions(t *testing.T, st store.ChainStore) []string {
	t.Helper()
	evs, err := st.ListChain(context.Background(), 0)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, len(evs))
	for i, e := range evs {
		out[i] = strings.TrimPrefix(e.Action, "broker.")
	}
	return out
}

// TestExecutedRowSurvivesTheRequester (gap G50): the agent hangs up while its
// call executes. The call ran, so the chain must say what it did: `executed`
// with the result's digest, not `requested` and then silence.
func TestExecutedRowSurvivesTheRequester(t *testing.T) {
	st := &strictStore{Memstore: memstore.New()}
	b, _ := newBroker(t, basePolicy, st)
	b.WithArgsStore(st)
	ctx, hangUp := context.WithCancel(context.Background())
	tool := &hangUpTool{hangUp: hangUp}
	b.Registry().Register(tool)

	out := b.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "web"}, SessionID: "run"})
	if tool.ran != 1 || ctx.Err() == nil {
		t.Fatalf("the tool must have run with its requester gone: ran=%d err=%v", tool.ran, ctx.Err())
	}
	if out.Status != StatusExecuted {
		t.Fatalf("outcome %+v", out)
	}
	if got := strings.Join(chainActions(t, st), " "); got != "tool_call.requested tool_call.executed" {
		t.Fatalf("chain = %q, want the executed row after the requested one", got)
	}
	evs, _ := st.ListChain(context.Background(), 0)
	if f := ParseFields(evs[1].Detail); f["call"] != out.CallID || len(f["result_sha256"]) != 64 {
		t.Fatalf("executed row carries no result digest: %s", evs[1].Detail)
	}
}

// TestDecisionSurvivesTheApprover (gap G50): the approver's connection drops
// while the call they approved executes. The outcome must still be chained and
// stored, or the agent polls `decided; executing` for a result that exists
// nowhere.
func TestDecisionSurvivesTheApprover(t *testing.T) {
	st := &strictStore{Memstore: memstore.New()}
	b, _ := newBroker(t, approvalPolicy, st)
	b.WithApproval(st, testSealer(t), time.Hour)
	tool := &hangUpTool{}
	b.Registry().Register(tool)
	bg := context.Background()

	parked := b.ProcessCall(bg, bot, Call{Tool: "echo", Args: Args{"target": "db"}, SessionID: "run"})
	if parked.Status != StatusPendingApproval {
		t.Fatalf("%+v", parked)
	}
	ctx, hangUp := context.WithCancel(bg)
	tool.hangUp = hangUp
	out, err := b.Decide(ctx, parked.CallID, bob, true, "ok")
	if err != nil || out.Status != StatusExecuted || tool.ran != 1 || ctx.Err() == nil {
		t.Fatalf("decide: %+v err=%v ran=%d ctx=%v", out, err, tool.ran, ctx.Err())
	}
	want := "tool_call.pending_approval approval.granted tool_call.requested tool_call.executed"
	if got := strings.Join(chainActions(t, st), " "); got != want {
		t.Fatalf("chain = %q\n want  %q", got, want)
	}
	got, ok := b.Resume(bg, bot, parked.ResumeToken)
	if !ok || got.Status != StatusExecuted || got.Result["target"] != "db" {
		t.Fatalf("the agent must collect the result of the call that ran: %+v ok=%v", got, ok)
	}
}

// TestClaimIsSettledWhenTheRequesterLeaves (gap G50): the connection drops the
// instant the parked row is deleted. The claim cannot be undone, so the
// decision, the withdrawal and their outcomes are recorded all the same.
func TestClaimIsSettledWhenTheRequesterLeaves(t *testing.T) {
	bg := context.Background()
	setup := func(t *testing.T) (*Broker, *strictStore, Outcome) {
		st := &strictStore{Memstore: memstore.New()}
		b, _ := newBroker(t, approvalPolicy, st)
		b.WithApproval(st, testSealer(t), time.Hour)
		parked := b.ProcessCall(bg, bot, Call{Tool: "echo", Args: Args{"target": "db"}, SessionID: "run"})
		if parked.Status != StatusPendingApproval {
			t.Fatalf("%+v", parked)
		}
		return b, st, parked
	}

	t.Run("a denial", func(t *testing.T) {
		b, st, parked := setup(t)
		ctx, hangUp := context.WithCancel(bg)
		st.afterClaim = hangUp
		if out, err := b.Decide(ctx, parked.CallID, bob, false, "not today"); err != nil || out.Status != StatusDenied {
			t.Fatalf("decide: %+v err=%v", out, err)
		}
		if got := strings.Join(chainActions(t, st), " "); got != "tool_call.pending_approval approval.denied" {
			t.Fatalf("chain = %q", got)
		}
		if got, ok := b.Resume(bg, bot, parked.ResumeToken); !ok || got.Status != StatusDenied || got.Reason != "not today" {
			t.Fatalf("the agent must collect the denial: %+v ok=%v", got, ok)
		}
	})

	t.Run("a withdrawal by an administrator", func(t *testing.T) {
		b, st, parked := setup(t)
		ctx, hangUp := context.WithCancel(bg)
		st.afterClaim = hangUp
		if n := b.WithdrawAllOf(ctx, "bot", "killed"); n != 1 {
			t.Fatalf("withdrawn %d", n)
		}
		if got := strings.Join(chainActions(t, st), " "); got != "tool_call.pending_approval tool_call.withdrawn" {
			t.Fatalf("chain = %q", got)
		}
		if got, ok := b.Resume(bg, bot, parked.ResumeToken); !ok || got.Status != StatusFailed || got.Reason != "killed" {
			t.Fatalf("the agent must collect the withdrawal: %+v ok=%v", got, ok)
		}
	})
}
