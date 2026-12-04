package broker

import (
	"context"
	"os"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
)

// TestApprovalAcrossReplicasPostgres runs the HA proof on the engine that
// enforces the claim (gap G18): the decision claim is a PostgreSQL DELETE, so it
// must be shown to admit exactly one decider there, not only in memstore.
func TestApprovalAcrossReplicasPostgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	sealer := testSealer(t)
	mk := func() (*Broker, *echoTool) {
		b, tool := newBroker(t, approvalPolicy, st)
		b.WithApproval(st, sealer, time.Hour)
		return b, tool
	}
	a, toolA := mk()
	bb, toolB := mk()
	c, _ := mk()

	out := a.ProcessCall(ctx, bot, Call{Tool: "echo", Args: Args{"target": "db"}})
	if out.Status != StatusPendingApproval {
		t.Fatalf("%+v", out)
	}
	if q, _ := bb.PendingApprovals(ctx); len(q) != 1 || q[0].CallID != out.CallID {
		t.Fatalf("B does not see A's parked call: %+v", q)
	}
	// Two deciders race on two replicas: exactly one executes.
	type res struct {
		o   Outcome
		err error
	}
	results := make(chan res, 2)
	go func() { o, err := bb.Decide(ctx, out.CallID, bob, true, "B"); results <- res{o, err} }()
	go func() { o, err := a.Decide(ctx, out.CallID, root, true, "A"); results <- res{o, err} }()
	var wins, loses int
	for i := 0; i < 2; i++ {
		r := <-results
		switch {
		case r.err == nil && r.o.Status == StatusExecuted:
			wins++
		case r.err == ErrNoSuchApproval:
			loses++
		default:
			t.Fatalf("unexpected: %+v %v", r.o, r.err)
		}
	}
	if wins != 1 || loses != 1 || toolA.ran+toolB.ran != 1 {
		t.Fatalf("wins=%d loses=%d ran=%d", wins, loses, toolA.ran+toolB.ran)
	}
	got, ok := c.Resume(ctx, bot, out.ResumeToken)
	if !ok || got.Status != StatusExecuted {
		jti := auth.TokenHash(out.ResumeToken)
		pk, perr := st.PeekResumeToken(ctx, jti, bot.Subject(), time.Now().UTC())
		_, gerr := st.GetParkedCall(ctx, out.CallID)
		sealed, oerr := st.GetCallOutcome(ctx, out.CallID)
		t.Fatalf("C collect: %+v %v\n  peek: %q %v\n  parked: %v\n  outcome: %d bytes %v", got, ok, pk, perr, gerr, len(sealed), oerr)
	}
	if _, ok := a.Resume(ctx, bot, out.ResumeToken); ok {
		t.Fatal("token spent twice")
	}
}
