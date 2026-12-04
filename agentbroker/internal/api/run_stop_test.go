package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 57 — a stop for one run.

const runStopPolicy = approvalPolicy + `
  - id: inv
    tool: list_targets
    effect: allow
  - id: hand-on
    tool: delegate
    agents: [bot]
    when: { args.minutes: { lte: 30 } }
    effect: allow
`

// TestRunStop: a run an approver stops refuses its calls, withdraws its
// parked call, collects nothing it was owed, and revokes the delegation it
// minted; the agent's other run goes on; the stop is recorded, alerted,
// listed, taken once, and is no agent's risk.
func TestRunStop(t *testing.T) {
	r := newParkedRigWith(t, runStopPolicy, nil)
	h := r.mcpHarness
	run := r.sid // bot's session, opened by the rig
	other := h.initialize(h.botKey)
	list := func(sid string) map[string]any {
		t.Helper()
		return r.tool(h.botKey, sid, "list_targets", map[string]any{})
	}
	if res := list(run); res["status"] != "executed" {
		t.Fatalf("before the stop: %v", res)
	}
	// One call waits for a human; another was decided and not yet collected.
	pendingToken, _ := r.park("systemctl restart nginx")
	decidedToken, decidedID := r.park("uptime")
	h.want(h.do("POST", "/api/approvals/"+decidedID+"/approve", r.bob, nil, nil), 200)
	// A delegation minted in the run.
	res := r.tool(h.botKey, run, "delegate", map[string]any{"agent": "rogue", "minutes": 10, "tools": []string{"list_targets"}})
	if res["status"] != "executed" {
		t.Fatalf("delegate: %v", res)
	}
	child := res["result"].(map[string]any)["token"].(string)
	if code := h.rpcStatus(child); code != 200 {
		t.Fatalf("the delegated bearer before the stop: %d", code)
	}

	// Who may stop, and how.
	var auditor struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "audrey", "role": "auditor"}, &auditor), 201)
	h.want(h.do("POST", "/api/runs/"+run+"/stop", auditor.Token, map[string]any{"reason": "x"}, nil), 403)
	h.want(h.do("POST", "/api/runs/"+run+"/stop", r.bob, map[string]any{"reason": " "}, nil), 400)
	h.want(h.do("POST", "/api/runs/nobody-ran-this/stop", r.bob, map[string]any{"reason": "x"}, nil), 404)
	var stopped map[string]any
	h.want(h.do("POST", "/api/runs/"+run+"/stop", r.bob, map[string]any{"reason": "reading the shadow file"}, &stopped), 200)
	if stopped["agent"] != "bot" || stopped["parked_withdrawn"] != float64(1) || stopped["delegations_revoked"] != float64(1) {
		t.Fatalf("the stop: %v", stopped)
	}
	h.want(h.do("POST", "/api/runs/"+run+"/stop", r.bob, map[string]any{"reason": "again"}, nil), 409)

	// Its calls are refused, as an operator's stop.
	res = list(run)
	if res["status"] != "denied" || !strings.Contains(fmt.Sprint(res["reason"]), "run stopped: stopped by bob: reading the shadow file") {
		t.Fatalf("a call in the stopped run: %v", res)
	}
	if got := r.rowsOf(res["call_id"].(string)); got != broker.ActionToolCallStopped {
		t.Fatalf("the stopped call is chained as %q", got)
	}
	// What it was owed collects nothing, and the tokens stay unspent.
	for name, tok := range map[string]string{"the withdrawn call": pendingToken, "the decided call": decidedToken} {
		res := r.tool(h.botKey, other, "collect_result", map[string]any{"resume_token": tok})
		if res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "run stopped") {
			t.Fatalf("collecting %s: %v", name, res)
		}
	}
	if n, _ := h.st.ListParkedCalls(t.Context(), time.Now().UTC()); len(n) != 0 {
		t.Fatalf("%d calls still parked", len(n))
	}
	// The delegated bearer is revoked; the agent's other run goes on.
	if code := h.rpcStatus(child); code != 401 {
		t.Fatalf("the delegated bearer after the stop: %d", code)
	}
	if res := list(other); res["status"] != "executed" {
		t.Fatalf("the other run: %v", res)
	}

	// On record, alerted, listed; and nobody's risk.
	if n := trailCount(t, h, store.ActionRunStopped, `by:bob reason:"reading the shadow file"`); n != 1 {
		t.Fatalf("%d stop rows", n)
	}
	runs := listedRuns(h)
	if s, ok := runs[run]["stopped"].(map[string]any); !ok || s["stopped_by"] != "bob" {
		t.Fatalf("the listing: %v", runs[run])
	}
	if runs[other]["stopped"] != nil {
		t.Fatal("the other run is listed stopped")
	}
	var risk []map[string]any
	h.want(h.do("GET", "/api/risk", adminKey, nil, &risk), 200)
	for _, rep := range risk {
		if rep["agent"] == "bot" && fmt.Sprint(rep["score"]) != "0" {
			t.Fatalf("the stop counted against bot: %v", rep)
		}
	}
}

// TestModernRunStop: a modern run is its credential's: a static key's run
// stays stopped while the key and client go on using it, and the same key
// under another client is another run.
func TestModernRunStop(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	var approver struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bea", "role": "approver"}, &approver), 201)
	res := modernCall(h, h.botKey, "cli-a", "list_targets", map[string]any{})
	run, _ := runOf(t, h, res["call_id"].(string))
	if !strings.HasPrefix(run, mcp.RunPrefix) {
		t.Fatalf("not a modern run: %q", run)
	}
	h.want(h.do("POST", "/api/runs/"+run+"/stop", approver.Token, map[string]any{"reason": "looping"}, nil), 200)
	for i := 0; i < 2; i++ {
		if res := modernCall(h, h.botKey, "cli-a", "list_targets", map[string]any{}); res["status"] != "denied" {
			t.Fatalf("call %d in the stopped modern run: %v", i, res)
		}
	}
	if res := modernCall(h, h.botKey, "cli-b", "list_targets", map[string]any{}); res["status"] != "executed" {
		t.Fatalf("another client's run: %v", res)
	}
}

// stopUnrecorded refuses the row that records a stop.
type stopUnrecorded struct{ store.Store }

func (d stopUnrecorded) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionRunStopped {
		return errors.New("trail down")
	}
	return d.Store.AppendAudit(ctx, e)
}

// runsUnreadable is a store whose stopped runs cannot be read.
type runsUnreadable struct{ store.Store }

func (runsUnreadable) GetStoppedRun(context.Context, string) (*store.StoppedRun, error) {
	return nil, errors.New("the database is gone")
}

// TestRunStopFailsClosed: a run whose state cannot be read is not run in, and
// a stop the trail cannot record is taken back.
func TestRunStopFailsClosed(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	broken := &mcpHarness{harness: &harness{t: t, st: h.st}}
	s, err := api.New(runsUnreadable{h.st}, h.vault, h.resolver, api.Options{Version: "test", Agents: h.verifier, Broker: newBrokerOver(t, h.st, inventoryPolicy), SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	broken.srv = srv
	if res := modernCall(broken, h.botKey, "", "list_targets", map[string]any{}); res["status"] != "denied" || !strings.Contains(fmt.Sprint(res["reason"]), "could not be read") {
		t.Fatalf("a call when the run's state is unreadable: %v", res)
	}
	// A stop the trail cannot record is not a stop.
	res := modernCall(h, h.botKey, "", "list_targets", map[string]any{})
	run, _ := runOf(t, h, res["call_id"].(string))
	quiet, err := api.New(stopUnrecorded{h.st}, h.vault, h.resolver, api.Options{Version: "test", Agents: h.verifier, Broker: newBrokerOver(t, h.st, inventoryPolicy), SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	qsrv := httptest.NewServer(quiet.Handler())
	t.Cleanup(qsrv.Close)
	q := &mcpHarness{harness: &harness{t: t, srv: qsrv, st: h.st}}
	q.want(q.do("POST", "/api/runs/"+run+"/stop", adminKey, map[string]any{"reason": "x"}, nil), 503)
	if _, err := h.st.GetStoppedRun(t.Context(), run); err == nil {
		t.Fatal("a stop the trail could not record stands")
	}
}

// parkedUnlistable cannot list the parked calls, so a stop withdraws none.
type parkedUnlistable struct{ store.Store }

func (parkedUnlistable) ListParkedCalls(context.Context, time.Time) ([]store.ParkedCall, error) {
	return nil, errors.New("the database is gone")
}

// TestRunStopStillParked: a call of a stopped run the stop could not
// withdraw is still not collected while it waits: polling it says stopped.
func TestRunStopStillParked(t *testing.T) {
	r := newParkedRigWith(t, runStopPolicy, nil)
	r.broker.WithApproval(parkedUnlistable{r.st}, r.vault, time.Hour)
	token, _ := r.park("systemctl restart nginx")
	var stopped map[string]any
	r.want(r.do("POST", "/api/runs/"+r.sid+"/stop", r.bob, map[string]any{"reason": "incident"}, &stopped), 200)
	if stopped["parked_withdrawn"] != float64(0) {
		t.Fatalf("the stop withdrew %v", stopped["parked_withdrawn"])
	}
	other := r.initialize(r.botKey)
	res := r.tool(r.botKey, other, "collect_result", map[string]any{"resume_token": token})
	if res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "run stopped") {
		t.Fatalf("polling a call of the stopped run: %v", res)
	}
}
