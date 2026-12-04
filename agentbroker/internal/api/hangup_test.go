package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/pgstore"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// Gap G50: what is recorded after an execution must not depend on the
// requester staying connected. net/http cancels a request's context when its
// client hangs up and pgx refuses a call whose context is done, so an agent
// that left while its call ran used to leave `requested` and nothing else: no
// `executed` row, no trail row (so nothing for the SIEM), no budget spent; and
// an approver whose connection dropped lost the agent its outcome.

// doneAwareStore gives memstore pgx's refusal of a done context on the writes
// and counts that follow an execution, so the property is tested without a
// database; TestRequesterHangsUpPostgres runs the same scenario on pgx itself.
type doneAwareStore struct{ *memstore.Memstore }

func (s doneAwareStore) AppendChainLinked(ctx context.Context, link func(*store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	if err := ctx.Err(); err != nil {
		return store.ChainEvent{}, err
	}
	return s.Memstore.AppendChainLinked(ctx, link)
}

func (s doneAwareStore) AppendAudit(ctx context.Context, ev *store.AuditEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memstore.AppendAudit(ctx, ev)
}

func (s doneAwareStore) PutCallOutcome(ctx context.Context, id, sealed string, exp time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memstore.PutCallOutcome(ctx, id, sealed, exp)
}

func (s doneAwareStore) ExtendResumeToken(ctx context.Context, jti string, until time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Memstore.ExtendResumeToken(ctx, jti, until)
}

func (s doneAwareStore) CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	return s.Memstore.CountChainActions(ctx, actor, actions, since)
}

// gatedTool runs when told to: it reports that it started and waits to be
// released, so a test can make its requester leave in between.
type gatedTool struct {
	started chan struct{}
	release chan struct{}
}

func (t *gatedTool) Name() string                   { return "slow" }
func (t *gatedTool) Description() string            { return "waits to be released" }
func (t *gatedTool) InputSchema() map[string]string { return map[string]string{"why": "string"} }
func (t *gatedTool) Capability() auth.Capability    { return auth.CapCallTool }
func (t *gatedTool) Execute(context.Context, *auth.Principal, broker.Args) (broker.Result, error) {
	t.started <- struct{}{}
	select {
	case <-t.release:
	case <-time.After(10 * time.Second):
	}
	return broker.Result{Data: map[string]any{"done": true}}, nil
}

const hangUpPolicy = `
rules:
  - id: direct
    tool: slow
    when: { args.why: direct }
    effect: allow
  - id: parked
    tool: slow
    when: { args.why: parked }
    effect: require_approval
    approvers: [admin]
`

func TestRequesterHangsUp(t *testing.T) {
	requesterHangsUp(t, doneAwareStore{memstore.New()})
}

// TestRequesterHangsUpPostgres is the same scenario on PostgreSQL through pgx
// (PAM_TEST_DATABASE_URL): the store whose refusal of a done context made the
// gap real.
func TestRequesterHangsUpPostgres(t *testing.T) {
	url := os.Getenv("PAM_TEST_DATABASE_URL")
	if url == "" {
		t.Skip("PAM_TEST_DATABASE_URL not set")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	st, err := pgstore.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	if err := st.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	requesterHangsUp(t, st)
}

// stackOver builds the whole server over st, the way main does, with a broker
// that can park calls; tests that need a store of their own start here.
func stackOver(t *testing.T, st store.Store, policyYAML string) (*httptest.Server, *broker.Broker) {
	t.Helper()
	mk, _ := vault.GenerateMasterKey()
	v, _ := vault.New(mk)
	eng, err := policy.Load(strings.NewReader(policyYAML))
	if err != nil {
		t.Fatal(err)
	}
	kt, _ := auditchain.GenerateKeyText()
	key, _ := auditchain.ParseKeyText(kt)
	seed, _ := auditchain.GenerateSignSeedText()
	sk, _ := auditchain.ParseSignSeedText(seed)
	chain, err := auditchain.New(key, sk, st)
	if err != nil {
		t.Fatal(err)
	}
	b := broker.New(eng, broker.NewRegistry(), chain).WithApproval(st, v, 15*time.Minute)
	s, err := api.New(st, v, auth.NewResolver(adminKey, st), api.Options{Version: "test", Agents: agentid.NewStaticVerifier(st),
		Broker: b, SessionKey: []byte("0123456789abcdef0123456789abcdef"), BudgetPerDay: 1000})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	return srv, b
}

func requesterHangsUp(t *testing.T, st store.Store) {
	bg := context.Background()
	srv, b := stackOver(t, st, hangUpPolicy)
	tool := &gatedTool{started: make(chan struct{}, 4), release: make(chan struct{})}
	b.Registry().Register(tool)

	// send posts body; with a context it can be abandoned mid-flight.
	send := func(ctx context.Context, path, cred, session string, body any) (map[string]any, http.Header, error) {
		raw, _ := json.Marshal(body)
		req, _ := http.NewRequestWithContext(ctx, "POST", srv.URL+path, bytes.NewReader(raw))
		if strings.HasPrefix(path, "/mcp") {
			req.Header.Set("Authorization", "Bearer "+cred)
		} else {
			req.Header.Set("X-API-Key", cred)
		}
		if session != "" {
			req.Header.Set("Mcp-Session-Id", session)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, nil, err
		}
		defer resp.Body.Close()
		out := map[string]any{}
		rb, _ := io.ReadAll(resp.Body)
		_ = json.Unmarshal(rb, &out)
		return out, resp.Header, nil
	}
	if _, _, err := send(bg, "/api/users", adminKey, "", map[string]any{"username": "alice", "role": "approver"}); err != nil {
		t.Fatal(err)
	}
	ag, _, _ := send(bg, "/api/agents", adminKey, "", map[string]any{"name": "bot", "owner": "alice"})
	botKey, _ := ag["key"].(string)
	if botKey == "" {
		t.Fatalf("no agent key: %v", ag)
	}
	_, hdr, _ := send(bg, "/mcp", botKey, "", map[string]any{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": map[string]any{"protocolVersion": "2025-06-18"}})
	sid := hdr.Get("Mcp-Session-Id")
	rpc := func(ctx context.Context, method string, params any) (map[string]any, error) {
		out, _, err := send(ctx, "/mcp", botKey, sid, map[string]any{"jsonrpc": "2.0", "id": 2, "method": method, "params": params})
		if err != nil {
			return nil, err
		}
		res, _ := out["result"].(map[string]any)
		sc, _ := res["structuredContent"].(map[string]any)
		return sc, nil
	}
	// hangUpDuring sends a request, waits for the tool to be running, drops
	// the client's connection, gives the server time to notice, and only then
	// lets the tool finish.
	hangUpDuring := func(do func(ctx context.Context) error) {
		t.Helper()
		ctx, hangUp := context.WithCancel(bg)
		gone := make(chan error, 1)
		go func() { gone <- do(ctx) }()
		select {
		case <-tool.started:
		case <-time.After(10 * time.Second):
			t.Fatal("the tool never started")
		}
		hangUp()
		if err := <-gone; err == nil {
			t.Fatal("the client was meant to give up before the answer")
		}
		time.Sleep(150 * time.Millisecond)
		tool.release <- struct{}{}
	}
	// eventually polls: the handler finishes on its own after the client left.
	eventually := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("never happened: %s", what)
	}
	chainOf := func() string {
		evs, err := st.ListChain(bg, 0)
		if err != nil {
			t.Fatal(err)
		}
		acts := make([]string, len(evs))
		for i, e := range evs {
			acts[i] = strings.TrimPrefix(e.Action, "broker.")
		}
		return strings.Join(acts, " ")
	}
	trailHas := func(action string) bool {
		evs, err := st.ListAudit(bg, 200)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range evs {
			if e.Action == action {
				return true
			}
		}
		return false
	}

	// 1. An allowed call; the agent hangs up while it executes.
	hangUpDuring(func(ctx context.Context) error {
		_, err := rpc(ctx, "tools/call", map[string]any{"name": "slow", "arguments": map[string]any{"why": "direct"}})
		return err
	})
	eventually("the trail row of the executed call", func() bool { return trailHas(broker.ActionToolCallExecuted) })
	if got := chainOf(); got != "tool_call.requested tool_call.executed" {
		t.Fatalf("chain after the agent hung up = %q, want requested then executed", got)
	}
	if n, err := st.CountChainActions(bg, "bot", []string{broker.ActionToolCallExecuted}, time.Now().Add(-time.Hour)); err != nil || n != 1 {
		t.Fatalf("the call must count against the daily budget: executed=%d err=%v", n, err)
	}

	// 2. A parked call; the approver hangs up while it executes.
	parked, err := rpc(bg, "tools/call", map[string]any{"name": "slow", "arguments": map[string]any{"why": "parked"}})
	if err != nil || parked["status"] != "pending_approval" {
		t.Fatalf("park: %v %v", parked, err)
	}
	callID, _ := parked["call_id"].(string)
	token, _ := parked["resume_token"].(string)
	hangUpDuring(func(ctx context.Context) error {
		_, _, err := send(ctx, "/api/approvals/"+callID+"/approve", adminKey, "", map[string]any{})
		return err
	})
	eventually("the trail row of the decision", func() bool { return trailHas(broker.ActionApprovalGranted) })
	want := "tool_call.requested tool_call.executed tool_call.pending_approval approval.granted tool_call.requested tool_call.executed"
	if got := chainOf(); got != want {
		t.Fatalf("chain after the approver hung up = %q\n want %q", got, want)
	}
	got, err := rpc(bg, "broker/resume", map[string]any{"token": token})
	if err != nil || got["status"] != "executed" {
		t.Fatalf("the agent must collect the outcome of the call that ran: %v %v", got, err)
	}
	if res, _ := got["result"].(map[string]any); res["done"] != true {
		t.Fatalf("the collected outcome carries no result: %v", got)
	}
}

// lostOutcomes never stores a decided outcome.
type lostOutcomes struct{ *memstore.Memstore }

func (lostOutcomes) PutCallOutcome(context.Context, string, string, time.Time) error {
	return context.DeadlineExceeded
}

// TestApproverIsToldWhenTheOutcomeIsLost (gap G53): the decision was taken and
// the call ran, but the copy the agent collects could not be stored. The human
// who decided gets a 503 that says so and the trail row carries
// `outcome:unstored`, instead of a 200 and a line in a log.
func TestApproverIsToldWhenTheOutcomeIsLost(t *testing.T) {
	st := lostOutcomes{memstore.New()}
	srv, b := stackOver(t, st, hangUpPolicy)
	tool := &gatedTool{started: make(chan struct{}, 4), release: make(chan struct{})}
	close(tool.release) // never waits
	b.Registry().Register(tool)
	h := &harness{t: t, srv: srv, st: st.Memstore}

	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "alice", "role": "approver"}, nil), 201)
	var ag struct {
		Key string `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "bot", "owner": "alice"}, &ag), 201)
	mh := &mcpHarness{harness: h}
	sid := mh.initialize(ag.Key)
	_, out := mh.rpc(ag.Key, sid, "", "tools/call", map[string]any{"name": "slow", "arguments": map[string]any{"why": "parked"}})
	sc := out["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["status"] != "pending_approval" {
		t.Fatalf("park: %v", sc)
	}
	callID := sc["call_id"].(string)

	var refusal map[string]any
	resp := h.do("POST", "/api/approvals/"+callID+"/approve", adminKey, map[string]any{}, &refusal)
	h.want(resp, 503)
	if msg, _ := refusal["error"].(string); !strings.Contains(msg, "could not be stored") || !strings.Contains(msg, "executed") {
		t.Fatalf("the approver must be told what happened: %v", refusal)
	}
	evs, _ := st.ListAudit(context.Background(), 100)
	var row string
	for _, e := range evs {
		if e.Action == broker.ActionApprovalGranted {
			row = e.Detail
		}
	}
	if !strings.Contains(row, "outcome:unstored") || !strings.Contains(row, "status:executed") {
		t.Fatalf("the trail must say the outcome was not stored: %q", row)
	}
	// The call cannot be decided twice, and the chain has what ran.
	h.want(h.do("POST", "/api/approvals/"+callID+"/approve", adminKey, map[string]any{}, nil), 404)
	chain, _ := st.ListChain(context.Background(), 0)
	if last := chain[len(chain)-1].Action; last != broker.ActionToolCallExecuted {
		t.Fatalf("last chain row = %s", last)
	}
}
