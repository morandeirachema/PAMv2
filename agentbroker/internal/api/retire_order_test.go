package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// failingRetire is a store whose retirement fails, as a concurrent retire or
// a store outage would make it.
type failingRetire struct{ *memstore.Memstore }

func (failingRetire) RetireAgentKey(context.Context, int64, time.Time) (int, error) {
	return 0, errors.New("store unavailable")
}

// Gap G45: a retirement that fails cancels nothing; the agent's parked call
// is still there to be decided, and a retirement that succeeds withdraws it.
func TestFailedRetireWithdrawsNothing(t *testing.T) {
	h := newMCPHarness(t, killPolicy)
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": "127.0.0.1", "port": 22}, &tgt), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(tgt["id"].(float64))), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid := h.initialize(h.botKey)
	res := callResult(t, mustRPC(h, h.botKey, sid, "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "systemctl restart nginx"}}))
	if res["status"] != "pending_approval" {
		t.Fatalf("park: %v", res)
	}
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	var botID int
	for _, a := range agents {
		if a["name"] == "bot" {
			botID = int(a["id"].(float64))
		}
	}

	b := newBrokerOver(t, h.st, killPolicy).WithApproval(h.st, h.vault, time.Hour)
	s, err := api.New(failingRetire{h.st}, h.vault, h.resolver, api.Options{Version: "test-fail", Agents: h.verifier, Broker: b, SessionKey: []byte("0123456789abcdef0123456789abcdef")})
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(s.Handler())
	t.Cleanup(srv.Close)
	broken := &mcpHarness{harness: &harness{t: t, srv: srv, st: h.st}}
	if resp := broken.do("POST", fmt.Sprintf("/api/agents/%d/retire", botID), adminKey, nil, nil); resp.StatusCode < 500 {
		t.Fatalf("a failed retirement answered %d", resp.StatusCode)
	}
	parked, err := h.st.ListParkedCalls(context.Background(), time.Now())
	if err != nil || len(parked) != 1 {
		t.Fatalf("a failed retirement withdrew the parked call: %d %v", len(parked), err)
	}

	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/retire", botID), adminKey, nil, nil), 200)
	if parked, _ := h.st.ListParkedCalls(context.Background(), time.Now()); len(parked) != 0 {
		t.Fatalf("a retirement left %d parked calls", len(parked))
	}
}
