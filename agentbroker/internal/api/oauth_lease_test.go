package api_test

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
)

// TestRefreshLeaseOutlastsARefresh (gap G56): the lease that serialises the
// refreshes of an OAuth login lasts longer than everything done under it,
// whatever the operator makes the token request's timeout: the request, and
// then the swap of a rotated token into the vault. A lease that lapsed first
// would let a second replica present the refresh token the first has already
// spent, and a server that rotates them ends the consent. And a call waits
// for another replica's refresh as long as that refresh may take.
func TestRefreshLeaseOutlastsARefresh(t *testing.T) {
	for _, request := range []time.Duration{0, time.Second, 30 * time.Second, 45 * time.Second, 2 * time.Minute, 10 * time.Minute} {
		bound := request
		if bound == 0 {
			bound = 10 * time.Second // the minter's default
		}
		if lease := api.RefreshLeaseFor(request); lease <= bound+broker.SettleTimeout {
			t.Errorf("a token request may take %v and the swap %v more; the lease lasts %v", bound, broker.SettleTimeout, lease)
		}
		if wait := api.RefreshWaitFor(request); wait < bound {
			t.Errorf("a token request may take %v; a call waits %v for it", bound, wait)
		}
	}
}

// TestSlowTokenEndpoint: with a token endpoint that takes its time and every
// access token expired, calls on two replicas queue behind one refresh each
// and none of them fails; the server refused no token request and the consent
// is alive afterwards.
func TestSlowTokenEndpoint(t *testing.T) {
	r := newLoginRig(t, false, func(o *api.Options) { o.Upstream = mcp.ClientConfig{AllowHTTP: true, Timeout: 5 * time.Second} })
	a := r.mcpHarness
	b := loginReplica(t, a)
	r.connect(r.tid, nil, "acct")
	a.want(a.do("POST", fmt.Sprintf("/api/targets/%d/pin", r.tid), adminKey, nil, nil), 200)
	query := map[string]any{"sql": "select 1"}
	if res := call(a, a.botKey, "notes__query", query); res["status"] != "executed" {
		t.Fatalf("before: %v", res)
	}
	r.as.ExpireAccess()
	r.as.SetTokenDelay(400 * time.Millisecond)
	var wg sync.WaitGroup
	results := make(chan string, 6)
	for i := range 6 {
		h := a
		if i%2 == 1 {
			h = b
		}
		sid := h.initialize(a.botKey)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, out := h.rpc(a.botKey, sid, "", "tools/call", map[string]any{"name": "notes__query", "arguments": query})
			status := "no answer"
			if out != nil && out["result"] != nil {
				sc := out["result"].(map[string]any)["structuredContent"].(map[string]any)
				status = fmt.Sprint(sc["status"], " ", sc["reason"])
			}
			results <- status
		}()
	}
	wg.Wait()
	close(results)
	r.as.SetTokenDelay(0)
	for status := range results {
		if status != "executed <nil>" {
			t.Fatalf("a call behind a slow refresh ended %q", status)
		}
	}
	for _, req := range r.as.Requests() {
		if !req.OK {
			t.Fatalf("the server refused a token request: %+v", req)
		}
	}
	if r.as.LiveRefresh() != 1 {
		t.Fatalf("%d live refresh tokens, want the one in the vault", r.as.LiveRefresh())
	}
	r.as.ExpireAccess()
	if res := call(b, a.botKey, "notes__query", query); res["status"] != "executed" {
		t.Fatalf("the consent after the slow refreshes: %v", res)
	}
}

// TestLoginStartSaysWhyWithoutAFrontDoor (gap G59): with the MCP front door
// off there is no agent to reach an upstream, and a login start says so. It
// used to blame PAM_PUBLIC_URL, which the operator may have set correctly.
func TestLoginStartSaysWhyWithoutAFrontDoor(t *testing.T) {
	h := newHarness(t) // the administration API alone: no agents, no broker
	var tgt, e map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "notes", "kind": "mcp", "url": "https://notes.example.internal/mcp"}, &tgt), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/oauth/start", int(tgt["id"].(float64))), adminKey, nil, &e), 409)
	if msg := fmt.Sprint(e["error"]); !strings.Contains(msg, "front door is off") || strings.Contains(msg, "PAM_PUBLIC_URL") {
		t.Fatalf("the refusal: %s", msg)
	}
}
