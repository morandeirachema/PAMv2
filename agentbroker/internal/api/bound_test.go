package api_test

import (
	"context"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
)

// Caller-controlled strings are bounded before they are cached, chained or
// echoed (gap G32): the declared client and the tool name.
func TestCallerStringsBounded(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	big := strings.Repeat("a", 400*1024)
	resp, out := h.rpc(h.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": big, "version": "1"}})
	if resp.StatusCode != 200 || out == nil {
		t.Fatalf("initialize: %d", resp.StatusCode)
	}
	sid := resp.Header.Get("Mcp-Session-Id")
	if _, out = h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": "list_targets", "arguments": map[string]any{}}); out == nil {
		t.Fatal("tools/call failed")
	}
	evs, _ := h.st.ListChain(context.Background(), 0)
	if len(evs) == 0 {
		t.Fatal("no chain rows")
	}
	for _, e := range evs {
		if n := len([]rune(e.Client)); n == 0 || n > mcp.MaxClientLen {
			t.Fatalf("client column %d runes", n)
		}
	}
	_, out = h.rpc(h.botKey, sid, "2025-06-18", "tools/call", map[string]any{"name": strings.Repeat("t", 600*1024), "arguments": map[string]any{}})
	sc := out["result"].(map[string]any)["structuredContent"].(map[string]any)
	if sc["status"] != "failed" || len(sc["tool"].(string)) != 64 {
		t.Fatalf("status=%v tool=%d", sc["status"], len(sc["tool"].(string)))
	}
	evs, _ = h.st.ListChain(context.Background(), 0)
	if last := evs[len(evs)-1]; len(last.Detail) > 1024 {
		t.Fatalf("chain detail %d bytes", len(last.Detail))
	}
}
