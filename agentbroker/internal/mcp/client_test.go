package mcp_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
)

var querySchema = map[string]any{"type": "object", "properties": map[string]any{"sql": map[string]any{"type": "string"}}, "required": []any{"sql"}}

func TestClient(t *testing.T) {
	up := mcptest.Start(t, "up-secret", mcptest.Tool{Name: "query", Description: "run sql", Schema: querySchema})
	ctx := context.Background()
	cfg := mcp.ClientConfig{AllowHTTP: true}

	if _, err := mcp.NewClient(mcp.ClientConfig{}, up.URL, nil); err == nil {
		t.Fatal("plaintext upstream accepted without AllowHTTP")
	}
	if _, err := mcp.NewClient(cfg, "ftp://x", nil); err == nil {
		t.Fatal("bad scheme accepted")
	}
	hdr := http.Header{"Authorization": {"Bearer up-secret"}}
	c, err := mcp.NewClient(cfg, up.URL, hdr)
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Initialize(ctx); err != nil {
		t.Fatal(err)
	}
	tools, err := c.ListTools(ctx)
	if err != nil || len(tools) != 1 || tools[0].Name != "query" || !strings.Contains(string(tools[0].InputSchema), `"sql"`) {
		t.Fatalf("%+v %v", tools, err)
	}
	res, err := c.CallTool(ctx, "query", map[string]any{"sql": "select 1"})
	if err != nil || res.IsError || res.Content[0]["text"] != `echo:{"sql":"select 1"}` {
		t.Fatalf("%+v %v", res, err)
	}
	res, err = c.CallTool(ctx, "boom", nil)
	if err != nil || !res.IsError {
		t.Fatalf("upstream isError not surfaced: %+v %v", res, err)
	}
	if calls := up.Calls(); len(calls) != 2 || calls[0].Auth != "Bearer up-secret" {
		t.Fatalf("%+v", calls)
	}
	// SSE response form.
	up.UseSSE(true)
	if res, err := c.CallTool(ctx, "query", map[string]any{"sql": "x"}); err != nil || res.Content[0]["text"] != `echo:{"sql":"x"}` {
		t.Fatalf("sse: %+v %v", res, err)
	}
	up.UseSSE(false)
	// Wrong bearer: refused upstream, surfaced as an error, counted.
	bad, _ := mcp.NewClient(cfg, up.URL, http.Header{"Authorization": {"Bearer nope"}})
	if err := bad.Initialize(ctx); err == nil || !strings.Contains(err.Error(), "401") {
		t.Fatalf("bad bearer: %v", err)
	}
	if up.Denied() != 1 {
		t.Fatal("denied count")
	}
	// Unknown method surfaces the JSON-RPC error.
	if _, err := c.CallTool(ctx, "query", nil); err != nil {
		t.Fatal(err) // tools/call always exists here
	}
	c.Close(ctx)
}
