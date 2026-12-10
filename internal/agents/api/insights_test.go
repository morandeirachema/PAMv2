package api_test

import (
	"context"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/api"
)

// fakeInsights stands in for the server's (internal/api's Insights).
type fakeInsights struct{ asked url.Values }

func (f *fakeInsights) Findings(_ context.Context, q url.Values) (any, error) {
	f.asked = q
	return map[string]any{"findings": []any{map[string]any{"actor": "bot", "score": 25}}}, nil
}

func (f *fakeInsights) Ranking(_ context.Context, limit int) (any, error) {
	return map[string]any{"total": 2, "limit": limit, "subjects": []any{map[string]any{"kind": "person", "name": "root"}, map[string]any{"kind": "agent", "name": "bot"}}}, nil
}

// TestTheAdministrationMCPReadsTheServersFindings is PAMv2's Phase 13: an
// administrator's assistant reads the one engine's findings, filtered, and
// who holds the most privilege, read-only, through the administration MCP
// an administrator turned on; without pam-server's answer the tools say so.
func TestTheAdministrationMCPReadsTheServersFindings(t *testing.T) {
	in := &fakeInsights{}
	h := newMCPHarnessWith(t, adminMCPPolicy, func(o *api.Options) { o.AdminMCP = true; o.ServerInsights = in })
	sid := h.adminInit(adminKey)
	tools := h.adminTools(adminKey, sid)
	for _, want := range []string{"pam___findings", "pam___privilege_ranking"} {
		if !slices.Contains(tools, want) {
			t.Fatalf("%s not listed: %v", want, tools)
		}
	}
	out, msg := h.adminCall(adminKey, sid, "pam___findings", map[string]any{"technique": "T1078", "review": "none"})
	if msg != "" || !strings.Contains(stringOf(out), "bot") || in.asked.Get("technique") != "T1078" || in.asked.Get("review") != "none" {
		t.Fatalf("findings: %v %q, asked %v", out, msg, in.asked)
	}
	out, msg = h.adminCall(adminKey, sid, "pam___privilege_ranking", map[string]any{"limit": 2})
	if msg != "" || !strings.Contains(stringOf(out), "agent") {
		t.Fatalf("ranking: %v %q", out, msg)
	}

	alone := newMCPHarnessWith(t, adminMCPPolicy, func(o *api.Options) { o.AdminMCP = true })
	asid := alone.adminInit(adminKey)
	if _, msg := alone.adminCall(adminKey, asid, "pam___findings", nil); !strings.Contains(msg, "pam-server") {
		t.Fatalf("without the server's answer: %q", msg)
	}
}

func stringOf(v any) string { return fmt.Sprint(v) }
