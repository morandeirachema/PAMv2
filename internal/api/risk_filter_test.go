package api_test

import (
	"context"
	"net/http"
	"testing"

	"github.com/morandeirachema/pamv2/internal/analytics"
	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/store"
)

// TestFindingsFilteredByWhatTheyAre is PAMv2's Phase 13: the findings of the
// one engine, people's and agents' in one list, are filtered by actor,
// signal, theme, ATT&CK technique and tactic, NIST control and review
// standing; the catalog by the same; a filter that names nothing real is a
// 400, and no filter is every finding, as before.
func TestFindingsFilteredByWhatTheyAre(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	ctx := context.Background()
	for _, ev := range []store.AuditEvent{
		{Actor: "mallory", Action: "breakglass.access"},
		{Actor: "bot", Action: "broker.tool_call.denied", Detail: "call:a"},
		{Actor: "bot", Action: "broker.result.redacted", Detail: "call:b"},
	} {
		if err := st.AppendAudit(ctx, &ev); err != nil {
			t.Fatal(err)
		}
	}
	actors := func(query string) []string {
		t.Helper()
		code, body := do(t, srv, http.MethodGet, "/api/analytics/risk"+query, testAPIKey, nil)
		if code != http.StatusOK {
			t.Fatalf("%s: %d %s", query, code, body)
		}
		var out []string
		for _, f := range jsonMap(t, body)["findings"].([]any) {
			out = append(out, f.(map[string]any)["actor"].(string))
		}
		return out
	}
	same := func(got []string, want ...string) bool {
		if len(got) != len(want) {
			return false
		}
		for i := range want {
			if got[i] != want[i] {
				return false
			}
		}
		return true
	}
	for query, want := range map[string][]string{
		"":                               {"mallory", "bot"},
		"?actor=BOT":                     {"bot"},
		"?signal=result_redacted":        {"bot"},
		"?theme=indicator_of_compromise": {"bot"},
		"?technique=T1078":               {"mallory"},
		"?technique=T1078.004":           {"mallory"},
		"?tactic=TA0006":                 {"bot"},
		"?nist=sc-28":                    {"bot"},
		"?review=none":                   {"mallory", "bot"},
		"?review=confirmed":              {},
		"?signal=break_glass&actor=bot":  {},
	} {
		got := actors(query)
		if want == nil {
			want = []string{}
		}
		if !same(got, want...) && !(len(got) == 0 && len(want) == 0) {
			t.Errorf("%q: got %v, want %v", query, got, want)
		}
	}
	for _, bad := range []string{"?signal=nope", "?theme=nope", "?review=maybe"} {
		if code, _ := do(t, srv, http.MethodGet, "/api/analytics/risk"+bad, testAPIKey, nil); code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", bad, code)
		}
	}
	code, body := do(t, srv, http.MethodGet, "/api/analytics/signals?nist=SC-5", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("signals: %d", code)
	}
	signals := jsonMap(t, body)["signals"].([]any)
	if len(signals) != 1 || signals[0].(map[string]any)["name"] != "agent_limits" {
		t.Fatalf("signals for SC-5: %v", signals)
	}
}
