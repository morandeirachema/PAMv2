package api_test

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestOneSearchOfWhatHappened is PAMv2's Phase 17: GET /api/history lists
// people's sessions and agents' runs from one index, filtered by who, target,
// protocol, outcome, window and recording; an auditor searches everyone's, a
// person without read_audit only their own, and every search is a row of the
// trail. The audit list takes the same kind of filters and pages.
func TestOneSearchOfWhatHappened(t *testing.T) {
	srv, st := newTestServerStore(t)
	ctx := context.Background()
	put := func(actor, action, detail, session string) {
		t.Helper()
		if err := st.AppendAudit(ctx, &store.AuditEvent{Actor: actor, Action: action, Detail: detail, SessionID: session}); err != nil {
			t.Fatal(err)
		}
	}
	put("bob", "session.start", "target:web-01 cred_user:root mode:interactive", "")
	put("bob", "session.record", "target:web-01 file:a.cast", "")
	put("bob", "session.end", "target:web-01", "")
	put("carol", "db.session.start", "target:db-01 db:app cred_user:app", "")
	put("bot", "broker.tool_call.executed", "tool:\"ssh_exec\" call:c1 status:executed session:\"r1\"", "r1")
	code, body := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "bob", "role": "user"})
	if code != http.StatusCreated {
		t.Fatalf("create bob: %d %s", code, body)
	}
	bob := jsonMap(t, body)["token"].(string)
	search := func(key, query string) (int, []map[string]any) {
		t.Helper()
		code, body := do(t, srv, http.MethodGet, "/api/history"+query, key, nil)
		if code != http.StatusOK {
			return code, nil
		}
		var out []map[string]any
		for _, r := range jsonMap(t, body)["records"].([]any) {
			out = append(out, r.(map[string]any))
		}
		return code, out
	}
	if _, all := search(testAPIKey, ""); len(all) != 3 {
		t.Fatalf("an auditor sees people's sessions and agents' runs in one list: %v", all)
	}
	if _, runs := search(testAPIKey, "?kind=agent"); len(runs) != 1 || runs[0]["actor"] != "bot" || runs[0]["protocol"] != "mcp" {
		t.Fatalf("runs: %v", runs)
	}
	if _, rec := search(testAPIKey, "?recorded=true&target=WEB-01"); len(rec) != 1 || rec[0]["outcome"] != "ended" {
		t.Fatalf("recorded sessions on web-01: %v", rec)
	}
	if _, open := search(testAPIKey, "?outcome=open&protocol=postgres"); len(open) != 1 || open[0]["actor"] != "carol" {
		t.Fatalf("open postgres sessions: %v", open)
	}
	if code, _ := search(testAPIKey, "?outcome=sideways"); code != http.StatusBadRequest {
		t.Fatalf("a bad outcome: %d", code)
	}
	// Bob, without read_audit, finds his own sessions and nobody else's.
	if _, mine := search(bob, ""); len(mine) != 1 || mine[0]["actor"] != "bob" {
		t.Fatalf("bob's own: %v", mine)
	}
	for _, q := range []string{"?actor=carol", "?kind=agent"} {
		if code, _ := search(bob, q); code != http.StatusForbidden {
			t.Fatalf("bob searching %s: %d", q, code)
		}
	}
	evs, _ := st.ListAudit(ctx, 100)
	searches := 0
	for _, ev := range evs {
		if ev.Action == "history.search" {
			searches++
		}
	}
	if searches != 7 { // five that answered, two refused
		t.Fatalf("%d searches on record", searches)
	}
	// The audit list, filtered and paged.
	code, body = do(t, srv, http.MethodGet, "/api/audit?actor=bob&action=session.*&limit=2", testAPIKey, nil)
	if code != http.StatusOK || strings.Count(string(body), `"action":"session.`) != 2 || strings.Contains(string(body), "carol") {
		t.Fatalf("the audit list filtered: %d %s", code, body)
	}
	if code, _ := do(t, srv, http.MethodGet, "/api/audit?since=yesterday", testAPIKey, nil); code != http.StatusBadRequest {
		t.Fatalf("a bad since: %d", code)
	}
}
