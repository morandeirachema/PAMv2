package api_test

import (
	"context"
	"encoding/csv"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv1/internal/analytics"
	"github.com/morandeirachema/pamv1/internal/api"
	"github.com/morandeirachema/pamv1/internal/store"
	"github.com/morandeirachema/pamv1/internal/store/memstore"
)

// reviewOf returns the review attached to one actor's finding, or nil.
func reviewOf(t *testing.T, data []byte, actor string) (finding, review map[string]any) {
	t.Helper()
	for _, raw := range jsonMap(t, data)["findings"].([]any) {
		f := raw.(map[string]any)
		if f["actor"] == actor {
			rv, _ := f["review"].(map[string]any)
			return f, rv
		}
	}
	return nil, nil
}

func breakGlass(t *testing.T, st store.Store, actor string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		if err := st.AppendAudit(context.Background(), &store.AuditEvent{Actor: actor, Action: "breakglass.access"}); err != nil {
			t.Fatal(err)
		}
	}
}

// TestAFindingCarriesTheJudgmentMadeOfIt is Phase 307. An auditor reviews a
// finding as expected, with a reason; every later read of that finding says
// who, when and why — and the score, the level and the response level are
// exactly what they were. When the actor then does MORE, the review is still
// shown and is marked stale: it was a judgment of less than is there now.
func TestAFindingCarriesTheJudgmentMadeOfIt(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	breakGlass(t, st, "mallory", 1)
	auditor := seedUser(t, srv, "theo", "auditor")

	_, before := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	f0, rv := reviewOf(t, before, "mallory")
	if f0 == nil || rv != nil {
		t.Fatalf("before any review: finding=%v review=%v", f0, rv)
	}

	status, data := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, map[string]any{
		"actor": "mallory", "status": "expected", "hours": 2,
		"reason": "DR drill   CHG-4411, status:open actor:\"theo\" until:2099-01-01T00:00:00Z",
	})
	if status != http.StatusCreated {
		t.Fatalf("review: %d %s", status, data)
	}

	_, after := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	f1, rv := reviewOf(t, after, "mallory")
	if rv == nil {
		t.Fatalf("the finding carries no review: %s", after)
	}
	// The reason holds text shaped like the row's own fields. It is one
	// quoted value and decides nothing: status, reviewer and expiry are the
	// real ones.
	if rv["status"] != "expected" || rv["by"] != "theo" || rv["score"] != float64(50) || rv["stale"] != false ||
		rv["reason"] != `DR drill CHG-4411, status:open actor:"theo" until:2099-01-01T00:00:00Z` ||
		strings.HasPrefix(rv["until"].(string), "2099") {
		t.Fatalf("review = %v", rv)
	}
	// An annotation: nothing about the finding itself moved.
	for _, k := range []string{"score", "level", "response_score", "response_level"} {
		if f0[k] != f1[k] {
			t.Errorf("%s changed from %v to %v when the finding was reviewed", k, f0[k], f1[k])
		}
	}
	// And it is not filtered out of a level query.
	_, high := do(t, srv, http.MethodGet, "/api/analytics/risk?min_level=high", auditor, nil)
	if f, _ := reviewOf(t, high, "mallory"); f == nil {
		t.Fatalf("a reviewed finding disappeared from min_level=high: %s", high)
	}
	auditHas(t, st, "analytics.review", `actor:"mallory" status:expected score:50 level:high until:`)

	// The actor does more. The review stands, and says it is stale.
	breakGlass(t, st, "mallory", 1)
	_, later := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	f2, rv := reviewOf(t, later, "mallory")
	if f2["score"] != float64(100) || rv == nil || rv["stale"] != true || rv["score"] != float64(50) {
		t.Fatalf("after escalation: finding=%v review=%v", f2, rv)
	}

	// "open" withdraws it.
	if status, data := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, map[string]any{
		"actor": "mallory", "status": "open", "reason": "the drill ended at noon"}); status != http.StatusCreated {
		t.Fatalf("withdraw: %d %s", status, data)
	}
	_, final := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	if _, rv := reviewOf(t, final, "mallory"); rv != nil {
		t.Fatalf("a withdrawn review still stands: %v", rv)
	}
}

// TestWhoMayReviewAndWhat: nobody reviews a finding about themselves, a
// review needs a finding that exists, a real reason and a bounded life, and
// it takes the capability that reads findings.
func TestWhoMayReviewAndWhat(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	auditor := seedUser(t, srv, "theo", "auditor")
	breakGlass(t, st, "theo", 1)
	breakGlass(t, st, "mallory", 1)
	good := func(over map[string]any) map[string]any {
		m := map[string]any{"actor": "mallory", "status": "expected", "reason": "planned failover test"}
		for k, v := range over {
			m[k] = v
		}
		return m
	}

	if status, _ := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, good(map[string]any{"actor": "theo"})); status != http.StatusForbidden {
		t.Fatalf("theo reviewed a finding about theo: %d", status)
	}
	auditHas(t, st, "analytics.review_denied", `actor:"theo" reason:self`)

	for name, body := range map[string]map[string]any{
		"no actor":          good(map[string]any{"actor": ""}),
		"an unknown status": good(map[string]any{"status": "ignore"}),
		"a short reason":    good(map[string]any{"reason": "ok"}),
		"a blank reason":    good(map[string]any{"reason": "            "}),
		"a long reason":     good(map[string]any{"reason": strings.Repeat("x", 501)}),
		"too long a life":   good(map[string]any{"hours": 169}),
		"a negative life":   good(map[string]any{"hours": -1}),
		"an overlong actor": good(map[string]any{"actor": strings.Repeat("a", 257)}),
	} {
		if status, data := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, body); status != http.StatusUnprocessableEntity {
			t.Errorf("%s: %d %s, want 422", name, status, data)
		}
	}
	if status, _ := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, good(map[string]any{"actor": "nobody"})); status != http.StatusNotFound {
		t.Errorf("a review of an actor with no finding: %d, want 404", status)
	}
	user := seedUser(t, srv, "uma", "user")
	if status, _ := do(t, srv, http.MethodPost, "/api/analytics/reviews", user, good(nil)); status != http.StatusForbidden {
		t.Errorf("a plain user reviewed a finding: %d", status)
	}
	// None of the refusals above left a review behind.
	_, data := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	if _, rv := reviewOf(t, data, "mallory"); rv != nil {
		t.Fatalf("a refused request left a review: %v", rv)
	}
	if _, rv := reviewOf(t, data, "theo"); rv != nil {
		t.Fatalf("the refused self-review stands: %v", rv)
	}
}

// TestAReviewExpiresAndIsNotForgedByOtherRows: only an `analytics.review`
// row is a review — a row of another action that merely looks like one, or a
// review row whose time has passed, attaches nothing.
func TestAReviewExpiresAndIsNotForgedByOtherRows(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	breakGlass(t, st, "mallory", 1)
	ctx := context.Background()
	for _, e := range []store.AuditEvent{
		// Mallory's own command line, shaped like a review of herself.
		{Actor: "mallory", Action: "ssh.exec", Detail: `cmd:"x" actor:"mallory" status:expected score:50 until:2099-01-01T00:00:00Z reason:"fine"`},
		// A real review row that expired an hour ago.
		{Actor: "theo", Action: "analytics.review", Detail: `actor:"mallory" status:expected score:50 level:high until:2020-01-01T00:00:00Z reason:"long ago"`},
		// Review rows that do not parse decide nothing.
		{Actor: "theo", Action: "analytics.review", Detail: `actor:"mallory" status:whatever score:50 until:2099-01-01T00:00:00Z reason:"x"`},
		{Actor: "theo", Action: "analytics.review", Detail: `actor:"mallory" status:expected score:fifty until:2099-01-01T00:00:00Z reason:"x"`},
	} {
		if err := st.AppendAudit(ctx, &e); err != nil {
			t.Fatal(err)
		}
	}
	_, data := do(t, srv, http.MethodGet, "/api/analytics/risk", testAPIKey, nil)
	f, rv := reviewOf(t, data, "mallory")
	if f == nil || rv != nil {
		t.Fatalf("finding=%v review=%v, want a finding with no review", f, rv)
	}
}

// TestAReviewIsNotReportedWhenItWasNotRecorded: a review IS its audit row —
// there is no table behind it. So when the row cannot be written the answer
// must not be 201 with a review in it that nobody will ever see again; it is
// 503, as on every path whose record is the point (Phase 308).
func TestAReviewIsNotReportedWhenItWasNotRecorded(t *testing.T) {
	fs := &failAuditStore{Store: memstore.New()}
	srv, _ := newTestServerStoreOpts(t, nil, fs, api.Options{Analytics: analytics.New(analytics.Config{})})
	breakGlass(t, fs, "mallory", 1)
	auditor := seedUser(t, srv, "theo", "auditor")
	fs.fail = true
	status, data := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, map[string]any{
		"actor": "mallory", "status": "expected", "reason": "the quarterly DR drill",
	})
	if status != http.StatusServiceUnavailable {
		t.Fatalf("a review whose row could not be written: %d %s, want 503", status, data)
	}
	fs.fail = false
	_, after := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	if _, rv := reviewOf(t, after, "mallory"); rv != nil {
		t.Fatalf("a review that was refused stands: %v", rv)
	}
}

// TestManyFindingsAreReviewedAtOnce is Phase 312, after BeyondTrust Insights
// 26.11's bulk status update. One request reviews several actors' findings:
// each gets its own analytics.review row at its own score, and each finding
// then carries the review. It is checked whole before anything is written —
// a list naming the caller, or an actor with no finding, records nothing.
func TestManyFindingsAreReviewedAtOnce(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	breakGlass(t, st, "mallory", 1)
	breakGlass(t, st, "eve", 2)
	auditor := seedUser(t, srv, "theo", "auditor")
	review := func(body map[string]any) (int, []byte) {
		t.Helper()
		body["status"], body["reason"] = "expected", "the quarterly DR drill, CHG-4411"
		return do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, body)
	}

	for name, body := range map[string]map[string]any{
		"names the caller":         {"actors": []string{"mallory", "theo"}},
		"an actor with no finding": {"actors": []string{"mallory", "nobody"}},
		"a repeated actor":         {"actors": []string{"mallory", "mallory"}},
		"actor and actors":         {"actor": "eve", "actors": []string{"mallory"}},
		"an empty list":            {"actors": []string{}},
	} {
		if code, data := review(body); code < 400 {
			t.Errorf("a bulk review that %s: %d %s, want a refusal", name, code, data)
		}
	}
	if n := len(auditRows(t, st, "analytics.review")); n != 0 {
		t.Fatalf("a refused bulk review recorded %d rows", n)
	}

	code, data := review(map[string]any{"actors": []string{"mallory", "eve"}})
	if code != http.StatusCreated || jsonMap(t, data)["recorded"] != float64(2) {
		t.Fatalf("a bulk review of two: %d %s", code, data)
	}
	rows := auditRows(t, st, "analytics.review")
	if len(rows) != 2 {
		t.Fatalf("want one analytics.review row per actor, got %d", len(rows))
	}
	_, after := do(t, srv, http.MethodGet, "/api/analytics/risk", auditor, nil)
	for _, actor := range []string{"mallory", "eve"} {
		f, rv := reviewOf(t, after, actor)
		if rv == nil || rv["status"] != "expected" || rv["score"] != f["score"] {
			t.Errorf("%s after the bulk review: finding %v review %v", actor, f, rv)
		}
	}
	// One list may not exceed the bound.
	many := make([]string, 101)
	for i := range many {
		many[i] = "actor-" + strconv.Itoa(i)
	}
	if code, _ := review(map[string]any{"actors": many}); code != http.StatusUnprocessableEntity {
		t.Fatalf("101 actors: status %d, want 422", code)
	}
}

// TestRiskFindingsExportAsASpreadsheet is Phase 312's second half, after
// Insights 26.11's Findings Explorer: GET /api/analytics/risk?format=csv
// gives one row per finding and signal, with the signal's technique,
// meaning and numbered remediation and the review standing on the finding.
// An actor shaped like a formula is neutralised, and the export is on the
// trail.
func TestRiskFindingsExportAsASpreadsheet(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{Analytics: analytics.New(analytics.Config{})})
	breakGlass(t, st, "mallory", 1)
	breakGlass(t, st, "=HYPERLINK(\"http://x\")", 1)
	auditor := seedUser(t, srv, "theo", "auditor")
	if code, data := do(t, srv, http.MethodPost, "/api/analytics/reviews", auditor, map[string]any{
		"actor": "mallory", "status": "confirmed", "reason": "INC-77, being handled",
	}); code != http.StatusCreated {
		t.Fatalf("review: %d %s", code, data)
	}
	code, data := do(t, srv, http.MethodGet, "/api/analytics/risk?format=csv", auditor, nil)
	if code != http.StatusOK {
		t.Fatalf("export: %d %s", code, data)
	}
	rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if err != nil {
		t.Fatalf("not CSV: %v\n%s", err, data)
	}
	if len(rows) != 3 || rows[0][0] != "actor" || rows[0][12] != "remediation" {
		t.Fatalf("header and rows: %v", rows)
	}
	byActor := map[string][]string{}
	for _, r := range rows[1:] {
		byActor[r[0]] = r
	}
	m := byActor["mallory"]
	if m == nil || m[4] != "break_glass" || m[8] == "" || !strings.HasPrefix(m[12], "1. ") || !strings.Contains(m[12], "Verify") || m[13] != "confirmed" || m[14] != "theo" {
		t.Fatalf("mallory's row: %q", m)
	}
	for actor := range byActor {
		if strings.HasPrefix(actor, "=") {
			t.Fatalf("a formula-shaped actor reached the export unneutralised: %q", actor)
		}
	}
	auditHas(t, st, "report.view", "report:risk format:csv")
}
