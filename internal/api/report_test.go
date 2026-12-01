package api_test

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv1/internal/api"
	"github.com/morandeirachema/pamv1/internal/store"
	"github.com/morandeirachema/pamv1/internal/store/memstore"
)

// agedStore backdates the inventory by a year, so the unused report judges
// rows a test just created as old enough to have been used — memstore
// stamps every row with the time it was written.
type agedStore struct{ store.Store }

func (a agedStore) ListUsers(ctx context.Context, limit int, after int64) ([]store.User, error) {
	us, err := a.Store.ListUsers(ctx, limit, after)
	for i := range us {
		us[i].CreatedAt = us[i].CreatedAt.AddDate(-1, 0, 0)
	}
	return us, err
}

func (a agedStore) ListTargets(ctx context.Context, limit int, after int64) ([]store.Target, error) {
	ts, err := a.Store.ListTargets(ctx, limit, after)
	for i := range ts {
		ts[i].CreatedAt = ts[i].CreatedAt.AddDate(-1, 0, 0)
	}
	return ts, err
}

// TestReports proves Phase 277's two report routes against a seeded trail:
// the unused report lists the user and target with no use, the connection
// statistics count only opened sessions, the CSV is well-formed, each run is
// audited report.view, bad parameters are 422 and a plain user is refused.
func TestReports(t *testing.T) {
	ctx := context.Background()
	st := agedStore{memstore.New()}
	srv, _ := newTestServerStoreOpts(t, nil, st, api.Options{})
	for _, u := range []string{"alice", "zoe"} {
		if code, d := do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": u, "role": "user"}); code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", u, code, d)
		}
	}
	for _, n := range []string{"web-01", "idle-01"} {
		if code, d := do(t, srv, http.MethodPost, "/api/targets", testAPIKey,
			map[string]any{"name": n, "host": "10.0.0.5", "os_type": "linux", "protocol": "ssh"}); code != http.StatusCreated {
			t.Fatalf("create %s: %d %s", n, code, d)
		}
	}
	for _, e := range []store.AuditEvent{
		{Actor: "alice", Action: "session.start", Detail: "target:web-01 host:\"10.0.0.5\":22 cred_user:root mode:interactive"},
		{Actor: "alice", Action: "rdp.connect", Detail: "target:web-01 cred_user:root recording:x clipboard:deny"},
		{Actor: "zoe", Action: "session.denied", Detail: "target:idle-01 reason:no-grant"},
	} {
		if err := st.AppendAudit(ctx, &e); err != nil {
			t.Fatal(err)
		}
	}

	code, data := do(t, srv, http.MethodGet, "/api/reports/unused?days=30", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("unused: %d %s", code, data)
	}
	body := string(data)
	if !strings.Contains(body, `"username":"zoe"`) || strings.Contains(body, `"username":"alice"`) ||
		!strings.Contains(body, `"name":"idle-01"`) || strings.Contains(body, `"name":"web-01"`) {
		t.Fatalf("unused report = %s", body)
	}
	auditHas(t, st, "report.view", "report:unused days:30")

	code, data = do(t, srv, http.MethodGet, "/api/reports/connections", testAPIKey, nil)
	m := jsonMap(t, data)
	if code != http.StatusOK || m["total"] != float64(2) {
		t.Fatalf("connections: %d %s", code, data)
	}
	if days := m["by_day"].([]any); len(days) < 7 {
		t.Fatalf("a seven-day window must list every day: %v", days)
	}

	since := url.QueryEscape(time.Now().Add(-time.Hour).UTC().Format(time.RFC3339))
	code, data = do(t, srv, http.MethodGet, "/api/reports/connections?format=csv&since="+since, testAPIKey, nil)
	rows, err := csv.NewReader(strings.NewReader(string(data))).ReadAll()
	if code != http.StatusOK || err != nil || len(rows) != 3 || rows[1][2] != "web-01" || rows[2][3] != "rdp" {
		t.Fatalf("csv: %d %q err %v", code, rows, err)
	}
	auditHas(t, st, "report.view", "report:connections format:csv")

	for _, bad := range []string{
		"/api/reports/unused?days=0", "/api/reports/unused?days=367",
		"/api/reports/connections?format=xml", "/api/reports/connections?since=yesterday",
		"/api/reports/connections?since=2020-01-01T00:00:00Z&until=2022-01-01T00:00:00Z",
	} {
		if code, d := do(t, srv, http.MethodGet, bad, testAPIKey, nil); code != http.StatusUnprocessableEntity {
			t.Errorf("%s = %d %s, want 422", bad, code, d)
		}
	}

	code, data = do(t, srv, http.MethodPost, "/api/users", testAPIKey, map[string]any{"username": "op", "role": "user"})
	if code != http.StatusCreated {
		t.Fatalf("create op: %d %s", code, data)
	}
	tok := jsonMap(t, data)["token"].(string)
	for _, p := range []string{"/api/reports/unused", "/api/reports/connections"} {
		if code, _ := do(t, srv, http.MethodGet, p, tok, nil); code != http.StatusForbidden {
			t.Errorf("a plain user on %s = %d, want 403", p, code)
		}
	}
}

// TestTheHygieneReportJudgesAdministratorsThroughTheRealStore is Phase 306
// end to end. The accounts are made through the API, so "administrator" is
// decided by the same role and profile tables sign-in uses: a custom profile
// holding manage_users counts, a plain user does not. The report is audited,
// takes read_audit, and refuses bad parameters.
func TestTheHygieneReportJudgesAdministratorsThroughTheRealStore(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{})
	seedUser(t, srv, "ana", "admin")
	seedUser(t, srv, "uma", "user")
	if code, body := do(t, srv, http.MethodPost, "/api/profiles", testAPIKey,
		map[string]any{"name": "helpdesk", "capabilities": []string{"manage_users"}}); code != http.StatusCreated {
		t.Fatalf("create profile: %d %s", code, body)
	}
	seedUser(t, srv, "pat", "helpdesk")
	// A key minted now is inside the window: left out of the dormant check
	// and counted as not judged.
	if err := st.CreateAgentKey(context.Background(), &store.AgentKey{Name: "fresh-bot", Owner: "ana", TokenHash: "x"}); err != nil {
		t.Fatal(err)
	}

	status, data := do(t, srv, http.MethodGet, "/api/reports/hygiene", testAPIKey, nil)
	if status != http.StatusOK {
		t.Fatalf("hygiene report: %d %s", status, data)
	}
	m := jsonMap(t, data)
	admins := fmt.Sprint(m["administrators"])
	if admins != "[ana pat]" {
		t.Fatalf("administrators = %s, want ana and pat (uma is a plain user)", admins)
	}
	subjects := map[string]string{}
	for _, raw := range m["findings"].([]any) {
		f := raw.(map[string]any)
		subjects[f["id"].(string)] = fmt.Sprint(f["subjects"])
		steps := f["remediation"].([]any)
		if last, _ := steps[len(steps)-1].(string); !strings.HasPrefix(last, "Verify: ") {
			t.Errorf("%v: steps do not end in a verification", f["id"])
		}
	}
	// Neither has enrolled a factor, neither token expires, the test server
	// does not require MFA, and every account above was made with the
	// bootstrap key. Both were created a moment ago, so neither is judged
	// dormant.
	for id, want := range map[string]string{
		"administrator_without_second_factor": "[ana pat]",
		"administrator_token_never_expires":   "[ana pat]",
		"second_factor_not_required":          "[PAM_MFA_REQUIRED]",
		"shared_administrator_key_in_use":     "[bootstrap-admin]",
	} {
		if subjects[id] != want {
			t.Errorf("%s subjects = %q, want %q (all: %v)", id, subjects[id], want, subjects)
		}
	}
	for _, id := range []string{"dormant_administrator", "too_many_administrators", "dormant_agent_key", "disabled_administrator"} {
		if _, raised := subjects[id]; raised {
			t.Errorf("%s was raised: %v", id, subjects[id])
		}
	}
	notJudged := m["not_judged"].(map[string]any)
	if notJudged["dormant_administrator"] != float64(2) || notJudged["dormant_agent_key"] != float64(1) {
		t.Errorf("not_judged = %v", notJudged)
	}
	if len(m["checks"].([]any)) != 8 {
		t.Errorf("checks = %v, want all eight named", m["checks"])
	}
	auditHas(t, st, "report.view", "report:hygiene days:30 administrators:2 findings:4")

	// A limit of one makes two administrators too many.
	_, data = do(t, srv, http.MethodGet, "/api/reports/hygiene?max_admins=1", testAPIKey, nil)
	if !strings.Contains(string(data), `"too_many_administrators"`) {
		t.Errorf("max_admins=1 with two administrators raised nothing: %s", data)
	}

	for _, q := range []string{"days=0", "days=367", "days=x", "max_admins=0", "max_admins=x"} {
		if code, _ := do(t, srv, http.MethodGet, "/api/reports/hygiene?"+q, testAPIKey, nil); code != http.StatusUnprocessableEntity {
			t.Errorf("?%s: %d, want 422", q, code)
		}
	}
	userTok := seedUser(t, srv, "vic", "user")
	if code, _ := do(t, srv, http.MethodGet, "/api/reports/hygiene", userTok, nil); code != http.StatusForbidden {
		t.Errorf("a plain user read the hygiene report: %d", code)
	}
	auditorTok := seedUser(t, srv, "theo", "auditor")
	if code, _ := do(t, srv, http.MethodGet, "/api/reports/hygiene", auditorTok, nil); code != http.StatusOK {
		t.Errorf("an auditor could not read the hygiene report: %d", code)
	}
}
