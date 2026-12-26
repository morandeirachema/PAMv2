package api_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/store"
)

// callIn runs one request and fails the test on another status.
func callIn(t *testing.T, srv *httptest.Server, method, path, key string, in any, want int) map[string]any {
	t.Helper()
	code, body := do(t, srv, method, path, key, in)
	if code != want {
		t.Fatalf("%s %s: %d %s, want %d", method, path, code, body, want)
	}
	if code == http.StatusNoContent {
		return nil
	}
	return jsonMap(t, body)
}

func idOf(m map[string]any) int64 { return int64(m["id"].(float64)) }

// detailsOf are the details of the rows of one action, the latest first.
func detailsOf(t *testing.T, srv *httptest.Server, action string) []string {
	t.Helper()
	_, body := do(t, srv, http.MethodGet, "/api/audit?limit=500&action="+action, testAPIKey, nil)
	var all []store.AuditEvent
	if err := json.Unmarshal(body, &all); err != nil {
		t.Fatalf("the trail: %v %s", err, body)
	}
	var out []string
	for _, e := range all {
		if e.Action == action {
			out = append(out, e.Detail)
		}
	}
	return out
}

// deletedList is GET /api/deleted, which never holds an envelope.
func deletedList(t *testing.T, srv *httptest.Server, key string, days int) []store.DeletedItem {
	t.Helper()
	code, body := do(t, srv, http.MethodGet, "/api/deleted", key, nil)
	var out struct {
		KeepDays int                 `json:"keep_days"`
		Deleted  []store.DeletedItem `json:"deleted"`
	}
	if err := json.Unmarshal(body, &out); code != http.StatusOK || err != nil || out.KeepDays != days || strings.Contains(string(body), "v2:") {
		t.Fatalf("the list: %d %v %s", code, err, body)
	}
	return out.Deleted
}

var sshTarget = map[string]any{"name": "db-01", "host": "10.0.0.1", "port": 22, "os_type": "linux", "protocol": "ssh"}

// TestADeletionIsFinalByDefault: with PAM_DELETED_KEEP_DAYS unset nothing is
// kept, and the row says what it always said.
func TestADeletionIsFinalByDefault(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{})
	tid := idOf(callIn(t, srv, "POST", "/api/targets", testAPIKey, sshTarget, 201))
	cid := idOf(callIn(t, srv, "POST", "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "pw"}, 201))
	callIn(t, srv, "DELETE", fmt.Sprintf("/api/credentials/%d", cid), testAPIKey, nil, 204)
	callIn(t, srv, "DELETE", fmt.Sprintf("/api/targets/%d", tid), testAPIKey, nil, 204)
	if got := deletedList(t, srv, testAPIKey, 0); len(got) != 0 {
		t.Fatalf("kept, with nothing asked to be: %+v", got)
	}
	if left, _ := st.ListDeletedSecrets(context.Background()); len(left) != 0 {
		t.Fatalf("an envelope outlived a final deletion: %+v", left)
	}
	if a, b := detailsOf(t, srv, "credential.delete"), detailsOf(t, srv, "target.delete"); a[0] != fmt.Sprint(cid) || b[0] != fmt.Sprint(tid) {
		t.Fatalf("the rows: %v %v", a, b)
	}
}

// TestADeletedCredentialComesBack is PAMv2's Phase 37 at the API: a deleted
// credential, target or shared account is out of reach of every route, is
// listed without a secret to whoever could delete it, and comes back with the
// secret it had and without the grants.
func TestADeletedCredentialComesBack(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{DeletedKeepDays: 30})
	ctx := context.Background()
	call := func(method, path, key string, in any, want int) map[string]any {
		t.Helper()
		return callIn(t, srv, method, path, key, in, want)
	}
	reveals := func(cid int64) {
		t.Helper()
		c, err := st.GetCredential(ctx, cid)
		if err != nil || c.RestoredAt == nil {
			t.Fatalf("not shown as unchecked since it came back: %+v %v", c, err)
		}
		if r := call("POST", fmt.Sprintf("/api/credentials/%d/reveal", cid), testAPIKey, map[string]any{"reason": "a test of it"}, 200); r["secret"] != "only-pam-knows" {
			t.Fatalf("the secret restored: %v", r)
		}
	}
	tid := idOf(call("POST", "/api/targets", testAPIKey, sshTarget, 201))
	cid := idOf(call("POST", "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "root", "secret": "only-pam-knows"}, 201))
	call("POST", fmt.Sprintf("/api/targets/%d/grants", tid), testAPIKey, map[string]any{"subject_type": "user", "subject": "carol", "credential_id": cid}, 201)

	call("DELETE", fmt.Sprintf("/api/credentials/%d", cid), testAPIKey, nil, 204)
	items := deletedList(t, srv, testAPIKey, 30)
	if len(items) != 1 || items[0].Kind != "credential" || items[0].Name != "root" || items[0].Target != "db-01" || items[0].DeletedBy == "" {
		t.Fatalf("the list: %+v", items)
	}
	if d := time.Until(items[0].KeepUntil); d < 29*24*time.Hour || d > 31*24*time.Hour {
		t.Fatalf("kept for %s, want 30 days", d)
	}
	id := items[0].ID
	if got := detailsOf(t, srv, "credential.delete"); len(got) != 1 || !strings.HasPrefix(got[0], fmt.Sprintf("%d deleted:%d keep_until:", cid, id)) {
		t.Fatalf("the deletion's row: %v", got)
	}
	for _, path := range []string{"reveal", "checkout", "rotate", "reconcile", "secret"} {
		call("POST", fmt.Sprintf("/api/credentials/%d/%s", cid, path), testAPIKey, map[string]any{"secret": "x", "reason": "a test of it"}, 404)
	}
	for _, key := range []string{seedUser(t, srv, "carol", "user"), seedUser(t, srv, "aud", "auditor")} {
		if got := deletedList(t, srv, key, 30); len(got) != 0 {
			t.Fatalf("listed to somebody who cannot delete it: %+v", got)
		}
		for _, path := range []string{"restore", "removal", "removal/approve", "removal/refuse"} {
			var in map[string]any
			switch path {
			case "restore":
				in = map[string]any{}
			case "removal":
				in = map[string]any{"reason": "a test of it"}
			}
			call("POST", fmt.Sprintf("/api/deleted/%d/%s", id, path), key, in, 404)
		}
	}
	restore := fmt.Sprintf("/api/deleted/%d/restore", id)
	call("POST", restore, testAPIKey, map[string]any{"name": "other"}, 422)
	res := call("POST", restore, testAPIKey, map[string]any{}, 200)
	if lost := res["item"].(map[string]any)["lost"].([]any); len(lost) != 1 || lost[0].(map[string]any)["subject"] != "carol" {
		t.Fatalf("the grants that do not come back: %v", res)
	}
	call("POST", restore, testAPIKey, map[string]any{}, 404)
	reveals(cid)
	if g, _ := st.ListTargetGrants(ctx, tid); len(g) != 0 {
		t.Fatalf("a grant came back: %+v", g)
	}
	if a, b := detailsOf(t, srv, "deleted.restoring"), detailsOf(t, srv, "deleted.restored"); len(a) != 1 || len(b) != 1 || !strings.HasSuffix(b[0], "credentials:1 access_not_restored:1") {
		t.Fatalf("the restore's rows: %v %v", a, b)
	}

	// A target whose name was taken comes back under another, and closed.
	call("DELETE", fmt.Sprintf("/api/targets/%d", tid), testAPIKey, nil, 204)
	restore = fmt.Sprintf("/api/deleted/%d/restore", deletedList(t, srv, testAPIKey, 30)[0].ID)
	call("POST", "/api/targets", testAPIKey, sshTarget, 201)
	if m := call("POST", restore, testAPIKey, map[string]any{}, 409); !strings.Contains(fmt.Sprint(m["error"]), "under another") {
		t.Fatalf("a name taken: %v", m)
	}
	call("POST", restore, testAPIKey, map[string]any{"name": " db"}, 422)
	call("POST", restore, testAPIKey, map[string]any{"name": "db-01-old"}, 200)
	if tg, err := st.GetTarget(ctx, tid); err != nil || tg.Name != "db-01-old" || !tg.RequireGrant {
		t.Fatalf("the target restored: %+v %v", tg, err)
	}
	if got := detailsOf(t, srv, "deleted.restore_failed"); len(got) != 1 {
		t.Fatalf("the restore refused: %v", got)
	}
	reveals(cid)

	// A credential whose target speaks another protocol now.
	ca := idOf(call("POST", "/api/credentials", testAPIKey, map[string]any{"target_id": tid, "username": "zsp", "secret_type": "ssh_ca"}, 201))
	call("DELETE", fmt.Sprintf("/api/credentials/%d", ca), testAPIKey, nil, 204)
	tg, _ := st.GetTarget(ctx, tid)
	tg.Protocol = "postgres"
	if err := st.UpdateTarget(ctx, tg); err != nil {
		t.Fatal(err)
	}
	call("POST", fmt.Sprintf("/api/deleted/%d/restore", deletedList(t, srv, testAPIKey, 30)[0].ID), testAPIKey, map[string]any{}, 409)

	acct := idOf(call("POST", "/api/shared-accounts", testAPIKey, map[string]any{"name": "svc", "username": "svc", "secret": "shared-secret"}, 201))
	call("DELETE", fmt.Sprintf("/api/shared-accounts/%d", acct), testAPIKey, nil, 204)
	items = deletedList(t, srv, testAPIKey, 30)
	if len(items) != 2 || items[0].Kind != "shared_account" || items[0].RefID != acct {
		t.Fatalf("the shared account kept: %+v", items)
	}
	call("POST", fmt.Sprintf("/api/deleted/%d/restore", items[0].ID), testAPIKey, map[string]any{}, 200)
	if a, err := st.GetSharedAccount(ctx, acct); err != nil || a.SecretEnc == "" || a.RestoredAt == nil {
		t.Fatalf("the shared account restored: %+v %v", a, err)
	}
}

// TestADeletedCredentialIsGoneForGoodByTwo: before its date an item is removed
// only on one administrator's request and another person's approval; past its
// date the sweep removes it, on record first.
func TestADeletedCredentialIsGoneForGoodByTwo(t *testing.T) {
	srv, st := newTestServerOpts(t, nil, api.Options{DeletedKeepDays: 7})
	ctx := context.Background()
	ada, bob := seedUser(t, srv, "ada", "admin"), seedUser(t, srv, "bob", "admin")
	tid := idOf(callIn(t, srv, "POST", "/api/targets", ada, sshTarget, 201))
	envelopes := func(want int) {
		t.Helper()
		if all, err := st.ListDeletedSecrets(ctx); err != nil || len(all) != want {
			t.Fatalf("%d envelopes kept (%v), want %d", len(all), err, want)
		}
	}
	keepOne := func() int64 {
		t.Helper()
		cid := idOf(callIn(t, srv, "POST", "/api/credentials", ada, map[string]any{"target_id": tid, "username": "root", "secret": "pw"}, 201))
		callIn(t, srv, "DELETE", fmt.Sprintf("/api/credentials/%d", cid), ada, nil, 204)
		all := deletedList(t, srv, ada, 7)
		if len(all) != 1 || all[0].DeletedBy != "ada" {
			t.Fatalf("kept: %+v", all)
		}
		return all[0].ID
	}
	base := fmt.Sprintf("/api/deleted/%d/removal", keepOne())
	why := map[string]any{"reason": "the host was decommissioned"}
	for _, c := range []struct {
		path, key string
		in        any
		want      int
	}{
		{"/approve", bob, nil, 409}, // nobody asked
		{"/refuse", bob, nil, 409},
		{"", ada, map[string]any{"reason": "no"}, 422},
		{"", ada, why, 200},
		{"", bob, why, 409},
		{"/approve", ada, nil, 403},        // the one who asked
		{"/approve", testAPIKey, nil, 403}, // not a person
		{"/refuse", ada, nil, 200},         // withdrawn
		{"/approve", bob, nil, 409},
		{"", testAPIKey, why, 200},
	} {
		callIn(t, srv, "POST", base+c.path, c.key, c.in, c.want)
	}
	envelopes(1)
	callIn(t, srv, "POST", base+"/approve", bob, nil, 204)
	envelopes(0)

	keepOne()
	handler := srv.Config.Handler.(*api.Server)
	if n := handler.SweepDeleted(ctx, time.Now().Add(6*24*time.Hour)); n != 0 {
		t.Fatalf("%d removed before their date", n)
	}
	envelopes(1)
	if n := handler.SweepDeleted(ctx, time.Now().Add(8*24*time.Hour)); n != 1 {
		t.Fatalf("%d removed past their date, want 1", n)
	}
	envelopes(0)
	for action, want := range map[string]int{"deleted.removal_requested": 2, "deleted.removal_refused": 1, "deleted.removal_approved": 1, "deleted.removed": 1, "deleted.expired": 1} {
		if got := detailsOf(t, srv, action); len(got) != want {
			t.Errorf("%d rows of %s, want %d", len(got), action, want)
		}
	}
}

// TestEveryDeletionSaysWhetherItIsKept reads the source of both halves' APIs:
// a deletion of a target, a credential or a shared account is either an
// administrator's, which goes through keepDeleted, or one of the rollbacks and
// unfinished logins counted below. One that forgot would lose a secret for good.
func TestEveryDeletionSaysWhetherItIsKept(t *testing.T) {
	final := map[string]int{
		"api/credentials.go":        1, // a create rolled back
		"api/shared_accounts.go":    3, // creates rolled back
		"agents/api/oauth_login.go": 6, // logins nobody completed, or that did not take
		"agents/api/handlers.go":    1, // a create the trail could not hold
	}
	call := regexp.MustCompile(`\.(DeleteTarget|DeleteCredential|DeleteSharedAccount)\(`)
	kept, got := 0, map[string]int{}
	for _, dir := range []string{"api", "agents/api"} {
		files, _ := filepath.Glob(filepath.Join("..", filepath.FromSlash(dir), "*.go"))
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f) // #nosec G304 -- the repository's own sources
			if err != nil {
				t.Fatal(err)
			}
			lines := strings.Split(string(src), "\n")
			for i, line := range lines {
				switch {
				case !call.MatchString(line):
				case strings.Contains(lines[max(i-1, 0)], "s.keepDeleted("):
					kept++
				default:
					got[dir+"/"+filepath.Base(f)]++
				}
			}
		}
	}
	if kept != 5 {
		t.Errorf("%d deletions go through keepDeleted, want 5: the server's three and the agent broker's two", kept)
	}
	for f, n := range got {
		if n != final[f] {
			t.Errorf("internal/%s: %d deletions are final, want %d", f, n, final[f])
		}
	}
}
