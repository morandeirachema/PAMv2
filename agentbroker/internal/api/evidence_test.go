package api_test

import (
	"fmt"
	"io"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/evidence"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// mark is a moment strictly between the rows written before it and after.
func mark() time.Time {
	time.Sleep(5 * time.Millisecond)
	m := time.Now().UTC()
	time.Sleep(5 * time.Millisecond)
	return m
}

// TestEvidenceExport proves Phase 43 end to end: a period's pack holds every
// chain row of the period, contiguous, with each call's arguments, the trail,
// the head and the lineage through a signer rotation, signed by the signer in
// force; it verifies offline against the root key archived from the head, and
// two packs whose periods meet link with no row between them; the export is
// recorded with the digest of what left; the posture counts the inventory; no
// secret is in the file.
func TestEvidenceExport(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	var root struct {
		Head    auditchain.SignedHead     `json:"head"`
		Lineage []auditchain.LineageEntry `json:"lineage"`
	}
	h.want(h.do("GET", "/api/audit/head", adminKey, nil, &root), 200) // archived when the instance was set up
	from := mark()

	sid := h.initialize(h.botKey)
	call := func(key, sid, tool string, args map[string]any) {
		t.Helper()
		_, out := h.rpc(key, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		callResult(t, out)
	}
	call(h.botKey, sid, "list_targets", map[string]any{})
	call(h.botKey, sid, "list_credentials", map[string]any{"target": "web-01"})
	rogueSID := h.initialize(h.rogueKey)
	call(h.rogueKey, rogueSID, "list_credentials", map[string]any{"target": "web-01"}) // denied: no rule for rogue

	// The inventory the posture will count: a time-bound grant, a suspended
	// agent, a retired one, a certified finding.
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	ids := map[string]int{}
	for _, a := range agents {
		ids[a["name"].(string)] = int(a["id"].(float64))
	}
	var targets []map[string]any
	h.want(h.do("GET", "/api/targets", adminKey, nil, &targets), 200)
	tid := map[string]int{}
	for _, x := range targets {
		tid[x["name"].(string)] = int(x["id"].(float64))
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", tid["db-01"]), adminKey, map[string]any{"agent": "rogue", "expires_in_minutes": 30, "justification": "incident 7"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/disable", ids["rogue"]), adminKey, nil, nil), 200)
	var old map[string]any
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "old-bot", "owner": "alice"}, &old), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/retire", int(old["agent"].(map[string]any)["id"].(float64))), adminKey, nil, nil), 200)
	var rv struct {
		Findings []map[string]any `json:"findings"`
	}
	h.want(h.do("GET", "/api/reviews", adminKey, nil, &rv), 200)
	certified := false
	for _, f := range rv.Findings {
		if f["kind"] == "grant_standing" && !certified {
			h.want(h.do("POST", fmt.Sprintf("/api/reviews/%s/%d/certify", f["kind"], int(f["id"].(float64))), adminKey, map[string]any{"note": "the deploy bot"}, nil), 200)
			certified = true
		}
	}
	if !certified {
		t.Fatalf("no standing-grant finding to certify: %v", rv.Findings)
	}
	mid := mark()

	// The signer rotates inside the second period; the pack carries the
	// lineage, and the hand-over row.
	h.want(h.do("POST", "/api/audit/signer/rotate", adminKey, nil, nil), 200)
	call(h.botKey, sid, "list_targets", map[string]any{})

	export := func(key string, q url.Values) ([]byte, string, int) {
		t.Helper()
		resp := h.do("GET", "/api/audit/export?"+q.Encode(), key, nil, nil)
		raw, _ := io.ReadAll(resp.Body)
		if resp.StatusCode == 200 && (resp.Header.Get("Content-Type") != "application/json" || !strings.Contains(resp.Header.Get("Content-Disposition"), "attachment; filename=\"pamvmcp-evidence-")) {
			t.Fatalf("headers: %v", resp.Header)
		}
		return raw, resp.Header.Get("X-Evidence-SHA256"), resp.StatusCode
	}
	whole, digest, code := export(adminKey, url.Values{"from": {from.Format(time.RFC3339Nano)}})
	if code != 200 {
		t.Fatalf("export: %d %s", code, whole)
	}
	trust := evidence.Options{Trust: []string{root.Lineage[0].PublicKey}}
	r, err := evidence.Verify(whole, trust)
	if err != nil {
		t.Fatal(err)
	}
	if !r.OK || !r.Anchored {
		t.Fatalf("the pack does not verify: %+v", r.Checks)
	}
	b := r.Body
	// Every chain row since from, contiguous.
	all, _ := h.st.ListChain(t.Context(), 0)
	var want []store.ChainEvent
	for _, ev := range all {
		if !ev.TS.Before(from) {
			want = append(want, ev)
		}
	}
	if len(b.Chain.Rows) != len(want) || b.Chain.Rows[0].ID != want[0].ID || !b.Chain.Verified.OK {
		t.Fatalf("chain rows: %d, want %d", len(b.Chain.Rows), len(want))
	}
	actions := map[string]int{}
	for _, row := range b.Chain.Rows {
		actions[row.Action]++
	}
	// Three allowed calls, requested then executed; the denied one is its
	// denial alone (policy refused it before anything was requested).
	if actions[store.ActionToolCallRequested] != 3 || actions[store.ActionToolCallExecuted] != 3 || actions[store.ActionToolCallDenied] != 1 || actions[store.ActionSignerRotated] != 1 {
		t.Fatalf("chain actions: %v", actions)
	}
	// The arguments behind the calls: four calls, two distinct argument sets.
	if len(b.Arguments) != 2 || len(b.ArgumentsMissing) != 0 {
		t.Fatalf("arguments: %v missing %v", b.Arguments, b.ArgumentsMissing)
	}
	if string(b.Arguments[argsOf(t, b, "list_credentials")]) != `{"target":"web-01"}` {
		t.Fatalf("arguments: %s", b.Arguments)
	}
	// The trail of the period: the grant, the suspension, the retirement, the
	// certification, the rotation.
	trail := map[string]bool{}
	for _, ev := range b.Trail.Rows {
		trail[ev.Action] = true
	}
	for _, a := range []string{"grant.create", "agent.disable", store.ActionAgentRetired, store.ActionReviewCertified, store.ActionSignerRotated} {
		if !trail[a] {
			t.Fatalf("trail lacks %s: %v", a, trail)
		}
	}
	if len(b.Lineage) != 2 || r.SignerKID != b.Lineage[1].KID || b.GeneratedBy != "admin" {
		t.Fatalf("lineage %v, signer %s, by %s", b.Lineage, r.SignerKID, b.GeneratedBy)
	}
	// The posture at export.
	p := b.Posture
	if p.Agents.Total != 3 || p.Agents.Active != 1 || p.Agents.Suspended != 1 || p.Agents.Retired != 1 || p.Agents.KeysWithoutExpiry != 1 ||
		p.Grants.Live != 2 || p.Grants.Standing != 1 || p.Grants.TimeBound != 1 || p.Grants.StandingShare != 0.5 ||
		p.Reviews.Certified != 1 || p.Reviews.Coverage <= 0 || p.Reviews.Coverage >= 1 || p.Targets[store.TargetKindSSH] != 2 {
		t.Fatalf("posture: %+v", p)
	}
	var live evidence.Posture
	h.want(h.do("GET", "/api/posture", adminKey, nil, &live), 200)
	if live.Grants.Standing != p.Grants.Standing || live.Grants.TimeBound != p.Grants.TimeBound || live.Agents != p.Agents || live.Reviews.Open != p.Reviews.Open {
		t.Fatalf("GET /api/posture %+v disagrees with the pack's %+v", live, p)
	}
	// No secret in the file: not the credential, not an agent key.
	for _, secret := range []string{"hunter2", h.botKey, h.rogueKey} {
		if strings.Contains(string(whole), secret) {
			t.Fatalf("a secret is in the pack: %q", secret)
		}
	}

	// The export is recorded with the digest of what left.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit?limit=50", adminKey, nil, &evs), 200)
	recorded := false
	for _, e := range evs {
		if e["action"] == store.ActionAuditExport && e["actor"] == "admin" && strings.Contains(e["detail"].(string), "sha256:"+digest) &&
			strings.Contains(e["detail"].(string), fmt.Sprintf("chain_rows:%d ", len(b.Chain.Rows))) && strings.Contains(e["detail"].(string), "kid:"+r.SignerKID) {
			recorded = true
		}
	}
	if !recorded || len(digest) != 64 {
		t.Fatalf("export not recorded with its digest %q", digest)
	}

	// Two periods that meet: the second links to the first, row for row.
	first, _, _ := export(adminKey, url.Values{"from": {from.Format(time.RFC3339Nano)}, "to": {mid.Format(time.RFC3339Nano)}})
	second, _, _ := export(adminKey, url.Values{"from": {mid.Format(time.RFC3339Nano)}})
	rf, _ := evidence.Verify(first, trust)
	rs, err := evidence.Verify(second, evidence.Options{Trust: trust.Trust, Previous: first})
	if err != nil || !rf.OK || !rs.OK {
		t.Fatalf("adjacent packs: %v %+v %+v", err, rf.Checks, rs.Checks)
	}
	if rf.ChainRows+rs.ChainRows != len(want) || rs.FirstID <= rf.LastID {
		t.Fatalf("the two packs do not partition the period: %d+%d rows, ids ..%d / %d..", rf.ChainRows, rs.ChainRows, rf.LastID, rs.FirstID)
	}
	// The first pack, from before the rotation, verifies against the head
	// archived at set-up as well.
	if r, _ := evidence.Verify(first, evidence.Options{Heads: []auditchain.SignedHead{root.Head}}); !r.OK || !r.Anchored {
		t.Fatalf("anchored by the archived head: %+v", r.Checks)
	}

	// An auditor may export; an agent's key may not; bad periods are refused.
	var aud struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "auditor"}, &aud), 201)
	if _, _, code := export(aud.Token, url.Values{"from": {from.Format(time.RFC3339Nano)}}); code != 200 {
		t.Fatalf("auditor: %d", code)
	}
	if _, _, code := export(h.botKey, url.Values{"from": {from.Format(time.RFC3339Nano)}}); code != 401 {
		t.Fatalf("agent key: %d", code)
	}
	for _, q := range []url.Values{
		{},
		{"from": {"yesterday"}},
		{"from": {from.Format(time.RFC3339Nano)}, "to": {"later"}},
		{"from": {mid.Format(time.RFC3339Nano)}, "to": {from.Format(time.RFC3339Nano)}},
		{"from": {time.Now().Add(time.Hour).UTC().Format(time.RFC3339Nano)}},
	} {
		if _, _, code := export(adminKey, q); code != 400 {
			t.Fatalf("%v: %d", q, code)
		}
	}
	// A period with nothing in it is still a pack, and still verifies.
	empty, _, code := export(adminKey, url.Values{"from": {"2020-01-01T00:00:00Z"}, "to": {"2020-01-02T00:00:00Z"}})
	if r, err := evidence.Verify(empty, trust); code != 200 || err != nil || !r.OK || r.ChainRows != 0 {
		t.Fatalf("empty period: %d %v %+v", code, err, r)
	}
}

// argsOf finds the digest of the first call to tool in the pack.
func argsOf(t *testing.T, b *evidence.Body, tool string) string {
	t.Helper()
	for _, row := range b.Chain.Rows {
		if row.Action == store.ActionToolCallRequested && strings.Contains(row.Detail, tool) {
			i := strings.Index(row.Detail, "args_sha256:")
			return row.Detail[i+len("args_sha256:") : i+len("args_sha256:")+64]
		}
	}
	t.Fatalf("no call to %s", tool)
	return ""
}
