package api_test

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/review"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// lineageOf reads an agent's lineage as an auditor's client does.
func (h *mcpHarness) lineageOf(id int, query string) api.Lineage {
	h.t.Helper()
	var l api.Lineage
	h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/lineage%s", id, query), adminKey, nil, &l), 200)
	return l
}

type lineageLines []string

func (l lineageLines) sorted() []string { slices.Sort(l); return l }

// TestLineageOfDelegationsThatEnded (PAMv2's Phase 36): a delegation is swept
// from its table once it ends, and the lineage keeps saying what it was, from
// the trail: revoked by whom, or expired; and through whom authority passed.
func TestLineageOfDelegationsThatEnded(t *testing.T) {
	r := newDelegationRig(t)
	hop, first := r.delegate(r.keys["orch"], "worker", 20, "delegate", "list_targets")
	_, second := r.delegate(hop, "helper", 10, "list_targets")
	_, third := r.delegate(r.keys["orch"], "helper", 5, "list_targets")
	r.want(r.do("POST", fmt.Sprintf("/api/delegations/%d/revoke", first), adminKey, map[string]any{"reason": "done"}, nil), 200)

	see := func(agent string) []string {
		out := lineageLines{}
		for _, d := range r.lineageOf(r.ids[agent], "").OnBehalfOf.Delegations {
			if d.IssuedAt == nil || d.ExpiresAt == nil || len(d.Tools) == 0 || d.RootOwner != "olivia" {
				t.Errorf("%s: a delegation without its facts: %+v", agent, d)
			}
			out = append(out, fmt.Sprintf("%d %s %s>%s %s by:%s", d.ID, d.Role, d.Parent, d.Child, d.Status, d.EndedBy))
		}
		return out.sorted()
	}
	want := func(agent string, lines ...string) {
		t.Helper()
		if got, exp := see(agent), lineageLines(lines).sorted(); !slices.Equal(got, exp) {
			t.Errorf("%s: %v, want %v", agent, got, exp)
		}
	}
	revoked := fmt.Sprintf("%d gave orch>worker revoked by:admin", first)
	want("orch", revoked, fmt.Sprintf("%d passed_through worker>helper revoked by:admin", second), fmt.Sprintf("%d gave orch>helper live by:", third))

	// A delegation is held while an agent of its chain cannot act.
	r.want(r.do("POST", fmt.Sprintf("/api/agents/%d/disable", r.ids["helper"]), adminKey, nil, nil), 200)
	want("helper", fmt.Sprintf("%d received worker>helper revoked by:admin", second), fmt.Sprintf("%d received orch>helper held by:", third))
	r.want(r.do("POST", fmt.Sprintf("/api/agents/%d/enable", r.ids["helper"]), adminKey, nil, nil), 200)

	// The table's rows go, as the sweep leaves them; the trail still says it.
	if _, err := api.SweepExpiredDelegations(context.Background(), r.st, time.Now().Add(48*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if left, err := r.st.ListDelegations(context.Background()); err != nil || len(left) != 0 {
		t.Fatalf("the sweep left %v %v", left, err)
	}
	for _, line := range see("orch") {
		if strings.Contains(line, "live") {
			t.Errorf("a delegation that ended reads as live: %s", line)
		}
	}
	if got := see("orch"); len(got) != 3 || !slices.Contains(got, revoked) || !slices.Contains(got, fmt.Sprintf("%d gave orch>helper expired by:", third)) {
		t.Errorf("after the sweep: %v", got)
	}
	want("worker", fmt.Sprintf("%d received orch>worker revoked by:admin", first), strings.Replace(see("orch")[slices.IndexFunc(see("orch"), func(s string) bool { return strings.Contains(s, "passed_through") })], "passed_through", "gave", 1))
	if got := see("h3"); len(got) != 0 {
		t.Errorf("an agent in no chain: %v", got)
	}
}

// TestLineageSaysWhatIsNotOnRecord: an agent whose name another held before it
// is not given that one's past, a rotated key says since when it is in force,
// a grant that admits nothing is said and why, a retired agent reaches
// nothing, and what the record does not hold is said, not guessed.
func TestLineageSaysWhatIsNotOnRecord(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	ctx := context.Background()
	register := func(name string) int {
		var ag struct {
			Agent map[string]any `json:"agent"`
		}
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "alice"}, &ag), 201)
		return int(ag.Agent["id"].(float64))
	}
	var bob map[string]any
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "bob", "role": "approver"}, &bob), 201)
	old := register("twice")
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/owner", old), adminKey, map[string]any{"owner": "bob"}, nil), 200)
	h.want(h.do("DELETE", fmt.Sprintf("/api/agents/%d", old), adminKey, nil, nil), 204)
	id := register("twice")
	l := h.lineageOf(id, "")
	if l.Owner.Name != "alice" || l.Owner.FirstOwner != "alice" || len(l.Owner.Changes) != 0 || l.Agent.SignIn != "key" || l.Agent.KeySince == nil || len(l.NotOnFile) != 0 {
		t.Errorf("an agent under a name used before: %+v %+v %v", l.Owner, l.Agent, l.NotOnFile)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/rotate", id), adminKey, nil, nil), 200)
	if since := h.lineageOf(id, "").Agent.KeySince; since == nil || !since.After(*l.Agent.KeySince) {
		t.Errorf("the key in force since %v, was %v", since, l.Agent.KeySince)
	}

	// A grant past its expiry, before the sweep, admits nothing.
	web, err := h.st.GetTargetByName(ctx, "web-01")
	if err != nil {
		t.Fatal(err)
	}
	past := time.Now().Add(-time.Minute)
	if err := h.st.CreateGrant(ctx, &store.TargetGrant{TargetID: web.ID, Agent: "twice", ExpiresAt: &past}); err != nil {
		t.Fatal(err)
	}
	if l = h.lineageOf(id, ""); len(l.Reach) != 0 || len(l.Refused) != 1 || l.Refused[0].Why != "expired" || l.Refused[0].Target != "web-01" || len(l.Unused) != 0 {
		t.Errorf("an expired grant: %+v %+v %+v", l.Reach, l.Refused, l.Unused)
	}

	// Its owner can no longer act; then it is retired.
	alice, err := h.st.GetUserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	if l = h.lineageOf(id, ""); l.Owner.Accountable || !slices.ContainsFunc(l.Findings, func(f review.Finding) bool { return f.Kind == "agent_orphaned" && f.ID == int64(id) }) {
		t.Errorf("an agent whose owner is gone: %+v %+v", l.Owner, l.Findings)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/retire", id), adminKey, nil, nil), 200)
	if l = h.lineageOf(id, ""); l.Agent.Status != store.AgentRetired || len(l.Reach) != 0 || len(l.Activity.MayCall) != 0 {
		t.Errorf("a retired agent: %+v %+v %+v", l.Agent, l.Reach, l.Activity)
	}

	// An agent the record does not know the making of.
	k := &store.AgentKey{Name: "older", Owner: "bob", TokenHash: "h"}
	if err := h.st.CreateAgentKey(ctx, k); err != nil {
		t.Fatal(err)
	}
	if l = h.lineageOf(int(k.ID), ""); l.Owner.CreatedBy != "" || len(l.NotOnFile) != 1 || !strings.Contains(l.NotOnFile[0], "agent.create") {
		t.Errorf("an agent made before the record: %+v %v", l.Owner, l.NotOnFile)
	}

	// A period is held to the activity map's rule.
	h.want(h.do("GET", fmt.Sprintf("/api/agents/%d/lineage?since=yesterday", id), adminKey, nil, nil), 400)
	h.want(h.do("GET", "/api/users/999999/agents", adminKey, nil, nil), 404)
}
