package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/review"
)

type reviewList struct {
	Findings  []review.Finding `json:"findings"`
	Certified int              `json:"certified"`
	IdleDays  int              `json:"idle_days"`
}

func findingOf(fs []review.Finding, kind string, id int64) *review.Finding {
	for i := range fs {
		if fs[i].Kind == kind && fs[i].ID == id {
			return &fs[i]
		}
	}
	return nil
}

func findingNamed(fs []review.Finding, kind, subject string) *review.Finding {
	for i := range fs {
		if fs[i].Kind == kind && fs[i].Subject == subject {
			return &fs[i]
		}
	}
	return nil
}

// Phase 25, end to end: findings surface from the inventory as it is, a
// certification hides one for a period, a revocation applies its suggestion
// through the inventory's own paths, and an offboarded owner leaves an orphan
// until the agent is retired or re-owned.
func TestAccessReviews(t *testing.T) {
	h := newMCPHarness(t, approvalPolicy)
	ctx := context.Background()
	now := time.Now()
	botID, rogueID := int64(agentID(t, h, "bot")), int64(agentID(t, h, "rogue"))
	var targets []map[string]any
	h.want(h.do("GET", "/api/targets", adminKey, nil, &targets), 200)
	var webID, dbID int64
	for _, tg := range targets {
		switch tg["name"] {
		case "web-01":
			webID = int64(tg["id"].(float64))
		case "db-01":
			dbID = int64(tg["id"].(float64))
		}
	}
	var grants []map[string]any
	h.want(h.do("GET", fmt.Sprintf("/api/targets/%d/grants", webID), adminKey, nil, &grants), 200)
	grantID := int64(grants[0]["id"].(float64))
	list := func(key string) reviewList {
		t.Helper()
		var out reviewList
		h.want(h.do("GET", "/api/reviews", key, nil, &out), 200)
		return out
	}

	// A fresh inventory: two keys that never expire, one standing grant, one
	// target nobody reaches. Nothing is idle yet and no credential is old.
	// And, from the record (Phase 59): the policy's one rule has matched
	// nothing yet, and bot may call ssh_exec and has not.
	rl := list(adminKey)
	if rl.IdleDays != 30 || rl.Certified != 0 || len(rl.Findings) != 6 {
		t.Fatalf("fresh: %+v", rl)
	}
	if ru := findingNamed(rl.Findings, "rule_unmatched", "rule prod-needs-a-human"); ru == nil || ru.ID != api.RuleFindingID("prod-needs-a-human") {
		t.Fatalf("the unmatched rule: %+v", rl.Findings)
	}
	if tu := findingOf(rl.Findings, "tool_unused", botID); tu == nil || !strings.Contains(tu.Evidence, "may call ssh_exec") {
		t.Fatalf("bot's unused tool: %+v", rl.Findings)
	}
	if findingOf(rl.Findings, "key_no_expiry", botID) == nil || findingOf(rl.Findings, "key_no_expiry", rogueID) == nil {
		t.Fatalf("keys without expiry missing: %+v", rl.Findings)
	}
	gs := findingOf(rl.Findings, "grant_standing", grantID)
	if gs == nil || gs.Subject != "bot@web-01" || !strings.Contains(gs.Evidence, "no expiry; granted by admin") {
		t.Fatalf("standing grant: %+v", gs)
	}
	if tu := findingOf(rl.Findings, "target_unreachable", dbID); tu == nil || tu.Subject != "db-01" {
		t.Fatalf("unreachable target: %+v", rl.Findings)
	}

	// Idle: the record says rogue and the grant were last used 40 days ago.
	old := now.Add(-40 * 24 * time.Hour)
	if err := h.st.TouchAgentKey(ctx, rogueID, old); err != nil {
		t.Fatal(err)
	}
	if err := h.st.TouchGrant(ctx, grantID, old); err != nil {
		t.Fatal(err)
	}
	rl = list(adminKey)
	if ai := findingOf(rl.Findings, "agent_idle", rogueID); ai == nil || ai.Subject != "rogue" || ai.Evidence != "last used 40d ago" || ai.Suggest != "retire the agent" {
		t.Fatalf("idle agent: %+v", rl.Findings)
	}
	if gu := findingOf(rl.Findings, "grant_unused", grantID); gu == nil || gu.Evidence != "last used 40d ago" {
		t.Fatalf("unused grant: %+v", rl.Findings)
	}
	if findingOf(rl.Findings, "agent_idle", botID) != nil {
		t.Fatal("bot was never idle")
	}

	// Certify the standing grant: hidden for the period, recorded, counted.
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/grant_standing/%d/certify", grantID), adminKey, map[string]any{"note": strings.Repeat("x", 257)}, nil), 400)
	var cert map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/grant_standing/%d/certify", grantID), adminKey, map[string]any{"note": "bot needs web-01 for the nightly job"}, &cert), 200)
	rl = list(adminKey)
	if findingOf(rl.Findings, "grant_standing", grantID) != nil || rl.Certified != 1 {
		t.Fatalf("certified finding still listed: %+v", rl)
	}
	certs, _ := h.st.ListCertifications(ctx, time.Now())
	if len(certs) != 1 || certs[0].Kind != "grant_standing" || certs[0].SubjectID != grantID || certs[0].By == "" || certs[0].Note != "bot needs web-01 for the nightly job" || certs[0].Until.Before(time.Now().Add(29*24*time.Hour)) {
		t.Fatalf("certification row: %+v", certs)
	}
	// The same grant is still an unused finding (another kind), and revoking
	// that deletes the grant: both findings go, web-01 becomes unreachable.
	var rev map[string]any
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/grant_unused/%d/revoke", grantID), adminKey, nil, &rev), 200)
	if rev["action"] != "grant_deleted" {
		t.Fatalf("revoke grant: %v", rev)
	}
	rl = list(adminKey)
	if findingOf(rl.Findings, "grant_unused", grantID) != nil || findingOf(rl.Findings, "grant_standing", grantID) != nil || rl.Certified != 0 {
		t.Fatalf("grant findings survived the delete: %+v", rl)
	}
	if findingOf(rl.Findings, "target_unreachable", webID) == nil {
		t.Fatal("web-01 should be unreachable now")
	}
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/grant_unused/%d/revoke", grantID), adminKey, nil, nil), 404)

	// Revoke the idle agent: retired through the registry's path.
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/agent_idle/%d/revoke", rogueID), adminKey, nil, &rev), 200)
	if rev["action"] != "agent_retired" {
		t.Fatalf("revoke agent: %v", rev)
	}
	var agents []map[string]any
	h.want(h.do("GET", "/api/agents", adminKey, nil, &agents), 200)
	for _, a := range agents {
		if a["name"] == "rogue" && a["status"] != "retired" {
			t.Fatalf("rogue not retired: %v", a)
		}
	}
	if resp, _ := h.rpc(h.rogueKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-06-18"}); resp.StatusCode != 401 {
		t.Fatalf("retired agent answered %d", resp.StatusCode)
	}
	rl = list(adminKey)
	if findingOf(rl.Findings, "agent_idle", rogueID) != nil || findingOf(rl.Findings, "key_no_expiry", rogueID) != nil {
		t.Fatalf("a retired agent is still reviewed: %+v", rl.Findings)
	}

	// Orphan: carol owns cbot; offboarding carol suspends cbot and makes it an
	// orphan until it is re-owned.
	var carol struct {
		User map[string]any `json:"user"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "carol", "role": "approver"}, &carol), 201)
	var cbot struct {
		Agent map[string]any `json:"agent"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "cbot", "owner": "carol", "expires_in_days": 30}, &cbot), 201)
	cbotID := int64(cbot.Agent["id"].(float64))
	var users []map[string]any
	h.want(h.do("GET", "/api/users", adminKey, nil, &users), 200)
	for _, u := range users {
		if u["username"] == "carol" {
			h.want(h.do("DELETE", fmt.Sprintf("/api/users/%d", int(u["id"].(float64))), adminKey, nil, nil), 200)
		}
	}
	rl = list(adminKey)
	if o := findingOf(rl.Findings, "agent_orphaned", cbotID); o == nil || o.Subject != "cbot" || !strings.Contains(o.Evidence, "owner carol is no longer a user") || !strings.Contains(o.Evidence, "status suspended") {
		t.Fatalf("orphan: %+v", rl.Findings)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/owner", cbotID), adminKey, map[string]any{"owner": "alice"}, nil), 200)
	if rl = list(adminKey); findingOf(rl.Findings, "agent_orphaned", cbotID) != nil {
		t.Fatal("re-owned agent still an orphan")
	}

	// Findings only a human can act on refuse to revoke; unknowns are 404.
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/key_no_expiry/%d/revoke", botID), adminKey, nil, nil), 409)
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/target_unreachable/%d/revoke", dbID), adminKey, nil, nil), 409)
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/nonsense/%d/revoke", dbID), adminKey, nil, nil), 404)
	h.want(h.do("POST", "/api/reviews/agent_idle/999999/certify", adminKey, nil, nil), 404)
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/key_no_expiry/%d/certify", botID), adminKey, nil, nil), 200)

	// The trail names the reviewer and the paths it went through.
	var trail []map[string]any
	h.want(h.do("GET", "/api/audit?limit=200", adminKey, nil, &trail), 200)
	seen := map[string]bool{}
	for _, e := range trail {
		seen[e["action"].(string)] = true
		if e["action"] == "review.revoked" {
			d := e["detail"].(string)
			if !strings.Contains(d, "kind:grant_unused") && !strings.Contains(d, "kind:agent_idle") {
				t.Fatalf("review.revoked detail: %s", d)
			}
		}
	}
	for _, a := range []string{"review.certified", "review.revoked", "grant.delete", "agent.retired"} {
		if !seen[a] {
			t.Fatalf("%s not in the trail", a)
		}
	}

	// Gating: an auditor reads, cannot decide; an agent key is 401.
	var aud struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "aud", "role": "auditor"}, &aud), 201)
	list(aud.Token)
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/key_no_expiry/%d/certify", botID), aud.Token, nil, nil), 403)
	h.want(h.do("POST", fmt.Sprintf("/api/reviews/target_unreachable/%d/revoke", dbID), aud.Token, nil, nil), 403)
	h.want(h.do("GET", "/api/reviews", h.botKey, nil, nil), 401)
}

// Findings for a never-used standing grant and an old credential surface by
// age alone, with the configured periods.
func TestAccessReviewPeriods(t *testing.T) {
	h := newMCPHarnessWith(t, approvalPolicy, nil)
	rl := func() reviewList {
		var out reviewList
		h.want(h.do("GET", "/api/reviews", adminKey, nil, &out), 200)
		return out
	}()
	// The harness's credential was created a moment ago: not old at 90 days.
	for _, f := range rl.Findings {
		if f.Kind == "credential_old" {
			t.Fatalf("fresh credential reported old: %+v", f)
		}
	}
	// A never-used standing grant is a standing finding from the start.
	if findingNamed(rl.Findings, "grant_standing", "bot@web-01") == nil {
		t.Fatalf("standing grant missing: %+v", rl.Findings)
	}
}
