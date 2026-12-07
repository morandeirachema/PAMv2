package ocsf

import (
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestTheAgentBrokersActionsClassifyAsTheyDid (PAMv2's Phase 6): the one
// mapping classifies the agent broker's actions as its own mapping did, but
// for one decision the two programs disagreed on and the server's reason won
// (a call waiting on a person is not a detection), and it names each program
// as it always named itself.
func TestTheAgentBrokersActionsClassifyAsTheyDid(t *testing.T) {
	for _, a := range []string{
		"agent.budget_exhausted",
		"agent.first_use",
		"agent.rate_limited",
		"agent.suspended",
		"approval.backchannel_refused",
		"approval.link_refused",
		"auth.bootstrap_refused",
		"auth.denied",
		"auth.dpop_refused",
		"auth.insufficient_scope",
		"broker.approval.denied",
		"broker.approval.refused",
		"broker.tool_call.denied",
		"broker.tool_call.stopped",
		"command.blocked",
		"credential.rotation_failed",
		"db.role_drop_failed",
		"http.blocked",
		"k8s.blocked",
		"oauth.login_failed",
		"oauth.login_refused",
		"oauth.scope_challenged",
		"policy.budget_exhausted",
		"policy.monitor_matched",
		"policy.pdp_denied",
		"policy.pdp_unreachable",
		"siem.export_failed",
		"upstream.pin_failed",
		"upstream.tools_drifted",
	} {
		if !IsFinding(a) {
			t.Errorf("%s: the agent broker's finding is routine here", a)
		}
	}
	for a, want := range map[string]int{
		"delegation.issued":          1,
		"delegation.revoked":         4,
		"delegation.expired":         4,
		"approval.links_issued":      1,
		"approval.backchannel_asked": 1,
		"approval.backchannel_ended": 4,
		"audit.export":               2,
		"oauth.login_started":        1,
		"oauth.login_completed":      1,
		"oauth.login_expired":        4,
		"user.subject_bound":         1,
		"user.subject_unbound":       4,
		"broker.tool_call.executed":  1,
		"run.result_read":            2,
	} {
		if IsFinding(a) {
			t.Errorf("%s: routine for the agent broker, a finding here", a)
			continue
		}
		if got := Map(Record{Action: a, TS: time.Now()}, Server)["activity_id"]; got != want {
			t.Errorf("%s: activity %v, want %d", a, got, want)
		}
	}
	if IsFinding("broker.tool_call.pending_approval") {
		t.Error("a call waiting on a person is not a detection")
	}
	broker := Map(Record{ID: 7, Action: "auth.denied", Detail: "key:bad", TS: time.Now()}, Product{Name: "pamvmcp 0.1.0", Vendor: "PAMvMCP"})
	md := broker["metadata"].(map[string]any)
	if p := md["product"].(map[string]any); p["name"] != "pamvmcp 0.1.0" || p["vendor_name"] != "PAMvMCP" {
		t.Fatalf("the agent broker's product: %v", p)
	}
	if md["labels"].([]string)[0] != "auth.denied" || broker["message"] != "key:bad" || md["version"] != SchemaVersion {
		t.Fatalf("the shape: %v", broker)
	}
	if p := FromAudit(store.AuditEvent{Action: "authz.denied", TS: time.Now()})["metadata"].(map[string]any)["product"].(map[string]any); p["name"] != "PAMv1" || p["vendor_name"] != "PAMv1" {
		t.Fatalf("the server's product: %v", p)
	}
}
