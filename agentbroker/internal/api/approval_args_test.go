package api_test

import (
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
)

// Gap G73, found replaying the 2026 incidents (Phase 61): an approval is
// bound to its arguments, and every row of the call says which.

// TestIncidentApprovalBoundToItsArguments: an approved call executes with
// exactly the arguments it parked with: every row of it carries the same
// digest, and the arguments stored under it are the ones the human saw.
func TestIncidentApprovalBoundToItsArguments(t *testing.T) {
	r := newParkedRig(t, nil)
	token, id := r.park("systemctl restart nginx")
	r.want(r.do("POST", "/api/approvals/"+id+"/approve", r.bob, map[string]any{"reason": "ok"}, nil), 200)
	if res := r.tool(r.botKey, r.sid, "collect_result", map[string]any{"resume_token": token}); res["status"] != "executed" {
		t.Fatalf("collect: %v", res)
	}
	digests := map[string]bool{}
	for _, ev := range mustChain(t, r.mcpHarness) {
		if strings.Contains(ev.Detail, "call:"+id) && ev.Action != broker.ActionApprovalGranted {
			digests[broker.ParseFields(ev.Detail)["args_sha256"]] = true
		}
	}
	want := argsDigest(map[string]any{"target": "prd", "command": "systemctl restart nginx"})
	if len(digests) != 1 || !digests[want] {
		for _, ev := range mustChain(t, r.mcpHarness) {
			if strings.Contains(ev.Detail, "call:"+id) {
				t.Logf("%s %s", ev.Action, broker.ParseFields(ev.Detail)["args_sha256"])
			}
		}
		t.Fatalf("the call's rows carry digests %v, want only %s", digests, want)
	}
	if got := r.ssh.Commands(); len(got) != 1 || got[0] != "systemctl restart nginx" {
		t.Fatalf("the host ran %q", got)
	}
}
