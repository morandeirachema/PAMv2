package ocsf

import (
	"testing"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 31: a delegated bearer is created when issued and deleted when
// revoked or expired; none of the three is a finding.
func TestDelegationActivities(t *testing.T) {
	for action, want := range map[string]int{store.ActionDelegationIssued: 1, store.ActionDelegationRevoked: 4, store.ActionDelegationExpired: 4} {
		m := Map([]store.AuditEvent{{ID: 1, Actor: "orch", Action: action}}, "pamvmcp")[0]
		if m["class_uid"] != ClassAPIActivity || m["activity_id"] != want || IsFinding(action) {
			t.Fatalf("%s: %v", action, m)
		}
	}
}
