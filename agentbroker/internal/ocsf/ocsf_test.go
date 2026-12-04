package ocsf

import (
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

func TestMap(t *testing.T) {
	evs := []store.AuditEvent{
		{ID: 1, TS: time.Now(), Actor: "admin", Action: "target.create", Detail: "x"},
		{ID: 2, TS: time.Now(), Actor: "bot", Action: "broker.tool_call.denied", Detail: "y"},
		{ID: 3, TS: time.Now(), Actor: "admin", Action: "agent.delete", Detail: "z"},
		{ID: 4, TS: time.Now(), Actor: "bot", Action: "command.blocked", Detail: "w"},
	}
	out := Map(evs, "pamvmcp")
	if len(out) != 4 {
		t.Fatal(len(out))
	}
	if out[0]["class_uid"] != ClassAPIActivity || out[0]["activity_id"] != 1 {
		t.Fatalf("%v", out[0])
	}
	if out[1]["class_uid"] != ClassDetectionFinding || out[1]["severity"] != "Medium" {
		t.Fatalf("%v", out[1])
	}
	if out[2]["activity_id"] != 4 || out[3]["class_uid"] != ClassDetectionFinding {
		t.Fatalf("%v %v", out[2], out[3])
	}
	for _, a := range []string{store.ActionInsufficientScope, store.ActionBootstrapRefused, store.ActionAgentSuspended, store.ActionToolCallStopped} {
		if !IsFinding(a) {
			t.Fatalf("%s is a security finding", a)
		}
	}
	if !IsFinding("agent.budget_exhausted") || IsFinding("user.create") {
		t.Fatal("classification")
	}
	// A read of recorded output (Phase 32) is API Activity Read.
	if r := Map([]store.AuditEvent{{ID: 5, TS: time.Now(), Actor: "carol", Action: store.ActionRunResultRead, Detail: "call:x"}}, "pamvmcp")[0]; r["class_uid"] != ClassAPIActivity || r["activity_id"] != 2 || r["type_uid"] != ClassAPIActivity*100+2 {
		t.Fatalf("%v", r)
	}
	// Phase 35: an ephemeral role that outlived its call is a finding.
	if !IsFinding(store.ActionDBRoleDropFailed) {
		t.Fatal("db.role_drop_failed is a security finding")
	}
	// Phase 36: a rotation that did not complete is a finding; one that did,
	// and its start, are API Activity Update.
	if !IsFinding(store.ActionCredentialRotationFailed) || IsFinding(store.ActionCredentialRotated) || IsFinding(store.ActionCredentialRotationStarted) {
		t.Fatal("rotation classification")
	}
	if r := Map([]store.AuditEvent{{ID: 9, TS: time.Now(), Actor: "admin", Action: store.ActionCredentialRotated, Detail: "cred:1"}}, "pamvmcp")[0]; r["class_uid"] != ClassAPIActivity || r["activity_id"] != 3 {
		t.Fatalf("%v", r)
	}
	// Phase 38: a refused decision link is a finding; minting links is Create.
	if !IsFinding(store.ActionApprovalLinkRefused) || IsFinding(store.ActionApprovalLinksIssued) {
		t.Fatal("approval link classification")
	}
	if r := Map([]store.AuditEvent{{ID: 10, TS: time.Now(), Actor: "system", Action: store.ActionApprovalLinksIssued, Detail: "call:x"}}, "pamvmcp")[0]; r["class_uid"] != ClassAPIActivity || r["activity_id"] != 1 {
		t.Fatalf("%v", r)
	}
	// Phase 67: an answer that is not the approver's is a finding; a question
	// asked is Create, and one that ended is Delete.
	if !IsFinding(store.ActionBackchannelRefused) || IsFinding(store.ActionBackchannelAsked) || IsFinding(store.ActionBackchannelEnded) {
		t.Fatal("backchannel classification")
	}
	for action, want := range map[string]int{store.ActionBackchannelAsked: 1, store.ActionBackchannelEnded: 4} {
		if r := Map([]store.AuditEvent{{ID: 12, TS: time.Now(), Actor: "system", Action: action, Detail: "call:x"}}, "pamvmcp")[0]; r["class_uid"] != ClassAPIActivity || r["activity_id"] != want {
			t.Fatalf("%s: %v", action, r)
		}
	}
	// Phase 43: an evidence pack taken reads the record.
	if r := Map([]store.AuditEvent{{ID: 11, TS: time.Now(), Actor: "carol", Action: store.ActionAuditExport, Detail: "from:x"}}, "pamvmcp")[0]; r["class_uid"] != ClassAPIActivity || r["activity_id"] != 2 || IsFinding(store.ActionAuditExport) {
		t.Fatalf("audit.export: %v", r)
	}
	// Phase 39: an export that stopped is a finding; its recovery is not.
	if !IsFinding(store.ActionSIEMExportFailed) || IsFinding(store.ActionSIEMExportRecovered) {
		t.Fatal("siem classification")
	}
	// Phase 40: a k8s_* call outside its grant's namespaces is a finding.
	if !IsFinding(store.ActionK8sBlocked) {
		t.Fatal("k8s.blocked is a security finding")
	}
	// Phase 48: a login that did not complete, and a callback that was refused,
	// are findings; a login started, completed or expired is an activity.
	for action, activity := range map[string]int{store.ActionOAuthLoginStarted: 1, store.ActionOAuthLoginCompleted: 1, store.ActionOAuthLoginExpired: 4, store.ActionOAuthTokenRotated: 3} {
		if r := Map([]store.AuditEvent{{ID: 12, TS: time.Now(), Actor: "admin", Action: action, Detail: "target:notes"}}, "pamvmcp")[0]; r["class_uid"] != ClassAPIActivity || r["activity_id"] != activity || IsFinding(action) {
			t.Fatalf("%s: %v", action, r)
		}
	}
	if !IsFinding(store.ActionOAuthLoginFailed) || !IsFinding(store.ActionOAuthLoginRefused) {
		t.Fatal("a failed or refused login is not a finding")
	}
}
