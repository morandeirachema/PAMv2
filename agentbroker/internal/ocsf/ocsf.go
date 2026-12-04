// Package ocsf maps PAMvMCP's audit trail to the Open Cybersecurity Schema
// Framework for SIEM ingest: every event is an API Activity (class 6003), and
// a refusal-shaped event — a denial, a blocked command, a drifted upstream
// tool, an agent hitting its limits — is a Detection Finding (class 2004)
// instead, so detection engineering keys on the class rather than on PAMvMCP's
// action names.
package ocsf

import (
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// OCSF class ids used.
const (
	ClassAPIActivity      = 6003
	ClassDetectionFinding = 2004
)

// findingExact lists refusal-shaped action names that are findings.
var findingExact = map[string]bool{
	"auth.denied":                       true,
	"command.blocked":                   true,
	"broker.tool_call.denied":           true,
	"broker.tool_call.stopped":          true,
	"broker.approval.refused":           true,
	"broker.approval.denied":            true,
	"broker.tool_call.pending_approval": true,
	"upstream.tools_drifted":            true,
	"upstream.pin_failed":               true,
	"agent.rate_limited":                true,
	"agent.budget_exhausted":            true,
	// Phase 22–29 refusals and detections, named by their constants (gap G49).
	store.ActionInsufficientScope: true,
	store.ActionBootstrapRefused:  true,
	store.ActionAgentSuspended:    true,
	// Phase 33: a request outside an http target's allow list.
	store.ActionHTTPBlocked: true,
	// Phase 64: a rule's budget refused a call; a rule on trial matched one.
	store.ActionRuleBudgetExhausted: true,
	store.ActionPolicyMonitored:     true,
	// Phase 68: the external decision point denied a call, or gave no answer
	// and every call is being refused meanwhile.
	store.ActionDecisionPointDenied:      true,
	store.ActionDecisionPointUnreachable: true,
	// Phase 65: a bound credential without a good proof of its key.
	store.ActionProofRefused: true,
	// Phase 40: a k8s_* call into a namespace its grant does not name.
	store.ActionK8sBlocked: true,
	// Phase 35: a login minted for one call outlived it.
	store.ActionDBRoleDropFailed: true,
	// Phase 36: a rotation that did not complete; the target may need a human.
	store.ActionCredentialRotationFailed: true,
	// Phase 38: a decision link presented that was forged, spent, expired or
	// for a call no longer waiting.
	store.ActionApprovalLinkRefused: true,
	// Phase 67: an answer to a question put to an approver's authenticator
	// that was not the approver's (an ID token that is not the provider's
	// for the request, or that names another subject).
	store.ActionBackchannelRefused: true,
	// Phase 39: the export to the SIEM stopped; detection was blind meanwhile.
	store.ActionSIEMExportFailed: true,
	// Phase 48: an OAuth login toward an upstream that did not complete (a
	// refused consent, a code the server would not exchange, a server that
	// could not be found), and a callback whose state was forged, spent or
	// expired.
	store.ActionOAuthLoginFailed:  true,
	store.ActionOAuthLoginRefused: true,
	// Phase 56: an upstream refused a call for a scope its login lacks.
	store.ActionOAuthScopeChallenged: true,
	// Phase 59: an agent's first use of a tool on a target past its
	// learning period, drift from what it has done.
	store.ActionAgentFirstUse: true,
}

// activityExact names the API Activity of actions the suffix rules below
// would misread: a delegated bearer is created when issued and ends when
// revoked or expired (Phase 31).
var activityExact = map[string]int{
	store.ActionDelegationIssued:  1, // Create
	store.ActionDelegationRevoked: 4, // Delete
	store.ActionDelegationExpired: 4, // Delete
	// Phase 38: decision links minted for a parked call's approvers.
	store.ActionApprovalLinksIssued: 1, // Create
	// Phase 67: a question put to an approver's authenticator, and one that
	// ended without an answer.
	store.ActionBackchannelAsked: 1, // Create
	store.ActionBackchannelEnded: 4, // Delete
	// Phase 43: an evidence pack reads the record.
	store.ActionAuditExport: 2, // Read
	// Phase 48: a login opens a connection to an upstream and its expiry
	// removes one that was never completed.
	store.ActionOAuthLoginStarted:   1, // Create
	store.ActionOAuthLoginCompleted: 1, // Create
	store.ActionOAuthLoginExpired:   4, // Delete
	// Phase 50: a human bound to a subject they sign in with, and unbound.
	store.ActionUserSubjectBound:   1, // Create
	store.ActionUserSubjectUnbound: 4, // Delete
}

// IsFinding reports whether an action maps to a Detection Finding.
func IsFinding(action string) bool {
	return findingExact[action] || strings.HasSuffix(action, ".refused") || strings.HasSuffix(action, ".blocked")
}

// Map renders audit events as OCSF objects in the order given.
func Map(events []store.AuditEvent, product string) []map[string]any {
	out := make([]map[string]any, 0, len(events))
	for _, e := range events {
		out = append(out, one(e, product))
	}
	return out
}

func one(e store.AuditEvent, product string) map[string]any {
	ts := e.TS.UTC()
	base := map[string]any{
		"time":    ts.UnixMilli(),
		"message": e.Action,
		"actor":   map[string]any{"user": map[string]any{"name": e.Actor}},
		"metadata": map[string]any{
			"version":     "1.3.0",
			"product":     map[string]any{"name": product, "vendor_name": "PAMvMCP"},
			"logged_time": ts.Format(time.RFC3339Nano),
			"uid":         e.ID,
		},
		"api":      map[string]any{"operation": e.Action, "request": map[string]any{"data": e.Detail}},
		"unmapped": map[string]any{"detail": e.Detail},
	}
	if IsFinding(e.Action) {
		base["class_uid"], base["class_name"] = ClassDetectionFinding, "Detection Finding"
		base["category_uid"], base["category_name"] = 2, "Findings"
		base["activity_id"], base["activity_name"] = 1, "Create"
		base["severity_id"], base["severity"] = 3, "Medium"
		base["finding_info"] = map[string]any{"title": e.Action, "uid": e.ID, "desc": e.Detail}
		base["type_uid"] = ClassDetectionFinding*100 + 1
		return base
	}
	base["class_uid"], base["class_name"] = ClassAPIActivity, "API Activity"
	base["category_uid"], base["category_name"] = 6, "Application Activity"
	activity := 3 // Update
	switch {
	case activityExact[e.Action] != 0:
		activity = activityExact[e.Action]
	case strings.HasSuffix(e.Action, ".create"), strings.HasSuffix(e.Action, ".executed"), strings.HasSuffix(e.Action, ".pinned"):
		activity = 1 // Create
	case strings.HasSuffix(e.Action, ".delete"):
		activity = 4 // Delete
	case strings.HasSuffix(e.Action, "_read"):
		activity = 2 // Read: a human read recorded output (Phase 32)
	}
	base["activity_id"] = activity
	base["severity_id"], base["severity"] = 1, "Informational"
	base["type_uid"] = ClassAPIActivity*100 + activity
	return base
}
