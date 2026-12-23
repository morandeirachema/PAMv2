package store

import "github.com/morandeirachema/pamv2/internal/auditchain"

// The broker's lifecycle action names live here, in the store package, because
// both the broker (which writes them) and the stores (which aggregate runs by
// them, in Go and in SQL) need the same literal and store cannot import broker.
// broker re-exports them under its own names; nothing else should re-type them.
const (
	ActionToolCallRequested = "broker.tool_call.requested"
	ActionToolCallExecuted  = "broker.tool_call.executed"
	ActionToolCallPending   = "broker.tool_call.pending_approval"
	ActionToolCallDenied    = "broker.tool_call.denied"
	ActionToolCallFailed    = "broker.tool_call.failed"
	ActionToolCallWithdrawn = "broker.tool_call.withdrawn"
	ActionToolCallResumed   = "broker.tool_call.resumed"
	// ActionToolCallStopped is a call an operator's stop refused: the engaged
	// kill switch (Phase 22, gap G41; the agent is told `denied`) or a disabled
	// target (Phase 46; the agent is told `failed`, as for a target it holds
	// no grant on, and the row's reason names the target). The row is not a
	// policy verdict and not the agent's doing, so nothing that counts denials
	// or failures counts it.
	ActionToolCallStopped = "broker.tool_call.stopped"
	// ActionPlanEnded is an approved plan its agent ended before its window
	// did (Phase 58, withdraw_call with the plan's token): no unspent step
	// runs after it.
	ActionPlanEnded = "broker.plan.ended"
	// ActionAgentFirstUse is an agent's first call of a tool on a target,
	// past its learning period (Phase 59): drift from what it has done.
	ActionAgentFirstUse = "agent.first_use"
	// ActionAgentIdle is an agent left unused past the notice threshold
	// (Phase 59); a disable for idleness is agent.disable with reason:idle.
	ActionAgentIdle = "agent.idle"
	// ActionK8sTokenIssued records a per-call service-account token minted
	// through TokenRequest (Phase 60), before it is used.
	ActionK8sTokenIssued = "k8s.token_issued"
	// ActionDBLoginDropped is a per-call SQL Server login a sweep dropped
	// after its call's own drop failed (Phase 60).
	ActionDBLoginDropped  = "db.login_dropped"
	ActionApprovalGranted = "broker.approval.granted"
	ActionApprovalDenied  = "broker.approval.denied"
	ActionApprovalRefused = "broker.approval.refused"
	ActionApprovalExpired = "broker.approval.expired"
	// ActionResultRedacted is the primary-trail row written under the agent
	// when secret-shaped values were removed from a result (Phase 21).
	ActionResultRedacted = "broker.result.redacted"
	// The api layer's refusals, written to the primary trail under the agent.
	// They live here because the risk score (Phase 24) counts them by actor and
	// risk cannot import api; api re-exports the two containment names.
	ActionCommandBlocked = "command.blocked"
	// ActionHTTPBlocked is http_call's twin of command.blocked (Phase 33): a
	// request outside the target's allow list, refused before any connection.
	ActionHTTPBlocked = "http.blocked"
	// ActionK8sBlocked is the k8s_* tools' twin (Phase 40): a call into a
	// namespace the agent's grant on the k8s target does not name, refused
	// before the service-account token is opened.
	ActionK8sBlocked      = "k8s.blocked"
	ActionRateLimited     = "agent.rate_limited"
	ActionBudgetExhausted = "agent.budget_exhausted"
	// ActionSignerRotated is the chain row that hands the head signer over to a
	// new key (Phase 29); the chain library names it, and evidence packs read it.
	ActionSignerRotated = auditchain.ActionSignerRotated
	// The read-only administration MCP surface (Phase 30): every tool call a
	// human's assistant makes, and the refusal when it exceeds the call rate.
	// Here because the rate is counted from these rows by actor.
	ActionAdminMCPToolCall    = "admin_mcp.tool_call"
	ActionAdminMCPRateLimited = "admin_mcp.rate_limited"
)

// RunDecidedActions are the events that settle a parked call, so Pending is
// pending_approval events minus these, never below zero.
var RunDecidedActions = []string{ActionApprovalGranted, ActionApprovalDenied, ActionApprovalExpired, ActionToolCallWithdrawn}

// Phase 19–30 action names (gap G49): every one the api, auth and main write,
// in their one home, so a counter or the OCSF classifier can name them without
// importing api or re-typing the literal.
const (
	ActionAgentCreate        = "agent.create"
	ActionAgentRotate        = "agent.rotate"
	ActionAgentUpdated       = "agent.updated"
	ActionAgentOwnerChanged  = "agent.owner_changed"
	ActionAgentRetired       = "agent.retired"
	ActionAgentKilled        = "agent.killed"
	ActionAgentSuspended     = "agent.suspended"
	ActionKillSwitchEngaged  = "killswitch.engaged"
	ActionKillSwitchReleased = "killswitch.released"
	// Phase 48: an OAuth login toward an upstream. An administrator starts
	// one; the authorization server's callback completes it or fails it; a
	// callback with a state PAMvMCP did not mint, or one spent or expired, is
	// refused; a login nobody completed in time expires; and a refresh token
	// the server rotated is swapped in the vault.
	ActionOAuthLoginStarted   = "oauth.login_started"
	ActionOAuthLoginCompleted = "oauth.login_completed"
	ActionOAuthLoginFailed    = "oauth.login_failed"
	ActionOAuthLoginRefused   = "oauth.login_refused"
	ActionOAuthLoginExpired   = "oauth.login_expired"
	ActionOAuthTokenRotated   = "oauth.token_rotated"
	// Phase 56: an administrator rotated the key PAMvMCP signs its client
	// assertions with, and an upstream answered a call that its login lacks
	// a scope (insufficient_scope): the login records the scopes, and the
	// human it is for connects again with them.
	ActionOAuthClientKeyRotated = "oauth.client_key_rotated"
	ActionOAuthScopeChallenged  = "oauth.scope_challenged"
	// Phase 57: a human stopped one run; an identity provider's Security
	// Event Token was acted on, or refused (a forged, misaddressed, stale or
	// unparseable one).
	ActionRunStopped = "run.stopped"
	// Policy across calls (Phase 64): a rule marked monitor matched a call
	// and decided nothing; a rule's budget refused a call; a run executed a
	// tool whose output is untrusted.
	ActionPolicyMonitored     = "policy.monitor_matched"
	ActionRuleBudgetExhausted = "policy.budget_exhausted"
	ActionRunTainted          = "run.tainted"
	// Phase 68, an external decision point, actor the agent: it denied a
	// call PAMvMCP's own policy did not; it gave no answer about one, which
	// was refused for that.
	ActionDecisionPointDenied      = "policy.pdp_denied"
	ActionDecisionPointUnreachable = "policy.pdp_unreachable"
	// Phase 65: a credential bound to a key arrived without a good proof of
	// possession of it: the wrong scheme, no proof, another key's, one made
	// for another request, a stale one or one used before.
	ActionProofRefused = "auth.dpop_refused"
	// Phase 66: a call that failed for a missing per-user login was answered
	// with a URL to connect it (URL-mode elicitation).
	ActionOAuthLoginElicited = "oauth.login_elicited"
	// Phase 67, approvals on the approver's phone (CIBA), actor `system`: a
	// provider acknowledged a question put to one approver about one parked
	// call; a question ended without an answer (the human refused or let it
	// lapse, the provider refused or failed it, the approver may no longer
	// decide the call); an answer came and was not taken as the approver's
	// (an ID token that is not the provider's for this request, or that
	// names another subject). A decision taken this way is the approver's
	// own row, `via:backchannel`.
	ActionBackchannelAsked   = "approval.backchannel_asked"
	ActionBackchannelEnded   = "approval.backchannel_ended"
	ActionBackchannelRefused = "approval.backchannel_refused"
	ActionSignalReceived     = "signal.received"
	ActionSignalRefused      = "signal.refused"
	// Phase 50: an administrator bound a human to a subject they sign in
	// with at a `delegation: user` issuer, or removed such a binding.
	ActionUserSubjectBound   = "user.subject_bound"
	ActionUserSubjectUnbound = "user.subject_unbound"
	// Phase 52: a human proved a binding by signing in at the issuer, and a
	// sign-in that proved nothing (a forged, spent or expired state, another
	// browser, a refused consent or code, an ID token that is not this
	// sign-in's, a subject another human proved).
	ActionUserSubjectProven = "user.subject_proven"
	ActionSignInRefused     = "signin.refused"
	// Phase 46: a human disabled one target, or enabled it again.
	ActionTargetDisabled         = "target.disabled"
	ActionTargetEnabled          = "target.enabled"
	ActionGrantJITIssued         = "grant.jit_issued"
	ActionGrantReleased          = "grant.released"
	ActionGrantExpired           = "grant.expired"
	ActionUpstreamTokenRefreshed = "upstream.token_refreshed"
	ActionUpstreamTokenFailed    = "upstream.token_failed"
	ActionIssuersReloaded        = "issuers.reloaded"
	ActionIssuersReloadFailed    = "issuers.reload_failed"
	ActionRedactReloaded         = "redact.reloaded"
	ActionRedactReloadFailed     = "redact.reload_failed"
	ActionPolicyEvaluated        = "policy.evaluated"
	ActionPolicySimulated        = "policy.simulated"
	ActionReviewCertified        = "review.certified"
	ActionReviewRevoked          = "review.revoked"
	ActionInsufficientScope      = "auth.insufficient_scope"
	ActionBootstrapRefused       = "auth.bootstrap_refused"
	// ActionAuditExport is an evidence pack taken (Phase 43): who, the
	// period, and the digest of the body that matches the file to the row.
	ActionAuditExport = "audit.export"
)

// Delegation chains (Phase 31): a parent agent minted a delegated bearer for a
// child (actor is the parent), a human revoked one, the sweep removed an
// expired one (actor system).
const (
	ActionDelegationIssued  = "delegation.issued"
	ActionDelegationRevoked = "delegation.revoked"
	ActionDelegationExpired = "delegation.expired"
)

// Session recording (Phase 32): a human read a retained result; a result
// could not be retained (the call had already run); the sweep expired some.
const (
	ActionRunResultRead       = "run.result_read"
	ActionRunResultUnrecorded = "run.result_unrecorded"
	ActionRunResultsExpired   = "run.results_expired"
)

// ActionSSHCertIssued records a per-call SSH user certificate (Phase 34),
// under the agent, before it is presented: principal, serial, key id, expiry
// and the authority's fingerprint, so a login in a host's auth log is traced to
// its call.
const ActionSSHCertIssued = "ssh.cert_issued"

// ActionDBRoleDropFailed (Phase 35): a role minted for one db_query call could
// not be dropped after it; actor `system`. VALID UNTIL still bounds the role.
const ActionDBRoleDropFailed = "db.role_drop_failed"

// Credential rotation on the target (Phase 36), actor the human: a rotation
// started (written fail-closed before the target is touched), it completed
// (the target and the vault hold the new secret, proven by a fresh login), or
// it failed, naming the stage it reached and the state it left the target in.
const (
	ActionCredentialRotationStarted = "credential.rotation_started"
	ActionCredentialRotated         = "credential.rotated"
	ActionCredentialRotationFailed  = "credential.rotation_failed"
)

// Approval channels (Phase 38): signed, single-use decision links were minted
// for the humans a parked call's rule names (actor `system`; never the link),
// and a link was refused before any decision — forged, unknown, spent,
// expired, or for a call no longer waiting (actor `anonymous`; throttled).
const (
	ActionApprovalLinksIssued = "approval.links_issued"
	ActionApprovalLinkRefused = "approval.link_refused"
)

// SIEM streaming (Phase 39), actor `system`: the export to the configured sink
// failed (written at most once a minute while it keeps failing, so the trail
// it exports is never flooded) and recovered after failing. siem.lagging is
// the alert type for an export that fell behind; it is alerted, not trailed.
const (
	ActionSIEMExportFailed    = "siem.export_failed"
	ActionSIEMExportRecovered = "siem.export_recovered"
	ActionSIEMLagging         = "siem.lagging"
)

// The merge of people (PAMv2's Phase 4), actor `operator`: `-merge-people`
// (pam-broker's, pam-server's since Phase 7) moved this program's people into
// the server's table, with the digest of the plan an operator read and
// confirmed.
const ActionPeopleMerged = "people.merged"

// ActionAgentLineageRead (PAMv2's Phase 36), actor the human: they read an
// agent's lineage (`agent:`), or the agents of a person (`person:`), of which
// period.
const ActionAgentLineageRead = "agent.lineage_read"
