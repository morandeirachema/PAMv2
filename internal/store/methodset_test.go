package store_test

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/store"
)

// TestStoreMethodSetIsUnchanged pins the size of the composed interface. Store
// is assembled from role interfaces (one per domain) rather than written flat;
// embedding preserves the method set exactly, and this is the assertion that
// says so out loud — a role accidentally dropped from the composition would
// otherwise surface only as a distant compile error in whichever caller used it.
//
// 171, not the count you get by counting declarations in the source: the
// surface has always also carried session.LiveStore and session.StepUpStore,
// whose methods a reader skimming the file does not see. That gap between
// "what the file lists" and "what the interface is" is itself an argument for
// composing it from named roles. Was 149 through Phase 115; Phase 116 added
// VendorStore.UpdateVendorEmail (1) and the new ShareInviteStore role (6);
// Phase 118 added UserStore.UpdateUserIPAllowlist (1); Phase 120 added
// ApprovalStore.{ListDueAccessRequests,SetAccessRequestNextRun,
// StopAccessRequestRecurrence} (3), CheckoutStore.{GetCheckout,
// ExtendCheckout} (2) and the new PasswordHistoryStore role (2); Phase 124
// added MFAStore.{CreateWebAuthnCredential,ListWebAuthnCredentials,
// GetWebAuthnCredentialByCredentialID,UpdateWebAuthnSignCount,
// DeleteWebAuthnCredential,PutWebAuthnChallenge,TakeWebAuthnChallenge} (7);
// Phase 133 added UserStore.UpdateUserDeviceFingerprint (1); Phase 135 added
// CredentialStore.{SetCredentialDoubleLock,ClearCredentialDoubleLock} (2);
// Phase 137 added the new ApprovalInviteStore role (7); Phase 145 added
// CredentialStore.ListCredentialsMeta (1) — deliberately a NEW method, not a
// changed one: ListCredentials itself stays full-fidelity (SecretEnc and all)
// because real internal callers decrypt from its result, and Meta is the
// narrow, display-only sibling for the few callers that do not. Phase 149
// added UserStore.{GetUserByUsername,GetUserByExternalID,UpdateUserActive,
// UpdateUserExternalID} (4) and the new ScimStore role (4). Phase 153 added
// the new EndpointAgentStore role (6). Phase 159 added
// BrokerStore.{SetAgentKeyDisabled,TouchAgentKey,ListAgentKeysByOwner,
// QuarantineAgent,IsAgentQuarantined,ListAgentQuarantine,
// ReleaseAgentQuarantine} (7) — agent-key lifecycle: an AI-agent identity
// could previously only be created or destroyed, never suspended, expired or
// reported as dormant. Phase 167 added
// BrokerStore.{SetAgentKeyBudget,CountAgentToolCallsSince} (2) — the
// cumulative daily call budget, the "how much in total" control the existing
// per-minute rate limit cannot express. Phase 170 added
// BrokerStore.{CreateAgentIdentity,GetAgentIdentity,ListAgentIdentities,
// ListAgentIdentitiesByOwner,SetAgentIdentityOwner,DeleteAgentIdentity} (6) —
// the owner registry for SPIFFE-attested agents, the one fact four-eyes
// approval and the offboarding cascade both needed and neither could read for
// an identity kind that has no agent_keys row. Phase 174 added
// BrokerStore.{SeeAgentIdentity,EnrollAgentIdentity} (2) — the inventory half:
// any workload in the trust domain can authenticate, and until it PAMv1 knew
// only about the ones an admin had typed in; enrolling is how a human claims one
// PAMv1 discovered without losing when it was first seen. Phase 177 REMOVED
// VendorStore.SetVendorDisabled (-1): it read like the control that stops a
// vendor while the control that actually does it is OffboardVendor, which
// disables and revokes every grant atomically. Nothing called the setter, and a
// second, weaker way to half-stop a vendor is exactly the kind of surface an
// operator reaches for by mistake. Phase 189 added
// GrantStore.{GrantsForSubjects,GatedTargetIDs} (2) — the subject-indexed view
// of the grant relation, so "what can this subject reach?" is one query instead
// of two reads per target, and an agent's access can be reviewed rather than
// reconstructed. Phase 193 added GrantStore.ReachGrantSnapshot (1), which
// returns those same two answers from ONE consistent view — reading them
// separately is wrong in one direction whichever order you pick. Phase 209 added
// BrokerStore.CountAgentCallsForTokenSince (1) — the same trail the daily budget
// reads, grouped by the presented token's `jti` instead of by the agent, because
// a ceiling on a single run cannot be keyed on the caller-declared `session:`
// the party being limited chooses for itself. Phase 219 added
// BrokerStore.{ReserveAgentCall,ReleaseAgentCallReservation} (2) — the
// compare-and-spend behind both of those counts, because a count followed by a
// call is a check-then-act and a burst at the boundary over-ran the limit by
// the burst's width (the 2026-08-26 audit's M-3, reservation half). Phase 236
// added UserStore.{GetUserBySlackUserID,UpdateUserSlackUserID} (2) — the Slack
// identity mapping, because the review of Phase 234 found a button click
// became an actor in its own "slack:" namespace that no four-eyes or
// distinct-approver comparison against a PAMv1 username could ever match.
// Phase 250 added GrantStore.{CreateLabelRule,ListLabelRules,DeleteLabelRule}
// (3) — the third authorization path, and the only one that can DENY, so it
// needed rows of its own rather than a flag on a grant that names one target.
// Phase 256 added UserStore.UpdateUserManager (1) — a user's direct manager,
// the one approver a "manager" tier of an approval chain accepts. Phase 266
// added ProbeRuleStore (3) — the block rules a session probe enforces inside
// an operator's logon session on a target. Phase 272 added
// TargetHostKeyStore (3) — the per-target SSH host-key pins. Phase 274 added
// NoteAccessRequest, ShortenAccessRequest, CancelAccessRequest and
// ExpirePendingAccessRequests (4) — approval depth. Phase 275 added
// RestrictionStore (3) — per-subject restriction rules. Phase 281 (the
// review of 274-280) added AuditStore.ExportAuditActions (1) — the reports'
// trail read filtered to the actions they count, so a year-long report no
// longer loads every per-statement row of the year. Phase 290 added
// AuditStore.FindAuditEvents (1) — FindAuditDetail for a caller that must
// read the matching row rather than trust that one exists. Phase 294 added
// LoginSessionStore.DeleteSessionByID (1) — revoke one login, by the id an
// administrator or its owner sees in a list. Phase 295 added
// RecordingCollectionStore (8) — named sets of recordings with their own
// readers. Phase 302 added CredentialSecretVersionStore (4) — the last few
// secrets a credential held, kept encrypted for a restore. Phase 306 added
// AuditStore.AuditActivityByActor (1) — a per-actor row count for the hygiene
// report, made in the store so the window is never loaded. Phase 315 added
// CredentialGroupStore (7) — shared-secret account groups rotated together.
// After PAMv2's Phase 0 (2026-12-05), CheckoutStore.ReopenCheckout (1) — a
// lease closed as the claim to rotate its secret is put back when that
// rotation fails, so the credential is not leased again while the secret
// its holder saw still works. The same review added UserStore.ListUsersNamed
// (1) — the rows that name a person ignoring case, for the controls that
// restrict one — and SSOSubjectStore (3) — which single-sign-on subject holds
// which name, so that a second person presenting it is refused. PAMv2's Phase
// 5 removed BrokerStore (29) with this server's own broker, which gave way to
// the agent broker: its agent keys, budgets, reservations, quarantine,
// identities and resume tokens. BrokerAuditStore (3) stays, to read the chain
// that broker wrote. Its last step added AgentInventoryStore (11): what only
// the agent broker asked of its inventory, before it reads the server's.
// Phase 6 added TrailStore (4): the one trail, the chain library's store side;
// and TrailReadStore (8): how the agent broker reads it; and ReserveAuditIDs,
// which lifts the ids above the agent broker's where its trail joins; and
// SwapSetting, the compare-and-swap the one SIEM stream's lease and cursor use.
// Phase 11 added PersonalTokenStore (5): the tokens a person makes for
// themselves. Phase 12 added LoginSessionStore.TouchSession (1): a login's
// last use, for its idle timeout; and MFARescueStore (4): administrators'
// rescue codes for a lost second factor; and MFARememberStore (2): the
// browsers that may skip a second factor for a while; and SSHLoginKeyStore
// (4): the keys people sign in to the proxy with. Phase 17 added
// SessionIndexStore (1): one search of people's sessions and agents' runs;
// AuditStore.QueryAudit (1): the audit list filtered and paged; and
// TrailStore.ChainAnchor, LastChainBefore and CutTrail (3): retention behind
// a signed anchor. Phase 18 added SharedAccountStore (7): one account,
// vaulted once, attached to many targets. v0.3.1 added
// UserStore.SetUserSignInGroups (1): the groups a person's latest sign-in
// asserted, which a personal token or an SSH key carries. Phase 23 added
// UserStore.UpdateUserGroups and ListUsersInGroup (2): a row's groups changed
// while the row is held, and a group's members; and ScimStore's five for the
// groups a provider manages (CreateScimGroup, GetScimGroup, ListScimGroups,
// UpdateScimGroup, DeleteScimGroup). Phase 26 added RotationNoticeStore (8):
// the addresses told when a credential rotates, and the notices owed to them,
// which the two rotation writes make. Phase 28 added SSHKeyStore (3): each
// target's latest scan of its authorized_keys files, and the keys it found.
// Phase 33 added DirectoryGroupStore (9): the directory side of a request for
// a group, on the request's own row, and the latest reading of each group.
// Phase 34 added MySQLAccountStore (5): the accounts made per session and per
// call on mysql targets, recorded before they are made, beaten while they are
// held, and kept until they are dropped.
// Phase 35 added SSHKeyRemovalStore (5): a request to remove one of those
// keys, its second person's decision, and what the removal did. Finding FZ
// added SetTargetRequireGrant (TargetStore): the only way to open a target the
// store kept closed. Phase 37 added DeletedStore (10): what was deleted and is
// kept, its restore, the two ways it is removed for good, and its envelopes
// for a KEK rotation.
func TestStoreMethodSetIsUnchanged(t *testing.T) {
	const want = 346
	got := reflect.TypeOf((*store.Store)(nil)).Elem().NumMethod()
	if got != want {
		t.Fatalf("store.Store exposes %d methods, want %d — a role interface was dropped from or added to the composition", got, want)
	}
}

// TestContractCallsEveryStoreMethod keeps the docs' "the contract suite
// exercises every Store method" true. Phase 217 made it true; by the
// 2026-10-17 audit one method (UpdateUserManager, Phase 256) had been added
// without a contract case, so memstore and pgstore were never held to the same
// behavior for it. A method counts as exercised when storetest calls it.
func TestContractCallsEveryStoreMethod(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("storetest", "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("storetest sources: %v", err)
	}
	var src strings.Builder
	for _, f := range files {
		b, err := os.ReadFile(f) // #nosec G304 -- the package's own test sources, enumerated by glob
		if err != nil {
			t.Fatal(err)
		}
		src.Write(b)
	}
	ty := reflect.TypeOf((*store.Store)(nil)).Elem()
	var missing []string
	for i := 0; i < ty.NumMethod(); i++ {
		if name := ty.Method(i).Name; !strings.Contains(src.String(), "."+name+"(") {
			missing = append(missing, name)
		}
	}
	if len(missing) > 0 {
		t.Fatalf("%d Store method(s) the storetest contract never calls, so the two backends are not held to one behavior for them: %s",
			len(missing), strings.Join(missing, ", "))
	}
}
