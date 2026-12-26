// Package store defines the persistence contract for the PAM inventory,
// vaulted credentials and the audit trail. The production implementation
// is PostgreSQL (pgstore); memstore backs tests and ephemeral demos.
package store

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auditfmt"
	"github.com/morandeirachema/pamv2/internal/timeframe"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/session"
)

var (
	ErrNotFound = errors.New("store: not found")
	ErrConflict = errors.New("store: already exists")
)

// CredentialAAD is the additional-authenticated-data string that binds a
// vaulted secret to its owning target AND its specific credential row, so a
// ciphertext copied onto another credential (even on the same target) fails to
// decrypt. The API, the session proxy and the rotation/maintenance paths must
// all use the same value or decryption fails. Because it needs the credential's
// ID, a newly created credential is inserted first (to assign the ID) and its
// secret encrypted and stored in a second step.
func CredentialAAD(targetID, credentialID int64) string {
	return fmt.Sprintf("target:%d/cred:%d", targetID, credentialID)
}

// SharedAccountAAD binds a shared account's secret to the account (PAMv2's
// Phase 18): one envelope, opened at every target the account is attached to.
func SharedAccountAAD(accountID int64) string {
	return fmt.Sprintf("shared-account:%d", accountID)
}

// SecretAAD is the AAD c's secret is sealed under, on every side: its
// account's when c is attached to a shared account (PAMv2's Phase 18), its own
// target and row's otherwise, so a credential sealed before opens as it did.
// Every door that opens or seals a credential it holds asks this.
func SecretAAD(c *Credential) string {
	if c.SharedAccountID != nil {
		return SharedAccountAAD(*c.SharedAccountID)
	}
	return CredentialAAD(c.TargetID, c.ID)
}

// Paging bounds for ListAudit. They live here, not in an implementation, because
// they are part of the interface's contract: a caller must be able to reason
// about how many events it will get back without knowing which store it holds.
const (
	// DefaultAuditPage is returned when a caller passes a non-positive limit.
	DefaultAuditPage = 100
	// MaxAuditPage bounds a single read so one call cannot pull an unbounded
	// slice of the audit table into memory. A caller needing more must page with
	// AuditSince.
	MaxAuditPage = 5000
)

// ClampAuditLimit applies the ListAudit limit contract. Both store
// implementations call it rather than each writing the rule out, because the
// bug it fixes was precisely the two of them writing it out differently.
func ClampAuditLimit(limit int) int {
	switch {
	case limit <= 0:
		return DefaultAuditPage
	case limit > MaxAuditPage:
		return MaxAuditPage
	default:
		return limit
	}
}

// KeyMaterialAAD binds a vault-encrypted long-lived key to its name, so a host
// key envelope cannot be swapped in as the CA key (Phase 42).
func KeyMaterialAAD(name string) string { return "keymaterial:" + name }

// KeyMaterial is one named long-lived key held in shared custody (Phase 42): the
// SSH proxy host key and the Zero Standing Privilege CA key. Value is the vault
// envelope of the PEM — never the PEM itself — so the database holds nothing
// usable on its own.
type KeyMaterial struct {
	Name  string `json:"name"`
	Value string `json:"-"` // vault envelope; never serialized
}

// MFAAAD binds a vaulted TOTP secret to its owning user.
func MFAAAD(username string) string {
	return "mfa:" + username
}

// ConfigAAD binds a vault-encrypted configuration setting (e.g. an LDAP bind
// password or an OIDC client secret) to its key.
func ConfigAAD(key string) string {
	return "config:" + key
}

// Target is a machine reachable through the PAM (a future proxy session
// connects to it injecting a vaulted credential just-in-time).
type Target struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	OSType   string `json:"os_type"`  // linux | windows
	Protocol string `json:"protocol"` // ssh | winrm | rdp
	// RequireApproval gates connections behind an approved access request
	// (4-eyes / maintenance-window control, used in OT deployments).
	RequireApproval bool `json:"require_approval"`
	// RequireSessionMFA makes every session to this target require a fresh
	// second factor, not only the one at login (Phase 244). Strictest-wins
	// with PAM_SESSION_MFA and the safe's own flag — see EffectiveSessionMFA.
	RequireSessionMFA bool `json:"require_session_mfa"`
	// RequireReason makes every session to this target start with a typed
	// justification (Phase 301): the door that opens the session must be
	// given one, it is written to the audit trail with the session, and a
	// door that cannot carry one refuses. Either this or
	// PAM_REQUIRE_CONNECT_REASON is enough — see EffectiveConnectReason.
	RequireReason bool `json:"require_reason"`
	// SafeID, when set, places the target in a safe (Phase 17): safe members may
	// connect to every target in the safe. nil means the target is not in a safe.
	SafeID *int64 `json:"safe_id,omitempty"`
	// RequireGrant closes the target to everyone no grant names, whatever
	// PAM_REQUIRE_TARGET_GRANT says (finding FZ). An administrator sets or
	// clears it (SetTargetRequireGrant), and the store sets it, in the same
	// transaction, whenever it deletes what closed the target without anybody
	// acting on that target: an expired grant, a grant scoped to a deleted
	// credential, a deleted safe, a deleted allow label rule. Read it through
	// NeedsGrant.
	RequireGrant bool `json:"require_grant"`
	// RDPClipboard / RDPClipboardAudit tighten the global RDP clipboard policy
	// (PAM_RDP_CLIPBOARD / PAM_RDP_CLIPBOARD_AUDIT) for this one target; ""
	// inherits the global. The effective policy is the STRICTER of the two
	// (allow < readonly < deny; off < meta < full) — a high-sensitivity target
	// may deny what the fleet allows, but no target can loosen a global deny.
	RDPClipboard      string `json:"rdp_clipboard,omitempty"`
	RDPClipboardAudit string `json:"rdp_clipboard_audit,omitempty"`
	// WebLogin is how a web target's vaulted login is made (PAMv2's Phase
	// 30): "basic", "header:<name>" or "form:<path>:<user field>:<password
	// field>" (webproxy.ParseLogin). "" on every other protocol.
	WebLogin string `json:"web_login,omitempty"`
	// Labels is the target's label set in canonical stored form
	// ("env=prod,tier=db", Phase 250) — see labels.go. A label rule whose
	// selector matches this set grants or denies access to the target without
	// naming it, so labels are an authorization input, not a display field.
	// Empty is an unlabelled target, which is every target before Phase 250
	// and which no selector matches.
	Labels string `json:"labels,omitempty"`
	// ApprovalTiers is an ordered approval chain for this target (Phase 256,
	// "manager; approver:2; admin" — see approvaltiers.go); empty inherits the
	// safe's chain, and an empty chain everywhere is the untiered N-of-M count.
	ApprovalTiers string `json:"approval_tiers,omitempty"`
	// Rights is the target's sub-protocol allow-set in canonical form (Phase
	// 270, see rights.go): which of shell/exec/sftp/forward/X11 (SSH) and
	// drive/printer/audio (RDP) a session here may use. Empty is no narrowing
	// — the deployment's switches apply as before.
	Rights string `json:"rights,omitempty"`
	// Critical marks a target whose every connection is worth telling a
	// human about (Phase 277): each opened session raises an alert through
	// the configured channels and an audit row target.critical_connect, and
	// the reports flag it. It changes no authorization decision.
	Critical bool `json:"critical"`
	// Scenario is the target's SEND/EXPECT startup scenario in canonical
	// form (Phase 279, see internal/expect): on a telnet target it is the
	// login dialogue (empty runs the default login/password prompts); on an
	// SSH target it is a scripted first step run in the shell. It may name
	// ${login} and ${password}, never hold a secret itself.
	Scenario  string    `json:"scenario,omitempty"`
	CreatedAt time.Time `json:"created_at"`

	// The agent broker's columns (migration 0078, PAMv2's Phase 5): what its
	// kinds of target need beyond a host and a port, and its stop. Empty on a
	// target the server alone serves, and UpdateTarget leaves them as they are.
	Database string   `json:"database,omitempty"` // a postgres or mssql target's database
	URL      string   `json:"url,omitempty"`      // an mcp, http, kubernetes or winrm target's address
	Allow    []string `json:"allow,omitempty"`    // an http target's allow list
	CA       string   `json:"ca,omitempty"`       // a PEM bundle a TLS target is verified against
	// UserLogin is a target reached only with the session user's own login.
	UserLogin bool `json:"user_login,omitempty"`
	// DisabledAt, DisabledBy and DisabledReason are a person's stop of the
	// target for agents (DisableTarget); nil is not stopped.
	DisabledAt     *time.Time `json:"disabled_at,omitempty"`
	DisabledBy     string     `json:"disabled_by,omitempty"`
	DisabledReason string     `json:"disabled_reason,omitempty"`
}

// NeedsGrant reports whether the target is closed to a person no grant names,
// however few grants it has: it is in a safe, or it requires a grant. Every
// door and the reach view pass this to the access decision (internal/auth), so
// that none of them can read half of it.
func (t *Target) NeedsGrant() bool { return t.SafeID != nil || t.RequireGrant }

// Campaign is an access-certification (attestation) campaign: a point-in-time
// review of who has access to what, so a reviewer certifies or revokes each
// grant (Phase 19 — a SOX / ISO 27001 / NIS2 access-review control).
type Campaign struct {
	ID        int64      `json:"id"`
	Name      string     `json:"name"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	DueAt     *time.Time `json:"due_at,omitempty"`
	Status    string     `json:"status"` // open | closed
	ClosedAt  *time.Time `json:"closed_at,omitempty"`

	// Scope narrows what the campaign snapshots (Phase 68). Empty ScopeKind is
	// the whole estate, which is what every campaign was before — a review of
	// several thousand grants that nobody completes. A scoped one is the review
	// somebody actually runs: this safe, this quarter; or everything this leaver
	// still holds.
	ScopeKind CampaignScope `json:"scope_kind,omitempty"`
	// ScopeSafeID is the safe reviewed when ScopeKind is CampaignScopeSafe: its
	// members, and the grants on every target assigned to it.
	ScopeSafeID *int64 `json:"scope_safe_id,omitempty"`
	// ScopeSubject is the grant holder reviewed when ScopeKind is
	// CampaignScopeSubject — matched against CampaignItem.Subject, so it covers
	// a user and a role alike.
	ScopeSubject string `json:"scope_subject,omitempty"`

	// RecurDays makes this campaign the ANCHOR of a recurring series: every
	// RecurDays a fresh campaign is opened with the same name and scope. Zero is
	// a one-off, which is what every campaign was before.
	//
	// The schedule lives on the anchor and never moves, so there is no invariant
	// about which row in a series carries it: the anchor spawns children, the
	// children are ordinary campaigns, and CLOSING THE ANCHOR ENDS THE SERIES.
	// That last part is the whole stop button — "close the recurring campaign"
	// is what an operator would try first, so it had better be the thing that
	// works.
	RecurDays int `json:"recur_days,omitempty"`
	// NextRunAt is when the anchor next spawns. Nil on a one-off or a child.
	NextRunAt *time.Time `json:"next_run_at,omitempty"`

	// Reviewer is the default reviewer stamped onto every item this campaign
	// snapshots (Phase 69). Empty means unassigned, which is what every campaign
	// was before.
	Reviewer string `json:"reviewer,omitempty"`

	// RemindAt is when the next reminder fires (Phase 70). Nil means no reminder
	// is scheduled — which is the case for a campaign with no due date, since
	// there is nothing to be early for.
	RemindAt *time.Time `json:"remind_at,omitempty"`
}

// CampaignScope is what a campaign reviews.
type CampaignScope string

const (
	// CampaignScopeAll reviews every target grant and safe membership.
	CampaignScopeAll CampaignScope = ""
	// CampaignScopeSafe reviews one safe: its members, and the grants on every
	// target assigned to it.
	CampaignScopeSafe CampaignScope = "safe"
	// CampaignScopeSubject reviews everything one subject holds, anywhere.
	CampaignScopeSubject CampaignScope = "subject"
)

// ValidCampaignScope reports whether s is a scope the snapshot understands. An
// unknown scope must never fall through to "review everything": that silently
// turns a typo into a campaign nobody can complete, which is the failure the
// scope exists to prevent.
func ValidCampaignScope(s CampaignScope) bool {
	switch s {
	case CampaignScopeAll, CampaignScopeSafe, CampaignScopeSubject:
		return true
	}
	return false
}

// CampaignItem is one access grant under review in a campaign. RefID points at
// the underlying grant so a "revoke" decision can delete it. GrantedBy is the
// grant's creator, snapshotted at campaign creation (Phase 46) so the four-eyes
// check — the grantor may not CERTIFY their own grant — needs no live lookup
// and survives the grant's deletion; empty when the creator was never recorded.
type CampaignItem struct {
	ID          int64      `json:"id"`
	CampaignID  int64      `json:"campaign_id"`
	Kind        string     `json:"kind"`   // target_grant | safe_member
	RefID       int64      `json:"ref_id"` // id of the underlying grant/member
	SubjectType string     `json:"subject_type"`
	Subject     string     `json:"subject"`
	Detail      string     `json:"detail"` // human-readable ("grant on target web-01")
	GrantedBy   string     `json:"granted_by,omitempty"`
	Decision    string     `json:"decision"` // pending | certified | revoked
	DecidedBy   string     `json:"decided_by,omitempty"`
	DecidedAt   *time.Time `json:"decided_at,omitempty"`
	// Reviewer is who is EXPECTED to decide this item (Phase 69), seeded from
	// the campaign and reassignable per item. Empty means unassigned.
	//
	// It is ADVISORY, deliberately: it routes work and makes a queue visible, it
	// is not an authorization gate. Anyone holding `approve` can still decide any
	// item, and DecidedBy records who actually did — so accountability comes from
	// the trail rather than from the assignment. Making it binding would add a
	// deadlock (the assigned reviewer leaves, nobody can close the campaign)
	// without adding evidence, since any approver could reassign the item anyway.
	Reviewer string `json:"reviewer,omitempty"`
}

// CredentialDependency declares a consumer of a credential — a Windows Service,
// Scheduled Task or IIS App Pool that logs on with the account — so that when
// the credential is rotated, PAMv1 also updates the consumer over WinRM and the
// rotation does not break production (Phase 17).
type CredentialDependency struct {
	ID           int64  `json:"id"`
	CredentialID int64  `json:"credential_id"`
	Kind         string `json:"kind"` // windows_service | scheduled_task | iis_apppool
	Host         string `json:"host"` // WinRM-reachable host running the consumer
	Port         int    `json:"port"` // WinRM port (0 → 5985)
	Name         string `json:"name"` // service / task / app-pool name
	// ManagementCredentialID names the credential PAMv1 connects to Host WITH in
	// order to update this consumer (Phase 61). 0 means "connect as the rotated
	// account", which is what PAMv1 did before this existed — and what it should
	// rarely do, since reconfiguring a service needs administrative rights on the
	// host that a service account is not supposed to hold.
	ManagementCredentialID int64 `json:"management_credential_id,omitempty"`
}

// Safe is a named container that groups targets and delegates who may access
// them (Phase 17). Membership is an additional grant path alongside per-target
// grants: a member of a target's safe may connect to it.
type Safe struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	// RequireApproval and MinApprovers are the safe's own access policy
	// (Phase 58). They bind every target placed in the safe, so a whole class of
	// systems — the production safe, the OT safe — is governed in one place
	// instead of target by target, which is how a newly onboarded target ends up
	// less protected than its neighbours.
	//
	// The policy is STRICTEST-WINS with the global and per-target settings: a
	// safe can tighten what they allow, never loosen it. MinApprovers is a floor
	// on DISTINCT approvers (dual control); 0 means the safe sets no floor and
	// the global/request value stands.
	RequireApproval bool `json:"require_approval,omitempty"`
	MinApprovers    int  `json:"min_approvers,omitempty"`
	// ApprovalTiers is the safe's ordered approval chain (Phase 256), binding
	// every target in it that sets none of its own.
	ApprovalTiers string `json:"approval_tiers,omitempty"`
	// RequireSessionMFA binds every target in the safe to per-session MFA
	// (Phase 244), strictest-wins exactly like RequireApproval.
	RequireSessionMFA bool `json:"require_session_mfa,omitempty"`
	// Personal (Phase 139) marks the safe private: auth.CanConnectTarget's
	// unconditional admin bypass no longer applies to a target placed here —
	// only the safe's own members, or a principal holding
	// auth.CapUnlimitedVaultAccess, may reach it. Set only at creation
	// (CreateSafe); UpdateSafe in both store implementations deliberately
	// never changes it, the same way it never changes CreatedAt, so a later
	// rename/policy edit cannot silently un-personalize a safe.
	Personal bool `json:"personal,omitempty"`
}

// SafeMember authorizes a subject (a user or a role) on a safe. CanManage marks
// a delegated safe administrator (may add/remove members of that safe).
// CreatedBy records who added the member (Phase 46, four-eyes on certification);
// empty on rows that predate the recording.
type SafeMember struct {
	ID          int64  `json:"id"`
	SafeID      int64  `json:"safe_id"`
	SubjectType string `json:"subject_type"` // user | role
	Subject     string `json:"subject"`
	CanManage   bool   `json:"can_manage"`
	// Permissions (Phase 246) is what the membership confers on every target
	// in the safe — SafePermUse, SafePermRetrieve, SafePermApprove; CanManage
	// stays the right to manage the member list. Nil on a new row means
	// DefaultSafePermissions (use + retrieve, what every membership conferred
	// before Phase 246); an explicitly empty set confers nothing but management.
	Permissions []string `json:"permissions"`
	CreatedBy   string   `json:"created_by,omitempty"`
	// ExpiresAt and TimeFrame bound a standing membership in time (Phase
	// 240), exactly as on TargetGrant — see there.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	TimeFrame string     `json:"time_frame,omitempty"`
}

// AccessRequest is a user's request to connect to a target, subject to approval
// by a different principal (4-eyes). When a target (or global OT policy) requires
// approval, connect paths admit only a requester with an approved, unexpired
// request. Statuses: pending | approved | denied.
type AccessRequest struct {
	ID        int64      `json:"id"`
	Requester string     `json:"requester"`
	TargetID  int64      `json:"target_id"`
	Reason    string     `json:"reason"`
	Status    string     `json:"status"`
	Approver  string     `json:"approver,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	DecidedAt *time.Time `json:"decided_at,omitempty"`
	ExpiresAt time.Time  `json:"expires_at"`
	// Ticket is an optional ITSM change/incident reference (Phase 20). When
	// ticket validation is configured it is validated before the request is
	// created, and it is recorded in the audit trail.
	Ticket string `json:"ticket,omitempty"`
	// RequiredApprovals is how many DISTINCT approvers must approve before the
	// request is granted (Phase 21 multi-tier chains; default 1). ApprovedBy is
	// the comma-joined set of approvers so far. NotBefore, when set, delays when
	// an approved request becomes active (a scheduled maintenance window).
	RequiredApprovals int    `json:"required_approvals,omitempty"`
	ApprovedBy        string `json:"approved_by,omitempty"`
	// ApprovedAs is parallel to ApprovedBy: each approver's roles AT APPROVAL
	// TIME, '|'-joined (Phase 264). A role tier reads it for an approver who
	// has no local user row to re-read; empty elements are legacy approvals.
	ApprovedAs string     `json:"approved_as,omitempty"`
	NotBefore  *time.Time `json:"not_before,omitempty"`
	// OneTime marks a single-use approval (Phase 26): the first privileged use
	// it admits (a proxy/RDP connect, a WinRM run, a reveal or checkout, a
	// broker tool call) consumes it — ConsumedAt is stamped and the approval
	// admits nothing further. A consumed approval is not "active" anywhere.
	OneTime    bool       `json:"one_time,omitempty"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	// RecurDays makes an APPROVED request the ANCHOR of a recurring series
	// (Phase 120), mirroring Campaign's RecurDays/NextRunAt exactly: every
	// RecurDays a fresh, independently-approved child request is auto-filed
	// with the same requester/target/reason, so a periodic access need does
	// not depend on remembering to re-request it. The child is spawned
	// PENDING, not pre-approved — recurrence automates the paperwork, never
	// the four-eyes decision itself, so recurring access can never quietly
	// become standing access nobody re-reviews. Zero is a one-off, which is
	// what every request was before. StopAccessRequestRecurrence (RecurDays
	// -> 0) is the anchor's stop button, campaign-style.
	RecurDays int `json:"recur_days,omitempty"`
	// Tiers is the approval chain's progress for THIS request (Phase 256),
	// computed from ApprovedBy against the policy in force when it is read —
	// never persisted, and absent when the target has no chain.
	Tiers []TierState `json:"tiers,omitempty"`
	// Notes holds the approvers' comments (Phase 274), one "<approver>: <text>"
	// line per decision or cancel, newest last. Empty before this phase.
	Notes string `json:"notes,omitempty"`
	// NextRunAt is when the anchor next spawns a child. Set when the anchor
	// is approved (not at creation, so an approval that takes days to arrive
	// doesn't make the first recurrence fire immediately on approval). Nil on
	// a one-off, a still-pending anchor, or a child (children never recur).
	NextRunAt *time.Time `json:"next_run_at,omitempty"`
	// DirectoryGroup names the directory group this request asks membership
	// of for its window, in place of a target (PAMv2's Phase 33): a group of
	// PAM_DIRECTORY_GROUPS_FILE, by its name. TargetID is then 0, and the
	// Group* fields below are what PAMv2 did in the directory for it (see
	// DirectoryGroupStore). Empty for a request to connect to a target.
	DirectoryGroup string `json:"directory_group,omitempty"`
	// GroupDN and GroupMemberDN are the group and the requester's own account
	// as the directory named them when PAMv2 added the account, so that the
	// removal takes out exactly what was put in.
	GroupDN       string `json:"group_dn,omitempty"`
	GroupMemberDN string `json:"group_member_dn,omitempty"`
	// GroupAddedAt is when the account was put in the group; GroupRemovedAt
	// when the membership ended (taken out, found taken out, or never made),
	// and GroupEndReason why ("window-ended", "cancelled", "outside", the
	// reason of an access cut, ...).
	GroupAddedAt   *time.Time `json:"group_added_at,omitempty"`
	GroupRemovedAt *time.Time `json:"group_removed_at,omitempty"`
	GroupEndReason string     `json:"group_end_reason,omitempty"`
	// GroupAttempts, GroupNextAttempt and GroupLastError are a change the
	// directory did not take, and when it is tried again.
	GroupAttempts    int        `json:"group_attempts,omitempty"`
	GroupNextAttempt *time.Time `json:"group_next_attempt,omitempty"`
	GroupLastError   string     `json:"group_last_error,omitempty"`
	// GroupPersonRow says the requester had a row among PAMv2's people when
	// they asked (rather than signing in at the directory alone), so that a
	// row gone since is a person deleted, and their membership ends.
	GroupPersonRow bool `json:"group_person_row,omitempty"`
}

// GroupHeld reports whether PAMv2 holds the requester in the request's
// directory group now: added, and not yet taken out.
func (ar *AccessRequest) GroupHeld() bool {
	return ar.DirectoryGroup != "" && ar.GroupAddedAt != nil && ar.GroupRemovedAt == nil
}

// Credential is a privileged account on a Target. SecretEnc is always an
// encrypted vault token — plaintext never touches the store or the JSON
// encoder (note the "-" tag).
type Credential struct {
	ID       int64  `json:"id"`
	TargetID int64  `json:"target_id"`
	Username string `json:"username"`
	// SharedAccountID is the shared account this credential is the account's
	// attachment to a target (PAMv2's Phase 18): its secret is the account's,
	// read and written through it, sealed under SharedAccountAAD. nil for a
	// credential of its own.
	SharedAccountID *int64 `json:"shared_account_id,omitempty"`
	SecretType      string `json:"secret_type"` // one of the SecretType* constants
	SecretEnc       string `json:"-"`
	// Provisioner marks this credential as eligible to run the DDL a db_zsp
	// dial needs (CREATE ROLE/LOGIN, DROP ROLE/LOGIN) for its target — a
	// real, stored, elevated credential, never itself db_zsp (Phase 129).
	// Exactly one provisioner per target is the supported shape; a second
	// one is legal in the schema but ambiguous at dial time, refused there.
	Provisioner bool `json:"provisioner"`
	// DoubleLockHolder names who holds this credential's DoubleLock password
	// (Phase 135) — a person or comma-separated set, never the password
	// itself. Empty (the default) means not double-locked: reveal/checkout
	// decrypt SecretEnc exactly as before. Non-empty means the reveal and
	// checkout API paths (never the session-proxy JIT-decrypt path, which
	// always uses SecretEnc unmodified) additionally require the matching
	// password, verified against DoubleLockVerifier before DoubleLockEnc —
	// a second ciphertext of the same secret keyed directly off the password
	// (PBKDF2-derived, no KEK involved) — is decrypted in its place. Kept
	// independent of the vault/KEK layer entirely, on purpose: `-rotate-kek`
	// re-wraps every KEK-protected artifact exhaustively, and a ciphertext
	// only the password (which the tool never has) can open would break
	// that guarantee, the same tension sealed session recordings already
	// have with KEK rotation — see internal/maint/rotate.go.
	DoubleLockHolder string `json:"double_lock_holder,omitempty"`
	// DoubleLockVerifier is a salted PBKDF2 hash of the DoubleLock password,
	// checked BEFORE ever attempting to decrypt DoubleLockEnc, so a caller
	// gets a clean "wrong password" instead of one opaque decrypt-failed
	// error indistinguishable from a corrupted ciphertext. Never the
	// password itself; never serialized.
	DoubleLockVerifier string `json:"-"`
	// DoubleLockEnc is the secret re-encrypted under a key derived from the
	// DoubleLock password (see DoubleLockHolder); empty when not
	// double-locked. Never serialized.
	DoubleLockEnc string     `json:"-"`
	CreatedAt     time.Time  `json:"created_at"`
	RotatedAt     *time.Time `json:"rotated_at,omitempty"`
	// RestoredAt is when it came back after a deletion (PAMv2's Phase 37),
	// until a verification, or a new secret, says it still signs in. An
	// attachment reads its account's.
	RestoredAt *time.Time `json:"restored_at,omitempty"`

	// The agent broker's columns (migration 0078, PAMv2's Phase 5): how one of
	// its kinds of credential is presented upstream, and an OAuth login's
	// state. Empty on a credential the server alone uses.
	HeaderName     string     `json:"header_name,omitempty"`
	TokenURL       string     `json:"token_url,omitempty"`
	ClientID       string     `json:"client_id,omitempty"`
	Scope          string     `json:"scope,omitempty"`
	PublicKey      string     `json:"public_key,omitempty"`
	Template       string     `json:"template,omitempty"`
	RevokeURL      string     `json:"revoke_url,omitempty"`
	Resource       string     `json:"resource,omitempty"` // column oauth_resource
	ForUser        string     `json:"for_user,omitempty"`
	ForUserIssuer  string     `json:"for_user_issuer,omitempty"`
	ConnectedAt    *time.Time `json:"connected_at,omitempty"`
	AuthIssuer     string     `json:"auth_issuer,omitempty"`
	Registration   string     `json:"registration,omitempty"`
	ScopeChallenge string     `json:"scope_challenge,omitempty"`
	ClientAuth     string     `json:"client_auth,omitempty"`
}

// The secret types a Credential may hold. SecretTypeSSHCA and SecretTypeDBZSP
// are both Zero Standing Privilege (Phase 22, extended to databases in Phase
// 129): neither stores a secret — the proxy mints a short-lived SSH
// certificate, or provisions-and-drops an ephemeral database role, at dial
// time instead — so every path that would decrypt, reveal, rotate or check
// out a secret must special-case both. Naming the values (and the IsZSP
// predicate) means a new such path cannot silently skip the guard by
// mistyping a string literal — the failure mode a bare "ssh_ca" invites.
const (
	SecretTypePassword = "password"
	SecretTypeSSHKey   = "ssh_key"
	SecretTypeSSHCA    = "ssh_ca"
	SecretTypeDBZSP    = "db_zsp"
	// SecretTypeFile (Phase 145) holds arbitrary file content — a license
	// key, a cert bundle, a short document — client-encoded (base64) before
	// it ever reaches this struct, vaulted and revealed exactly like any
	// other secret. The one thing that IS special-cased for it is size: a
	// credential is not general object storage, so `internal/api` refuses a
	// file secret over PAM_CREDENTIAL_FILE_MAX_KB before it is ever
	// encrypted, the same hard-refuse-not-truncate posture the SFTP capture
	// byte cap already established.
	SecretTypeFile = "file"
	// SecretTypeK8sToken (Phase 155) is a Kubernetes bearer credential — a
	// service-account token — for a `kubernetes` target: vaulted, revealed and
	// rotated like any other secret, injected just-in-time as the
	// `Authorization: Bearer …` header of one brokered API call and never
	// handed to the operator. What that token may do is decided by the
	// CLUSTER's own RBAC; PAMv1 brokers and audits the call, it does not
	// re-implement Kubernetes authorization.
	SecretTypeK8sToken = "k8s_token"
	// SecretTypeK8sTokenRequest is the token of a minting service account,
	// whose only rights are to ask TokenRequest for tokens of the service
	// account its Template names ("namespace/name") and to make and delete
	// the Secrets those tokens are bound to. The agent broker mints with it
	// per call (PAMvMCP Phase 60); the SSH gateway mints with it per exec
	// session (PAMv2's Phase 31), a token bound to a Secret made for the
	// session and deleted when it ends. Nobody is ever handed a minted token.
	SecretTypeK8sTokenRequest = "k8s_token_request"
	// SecretTypeTOTP (Phase 298) holds the seed of a time-based one-time
	// password — the second factor of a shared account on a console PAMv1
	// does not broker. It is the one secret PAMv1 never hands out, to anyone:
	// what leaves is the current six-digit CODE (POST
	// /api/credentials/{id}/totp), which is worthless thirty seconds later.
	// Every path that delivers a stored secret as data — reveal, checkout, the
	// application-secrets API, an agent's reveal_credential — refuses this
	// type (Credential.YieldsCodes), and no path that opens a session will
	// pick it (Credential.OpensSessions).
	SecretTypeTOTP = "totp"
)

// YieldsCodes reports whether this credential's stored secret is a TOTP seed,
// which is used to compute codes and never delivered itself.
func (c Credential) YieldsCodes() bool { return c.SecretType == SecretTypeTOTP }

// MintsTokens reports a credential whose secret is a minting token (PAMv2's
// Phase 31, SecretTypeK8sTokenRequest): it makes session tokens through the
// gateway and is never handed out as data, by reveal, checkout, the browser
// extension, the application-secrets API or an escrow export. Whoever held it
// could mint tokens of its account outside every gate PAMv2 keeps.
func (c Credential) MintsTokens() bool { return c.SecretType == SecretTypeK8sTokenRequest }

// OpensSessions reports whether this credential is a way to LOG IN to its
// target — as opposed to data held in the vault for people: a file (a licence,
// a certificate bundle) or a TOTP seed.
//
// Until Phase 298 nothing asked. Every session path took "the first
// credential of the target" (or the one whose username was named) and the SSH
// proxy presented anything that was not a key or a certificate AS A PASSWORD
// — so a file credential listed first on a target was sent, whole, to that
// target's sshd as a login attempt. The target is the genuine one and sshd
// does not log passwords, but a vaulted document has no business crossing
// that wire, and a TOTP seed would have followed it.
func (c Credential) OpensSessions() bool {
	return c.SecretType != SecretTypeFile && c.SecretType != SecretTypeTOTP
}

// LoginCredentials returns the credentials in creds that can open a session,
// in their original order. Every path that picks a credential to connect WITH
// filters through it first, so "the first credential" always means the first
// login.
func LoginCredentials(creds []Credential) []Credential {
	out := make([]Credential, 0, len(creds))
	for _, c := range creds {
		if c.OpensSessions() {
			out = append(out, c)
		}
	}
	return out
}

// IsZSP reports whether this is a Zero Standing Privilege credential
// (SecretTypeSSHCA or SecretTypeDBZSP), which carries no stored secret to
// decrypt or reveal.
func (c Credential) IsZSP() bool {
	return c.SecretType == SecretTypeSSHCA || c.SecretType == SecretTypeDBZSP
}

// TargetGrant authorizes a subject (a specific user, or a whole role) to connect
// to a target. A target with no grants is open to any connect-capable principal;
// once it has grants, only matching subjects (plus admins) may connect.
// CreatedBy records the principal who created the grant (Phase 46) so a
// certification review can refuse the grantor attesting to their own grant;
// empty on rows that predate the recording. EffectiveTargetGrants (an
// authorization-only view) does not populate it.
type TargetGrant struct {
	ID       int64 `json:"id"`
	TargetID int64 `json:"target_id"`
	// CredentialID, when set, scopes the grant to ONE credential on the
	// target (Phase 252 — CyberArk's object-level access control): the
	// subject may use or retrieve that credential and no other. Nil is the
	// whole target, which is every grant before this phase. A scoped grant
	// still GATES the target — a subject named on credential A is refused
	// credential B rather than finding B open — see auth.CanAccessCredentialAt.
	CredentialID *int64 `json:"credential_id,omitempty"`
	SubjectType  string `json:"subject_type"` // user | role | agent (GrantSubjectAgent)
	Subject      string `json:"subject"`
	CreatedBy    string `json:"created_by,omitempty"`
	// ExpiresAt, when set, is the instant the grant stops admitting (Phase
	// 240): EffectiveTargetGrants and the reach view never return an expired
	// row, and the expiry sweeper deletes it (audited). Nil is a grant with no
	// end date — what every row before Phase 240 is.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// TimeFrame, when non-empty, is a recurring weekly window
	// (timeframe.Parse: "Mon-Fri 08:00-18:00 Europe/Madrid") outside which
	// the grant does not admit. The row persists; only its effect is
	// periodic. A session admitted inside the window is given the window's
	// end as its deadline (auth.GrantDeadline), so it cannot outlive the
	// authorization that admitted it.
	TimeFrame string `json:"time_frame,omitempty"`
	// Permissions is set only on a grant EffectiveTargetGrants folded in from
	// safe membership (Phase 246) — the member's set. Nil on a direct target
	// grant, which confers use and retrieve and never approve (GrantPermits).
	Permissions []string `json:"permissions,omitempty"`
	// Effect is GrantAllow or GrantDeny (Phase 250). Empty means allow, which
	// is what every direct grant and safe membership is and what every row
	// that predates label rules is; only a label rule can carry GrantDeny.
	// A live deny row matching the caller refuses the target outright, ahead
	// of the admin bypass — see auth.CanAccessTargetAt.
	Effect string `json:"effect,omitempty"`
	// Rights narrows the target's sub-protocol set for this grant's subject
	// (Phase 270): a session admitted by this grant may use only these, and
	// the sets of several admitting grants add up. Empty is the target's own
	// set. Only a direct target grant carries one; a folded safe membership
	// or label rule has none.
	Rights string `json:"rights,omitempty"`

	// The agent broker's columns (migration 0078, PAMv2's Phase 5), carried
	// by a grant to an agent: the reason it was given, the Kubernetes
	// namespaces it reaches, when it was last used and when it was made.
	Justification string     `json:"justification,omitempty"`
	Namespaces    []string   `json:"namespaces,omitempty"`
	LastUsedAt    *time.Time `json:"last_used_at,omitempty"`
	CreatedAt     time.Time  `json:"created_at,omitzero"`
}

// GrantSubjectAgent is the subject type of a grant to an AI agent (PAMv2's
// Phase 5): its subject is the agent's name.
const GrantSubjectAgent = "agent"

// GrantSubjectGroup is the subject type of a grant, a safe membership or a
// label or restriction rule to a group of people (PAMv2's Phase 16): its
// members are the people whose row or sign-in names the group, in one
// spelling (auth.CanonicalGroup). It never matches an agent.
const GrantSubjectGroup = "group"

// IsDeny reports whether the grant refuses rather than admits.
func (g TargetGrant) IsDeny() bool { return g.Effect == GrantDeny }

// ForAgents reports whether only an AI agent can hold the grant: one to an
// agent by name, or to the role agent (PAMv2's Phase 5). Such a grant admits
// agents and never gates a target for a person, so granting an agent a target
// people reach openly leaves it open to them.
func (g TargetGrant) ForAgents() bool { return GrantForAgents(g.SubjectType, g.Subject) }

// Gates reports whether the grant closes its target to the people it does not
// name: an allow, and not one only an agent can hold. It is what the access
// decision counts (auth.canAccess).
func (g TargetGrant) Gates() bool { return !g.IsDeny() && !g.ForAgents() }

// GrantForAgents is ForAgents for a subject type and subject; "agent" is the
// role's name (auth.RoleAgent), which this package cannot import.
func GrantForAgents(subjectType, subject string) bool {
	return subjectType == GrantSubjectAgent || (subjectType == "role" && subject == "agent")
}

// CoversCredential reports whether the grant applies to a request about
// credID (Phase 252): an unscoped grant covers every credential on its
// target, a scoped one only its own. A nil credID is a request about the
// target as a whole — reach, listing — which any grant covers.
func (g TargetGrant) CoversCredential(credID *int64) bool {
	return credID == nil || g.CredentialID == nil || *g.CredentialID == *credID
}

// GrantLive reports whether a grant with the given bounds admits at now: not
// expired, and inside its time frame (an unparsable frame is treated as never
// live, fail-closed — the API refuses to store one, so it cannot occur short
// of a hand-edited row). Shared by both store implementations so the two
// paths (direct grants, safe membership) and both engines agree.
func GrantLive(expiresAt *time.Time, frame string, now time.Time) bool {
	if expiresAt != nil && !expiresAt.After(now) {
		return false
	}
	if frame == "" {
		return true
	}
	f, err := timeframe.Parse(frame)
	if err != nil {
		return false
	}
	return f.Contains(now)
}

// GrantBound returns the instant a live grant stops admitting — the sooner of
// its expiry and the end of the time-frame window containing now. ok is false
// for a grant bounded by neither. Callers pass a grant GrantLive said yes to.
func GrantBound(expiresAt *time.Time, frame string, now time.Time) (bound time.Time, ok bool) {
	if expiresAt != nil {
		bound, ok = *expiresAt, true
	}
	if frame != "" {
		if f, err := timeframe.Parse(frame); err == nil {
			if end, has := f.End(now); has && (!ok || end.Before(bound)) {
				bound, ok = end, true
			}
		}
	}
	return bound, ok
}

// LiveTargetGrants filters gs to the rows admitting at now (GrantLive). It is
// the store contract test's assertion helper, NOT the connect gate: the gate
// reads each grant's bounds inline through GrantLive inside
// auth.CanAccessTargetAt, because whether a target is gated at all must count
// the rows this drops. Its subject-side sibling below IS on the live path.
func LiveTargetGrants(gs []TargetGrant, now time.Time) []TargetGrant {
	out := make([]TargetGrant, 0, len(gs))
	for _, g := range gs {
		if GrantLive(g.ExpiresAt, g.TimeFrame, now) {
			out = append(out, g)
		}
	}
	return out
}

// LiveSubjectGrants is LiveTargetGrants for the subject-side view.
func LiveSubjectGrants(gs []SubjectGrant, now time.Time) []SubjectGrant {
	out := make([]SubjectGrant, 0, len(gs))
	for _, g := range gs {
		if GrantLive(g.ExpiresAt, g.TimeFrame, now) {
			out = append(out, g)
		}
	}
	return out
}

// Grant paths — how a subject came to hold a grant, recorded on SubjectGrant.
const (
	// GrantViaGrant is a row in target_grants naming the subject directly.
	GrantViaGrant = "grant"
	// GrantViaSafe is membership of the safe the target sits in (Phase 17),
	// which grants every target placed in that safe.
	GrantViaSafe = "safe"
	// GrantViaLabel is a label rule whose selector matches the target's labels
	// (Phase 250) — a grant that never names the target, so a target acquires
	// or loses it by being labelled.
	GrantViaLabel = "label"
)

// What a grant does when it matches. Only a label rule can deny; a direct
// target grant and a safe membership are always allow, and store the empty
// string, which reads as allow everywhere.
const (
	GrantAllow = "allow"
	GrantDeny  = "deny"
)

// LabelRule grants or denies access to every target whose labels match a
// selector (Phase 250 — Teleport's allow/deny over resource labels). It is the
// third authorization path, beside a direct target grant and safe membership,
// and the only one that can say NO: a live deny rule matching the caller
// refuses the target ahead of every bypass but break-glass, so "nobody but the
// DBAs touches anything labelled tier=db" is one row rather than an audit of
// every grant in the estate.
type LabelRule struct {
	ID          int64  `json:"id"`
	Selector    string `json:"selector"`
	SubjectType string `json:"subject_type"` // user | role
	Subject     string `json:"subject"`
	Effect      string `json:"effect"` // allow | deny
	// Permissions is what an allow rule confers, as on a safe membership
	// (Phase 246); nil is the direct-grant default of use + retrieve. It is
	// meaningless on a deny rule, which refuses every action.
	Permissions []string   `json:"permissions,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	TimeFrame   string     `json:"time_frame,omitempty"`
	CreatedBy   string     `json:"created_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

// IsDeny reports whether the rule refuses rather than admits.
func (r LabelRule) IsDeny() bool { return r.Effect == GrantDeny }

// Gates is TargetGrant.Gates for the grant the rule makes.
func (r LabelRule) Gates() bool {
	return !r.IsDeny() && !GrantForAgents(r.SubjectType, r.Subject)
}

// Matches reports whether the rule's selector covers a target's label set.
func (r LabelRule) Matches(labels string) bool { return LabelSelectorMatches(r.Selector, labels) }

// GrantSubject is one identifier a grant can name: a username ("user") or a
// role ("role"). A principal presents several — its own name plus every role it
// holds — and GrantsForSubjects takes the whole set, because a subject's access
// is the union of the grants naming any of them.
type GrantSubject struct {
	Type string `json:"type"` // user | role
	Name string `json:"name"`
}

// SubjectGrant is one grant seen from the subject's side: which target it
// reaches, which of the presented subjects it named, and which path it came
// from. TargetName is joined in because the answer to "what can this subject
// reach?" is read by a person, and a list of target ids is not an answer.
type SubjectGrant struct {
	TargetID    int64  `json:"target_id"`
	TargetName  string `json:"target_name"`
	SubjectType string `json:"subject_type"` // user | role | agent
	Subject     string `json:"subject"`
	Via         string `json:"via"` // grant | safe
	// SafeID is the safe the grant came through, set only when Via is
	// GrantViaSafe (nil for a direct grant).
	SafeID *int64 `json:"safe_id,omitempty"`
	// CredentialID is the one credential a GrantViaGrant row is scoped to
	// (Phase 252); nil is the whole target. Only a direct grant can be scoped.
	CredentialID *int64 `json:"credential_id,omitempty"`
	// ExpiresAt and TimeFrame are the underlying row's bounds (Phase 240),
	// reported so an entitlement review can show WHEN a reach ends; the view
	// itself only ever contains rows live at the time it was taken.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	TimeFrame string     `json:"time_frame,omitempty"`
	// Permissions is the safe member's set on a GrantViaSafe row (Phase 246);
	// nil on a direct grant — see TargetGrant.Permissions.
	Permissions []string `json:"permissions,omitempty"`
	// Effect is GrantAllow or GrantDeny (Phase 250); empty reads as allow.
	// Only a GrantViaLabel row can deny.
	Effect string `json:"effect,omitempty"`
	// Selector is the label selector a GrantViaLabel row matched on, so an
	// entitlement review can say WHY a target is in the list without
	// re-deriving it.
	Selector string `json:"selector,omitempty"`
}

// Checkout is an exclusive, time-boxed lease on a credential. While a checkout
// is active no other holder may check the same credential out; on check-in the
// credential is rotated so the password the holder saw can no longer be used.
type Checkout struct {
	ID           int64      `json:"id"`
	CredentialID int64      `json:"credential_id"`
	TargetID     int64      `json:"target_id"`
	Holder       string     `json:"holder"`
	Reason       string     `json:"reason"`
	CheckedOutAt time.Time  `json:"checked_out_at"`
	ExpiresAt    time.Time  `json:"expires_at"`
	ReturnedAt   *time.Time `json:"returned_at,omitempty"`
}

// SessionShareInvite is a request to let a second party join a live SSH
// session, view-only or view-control (Phase 116). It goes through the same
// request-then-approve shape as an AccessRequest/VendorGrant — four eyes: the
// Requester and the Approver must differ, and nothing is redeemable (no email
// sent, no join: token valid) until Status=="approved". Kind distinguishes the
// two invite surfaces: "internal" resolves Invitee as an existing PAMv1
// username, redeemed by an SSH login; "external" resolves Email as an
// unauthenticated contact address, redeemed via a mailed link + QR code by a
// browser. TokenHash and ExpiresAt are populated only once approved — ExpiresAt
// is stamped from the approval instant, not the request instant, so the
// redemption window is always the configured TTL from when the invite actually
// became live, however long it sat pending. ConsumedAt marks single-use
// redemption; a session can still be watched multiple times only by requesting
// (and approving) a fresh invite per join, matching the codebase's existing
// one-time-approval philosophy (Phase 26).
type SessionShareInvite struct {
	ID         int64      `json:"id"`
	SessionID  string     `json:"session_id"`
	Mode       string     `json:"mode"` // view_only | view_control
	Kind       string     `json:"kind"` // internal | external
	Invitee    string     `json:"invitee,omitempty"`
	Email      string     `json:"email,omitempty"`
	Status     string     `json:"status"` // pending | approved | denied | revoked
	Requester  string     `json:"requester"`
	Approver   string     `json:"approver,omitempty"`
	TokenHash  string     `json:"-"`
	CreatedAt  time.Time  `json:"created_at"`
	DecidedAt  *time.Time `json:"decided_at,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

// ApprovalInvite is a magic link that lets a named person decide a pending
// AccessRequest without ever logging into PAMv1 (Phase 137) — BeyondTrust's
// out-of-band approval, the buildable "link" half (no native mobile app).
// Minting one requires CapApprove (the same capability the authenticated
// approve/deny routes require), so it is a delegation of a capability the
// creator already holds, not a request for one — unlike SessionShareInvite,
// there is no separate meta-approval stage. Redemption is split into a
// safe, non-consuming preview (GetApprovalInviteByTokenHash, a GET, so a
// mail client's link-prefetcher cannot trigger anything) and the actual
// state-changing decision (ConsumeApprovalInviteByTokenHash, a POST,
// single-use).
//
// Self-approval is closed at TWO points, not one — an easy mistake to make
// (and one this phase's own review caught): the redemption actor
// decideAccessRequest sees is built as "magiclink:<Email>", a form no real
// principal's actor string can ever take, but that alone does not stop the
// REQUESTER from minting an invite addressed to their own inbox — the
// synthetic string is different from their real actor name either way, so
// decideAccessRequest's Requester != approver check would never trip on
// it. What actually closes that path is createApprovalInvite refusing a
// caller who IS the request's own Requester, mirroring the exact rule
// decideAccessRequest enforces, applied one step earlier — a requester can
// never create the delegation in the first place, regardless of whose
// email they address it to.
type ApprovalInvite struct {
	ID              int64     `json:"id"`
	AccessRequestID int64     `json:"access_request_id"`
	Email           string    `json:"email"`
	CreatedBy       string    `json:"created_by"`
	TokenHash       string    `json:"-"`
	CreatedAt       time.Time `json:"created_at"`
	ExpiresAt       time.Time `json:"expires_at"`
	// Decision is set on redemption ("approved" | "denied"), purely for the
	// creator's own visibility — empty until then.
	Decision   string     `json:"decision,omitempty"`
	ConsumedAt *time.Time `json:"consumed_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
}

type AuditEvent struct {
	ID     int64     `json:"id"`
	TS     time.Time `json:"ts"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
	// PrevHash and HMAC form the optional tamper-evident hash chain over the
	// primary audit trail, activated when an audit HMAC key is configured
	// (EnableAuditChain). HMAC = HMAC-SHA256(key, prev_hash || canonical(event)),
	// so editing, reordering, or deleting any event breaks the chain from that
	// point. PrevHash is derivable (the previous row's HMAC) and not exposed; both
	// are nil when the chain is not enabled.
	PrevHash []byte `json:"-"`
	HMAC     []byte `json:"hmac,omitempty"`

	// The chain library's columns (PAMv2's Phase 6): on whose behalf the actor
	// acted, in which scope, and in which run (session and client), covered by
	// the one trail's HMAC; and which chain the row is in (ChainNone,
	// ChainKeyed, ChainTrail).
	OnBehalfOf string `json:"on_behalf_of,omitempty"`
	Scope      string `json:"scope,omitempty"`
	SessionID  string `json:"session_id,omitempty"`
	Client     string `json:"client,omitempty"`
	Chain      int    `json:"chain,omitempty"`
}

// The chain an audit row is in (PAMv2's Phase 6).
const (
	ChainNone  = 0 // written unchained, before the trail was chained always
	ChainKeyed = 1 // the server's keyed chain before Phase 6 (AuditMAC)
	ChainTrail = 2 // the one trail (internal/auditchain)
)

// TrailOpenedAction is the action of the one trail's first row, whose detail
// names the head of the chain before it (PAMv2's Phase 6).
const TrailOpenedAction = "audit.trail_opened"

// TrailJoinedAction is the action of the row where the agent broker's trail
// joins the one trail in pam-server (PAMv2's Phase 6): its detail names the
// last row of the agent broker's own primary table and the head of its own
// chain, signed by the trail's signer.
const TrailJoinedAction = auditchain.JoinedAction

// AuditCanonical serializes the integrity-relevant fields of an audit event
// (actor, action, detail) into a stable, length-prefixed byte string. The
// timestamp and id are excluded — like the broker chain — so a clock skew or an
// id gap can't spuriously break verification; ordering is captured by the chain.
func AuditCanonical(e *AuditEvent) []byte {
	var b bytes.Buffer
	for _, s := range []string{e.Actor, e.Action, e.Detail} {
		var n [8]byte
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		b.Write(n[:])
		b.WriteString(s)
	}
	return b.Bytes()
}

// AuditMAC computes an event's chain HMAC over prev || canonical(event).
func AuditMAC(key, prev []byte, e *AuditEvent) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(prev)
	m.Write(AuditCanonical(e))
	return m.Sum(nil)
}

// User is a local identity with a role. The access token is stored only as a
// hex SHA-256 (TokenHash, never serialized); the plaintext token is shown to
// the admin exactly once, at creation.
type User struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"` // admin | user | auditor | approver
	// IPAllowlist restricts this user to connecting from a source address
	// inside one of these comma-separated CIDR blocks (Phase 118), e.g.
	// "10.0.0.0/8, 192.168.1.0/24". Empty (the default) means unrestricted.
	// Validated with auth.ValidateCIDRList at write time, so a stored value
	// is always well-formed; checked with auth.IPAllowed at both HTTP authz
	// and session-proxy connect time.
	IPAllowlist string `json:"ip_allowlist,omitempty"`
	// DeviceFingerprint binds this user to one enrolled client-certificate
	// fingerprint (Phase 133), e.g. a SHA-256 hex digest of the cert a trusted
	// reverse proxy terminated. Empty (the default) means unbound — no device
	// check for this user even when PAM_DEVICE_HEADER is set deployment-wide.
	// Checked against the configured header's value at HTTP authz time; not a
	// secret (derived from a public certificate), so an ordinary equality
	// check is enough — no constant-time comparison needed.
	DeviceFingerprint string `json:"device_fingerprint,omitempty"`
	// ExternalID is an IdP's own correlation key for this user (SCIM's
	// "externalId", Phase 149) — distinct from Username, which is this
	// user's own login identity. Empty (the default) for every user not
	// provisioned through /scim/v2/Users; unique among non-empty values.
	ExternalID string `json:"external_id,omitempty"`
	// SlackUserID links this user to one Slack member ID (Phase 236, e.g.
	// "U0123456789" — the workspace-scoped id Slack sends in an
	// interactivity payload's user.id, never the display handle, which a
	// member can change at will). It is the ONLY way a Slack button click
	// becomes a PAMv1 decision: the interactivity handler resolves the
	// clicking member to this row and decides as that PAMv1 identity, so
	// four-eyes and distinct-approver checks compare like with like. Empty
	// (the default) means this user cannot decide from Slack at all; unique
	// among non-empty values, since one member must not map to two humans.
	SlackUserID string `json:"slack_user_id,omitempty"`
	// Manager is this identity's direct manager, a local username (Phase
	// 256): the one approver a "manager" tier of an approval chain accepts.
	// Empty means none — a request against a chain with a manager tier is
	// refused at creation rather than left waiting for nobody.
	Manager string `json:"manager,omitempty"`
	// Groups are the groups on this person's row: what a grant, a safe
	// membership or a rule to a group reads (PAMv2's Phase 16) and what the
	// agent broker matches a policy rule's `approvers:` against (Phase 4). An
	// administrator and a provider's SCIM key change them (Phase 23,
	// UpdateUserGroups); a sign-in does not, its groups are SignInGroups.
	Groups []string `json:"groups,omitempty"`
	// SignInGroups are the groups this person's latest full sign-in asserted
	// (a directory's memberships, an OIDC or SAML groups claim; fixed in
	// v0.3.1), kept so that what proves who they are without signing in
	// again, a personal token or a registered SSH key, carries them too: a
	// rule that denies a directory group holds there as it does for the
	// sign-in. Replaced at each full sign-in.
	SignInGroups []string `json:"signin_groups,omitempty"`
	// LockedReason, when non-empty, is an administrator's lock on this
	// identity (Phase 242): its token does not resolve, a login session
	// minted for it does not resolve, no new session is issued, a Slack
	// click as it is refused, and its live sessions were cut when the lock
	// was placed. LockedUntil, when set, lifts the lock automatically at that
	// instant (nil = until an administrator unlocks). See User.LockedAt.
	LockedReason string     `json:"locked_reason,omitempty"`
	LockedUntil  *time.Time `json:"locked_until,omitempty"`
	// TokenExpiresAt, when set, is the instant this user's access token stops
	// authenticating (Phase 242); nil is a token that never expires — every
	// token minted before Phase 242, and any minted with no TTL configured.
	// POST /api/users/{id}/token mints a fresh one.
	TokenExpiresAt *time.Time `json:"token_expires_at,omitempty"`
	// Active is SCIM's deprovisioning switch (Phase 149): false blocks this
	// user's own local access token from resolving (see
	// auth.Resolver.Resolve) without deleting the row, so re-activating (or
	// an IdP re-provisioning the same externalId) restores access without a
	// new token ever needing to be minted or distributed. True (the
	// default) for every user created before this field existed and for
	// every user created outside SCIM, so nothing already-working changes.
	Active    bool      `json:"active"`
	TokenHash string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
}

// LockedAt reports whether an administrator's lock (Phase 242) is in force
// at now: a reason is set and either no LockedUntil is set or it has not
// passed. An expired lock lifts by itself; nothing needs to clear the row.
func (u User) LockedAt(now time.Time) bool {
	return u.LockedReason != "" && (u.LockedUntil == nil || u.LockedUntil.After(now))
}

// TokenExpiredAt reports whether the user's access token has expired at now
// (Phase 242). A nil TokenExpiresAt never expires.
func (u User) TokenExpiredAt(now time.Time) bool {
	return u.TokenExpiresAt != nil && !u.TokenExpiresAt.After(now)
}

// ScimKey is a non-human client identity for the SCIM 2.0 provisioning API
// (Phase 149): a bearer key whose SHA-256 hash is stored, scoped only to
// /scim/v2/Users — an IdP holding one can provision/deprovision the user
// roster but never anything a human's own capability set would reach (it is
// not an auth.Principal at all, the same non-human shape AgentKey/AppKey
// already use). Owner is the accountable human/team recorded in the audit
// trail.
//
// ManageGroups (PAMv2's Phase 23) is what the key was made for beyond the
// roster: with it the key also reaches /scim/v2/Groups, and so decides who is
// in a group a grant or a rule's `approvers:` names. False for every key made
// before it, and for one made without asking.
type ScimKey struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Owner        string    `json:"owner"`
	TokenHash    string    `json:"-"`
	Disabled     bool      `json:"disabled"`
	ManageGroups bool      `json:"manage_groups"`
	CreatedAt    time.Time `json:"created_at"`
}

// ScimGroup is a group a provider manages over /scim/v2/Groups (PAMv2's
// Phase 23): the SCIM resource, with the id and the names the provider knows
// it by. Who is in it is not here: a member is a users row whose Groups hold
// Name, the same list every door reads, so a group has no second membership
// that could disagree with it. Name is DisplayName in the one spelling
// (auth.CanonicalGroup) and never changes: it is what a grant names.
type ScimGroup struct {
	ID          int64     `json:"id"`
	Name        string    `json:"name"`
	DisplayName string    `json:"display_name"`
	ExternalID  string    `json:"external_id,omitempty"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// EndpointAgent is an OUTBOUND-ONLY connectivity agent installed on a target
// endpoint that PAMv1 cannot dial into — a NAT'd branch box, a CGNAT'd
// contractor laptop, an unattended host with no inbound firewall rule (Phase
// 153, BeyondTrust "Jump Client"-style). The agent (cmd/pam-agent) dials OUT
// to pam-server's SSH listener as "endpoint-agent:<Name>" with the bearer key
// whose SHA-256 hash is stored here, requests a reverse forward, and from then
// on the proxy reaches the target by opening channels back through that
// connection instead of dialing Target.Host. One agent per target: while an
// unrevoked EndpointAgent row exists for a target, that target is reached ONLY
// through it — never dialed directly — so an offline agent means "target
// unreachable", not "fall back to a direct dial".
//
// Not to be confused with AgentKey, the AI-agent identity for the access
// broker: an endpoint agent is infrastructure (a tunnel), holds no capability
// set, is never an auth.Principal, and can open nothing toward PAMv1 — its
// connection only ever carries channels PAMv1 opens toward IT.
type EndpointAgent struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	TargetID int64  `json:"target_id"`
	// Kind is what the agent's connection carries (Phase 266): a
	// EndpointAgentTunnel holds the reverse tunnel described above; a
	// EndpointAgentProbe is the session probe — it runs INSIDE an operator's
	// logon session on the target with that user's own token, reports the
	// session's processes and connections, and enforces ProbeRules there.
	// A probe never registers a tunnel and a tunnel never speaks the probe
	// protocol; the proxy refuses the other request either way. One live
	// agent per (target, kind), so a target may carry both.
	Kind      string     `json:"kind"`
	KeyHash   string     `json:"-"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Active reports whether the agent may still authenticate (not revoked).
func (a *EndpointAgent) Active() bool { return a.RevokedAt == nil }

// The two EndpointAgent kinds. The zero value is normalized to a tunnel by
// both store backends so rows and callers from before Phase 266 keep meaning
// what they meant.
const (
	EndpointAgentTunnel = "tunnel"
	EndpointAgentProbe  = "probe"
)

// The two ProbeRule kinds.
const (
	ProbeRuleProcess    = "process"
	ProbeRuleConnection = "connection"
)

// The two ProbeRule actions (Phase 271).
const (
	ProbeActionKill   = "kill"
	ProbeActionNotify = "notify"
)

// ProbeRule is one block rule a session probe (Phase 266) enforces inside an
// operator's logon session on a target — the Windows-desktop counterpart of
// the command denylist, and like it NOT a containment boundary: the probe
// runs with the session user's own permissions, so it can end only what that
// user could end, and the user can end the probe.
//
// A process rule (Kind ProbeRuleProcess) names an image by glob (`Match`,
// case-insensitive, matched against the image name and the full path —
// "powershell*", "*\psexec.exe"); a matching process seen in the session is
// terminated. A connection rule (Kind ProbeRuleConnection) names a remote
// address (`Match`: an IP or CIDR, empty = any), a remote `Port` (0 = any)
// and a `Proto` ("tcp"/"udp", empty = either); the session process holding a
// matching connection is terminated. TargetID scopes the rule to one target;
// 0 applies it to every probed target.
type ProbeRule struct {
	ID       int64  `json:"id"`
	TargetID int64  `json:"target_id"`
	Kind     string `json:"kind"`
	Match    string `json:"match"`
	Port     int    `json:"port,omitempty"`
	Proto    string `json:"proto,omitempty"`
	// Action is ProbeActionKill (end the matching process — every rule
	// before Phase 271) or ProbeActionNotify (report the match as an audited
	// event and leave the process running).
	Action    string    `json:"action"`
	Note      string    `json:"note,omitempty"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// The two audit actions a brokered tool call spends budget on, spelled here so
// both store backends charge for exactly the same thing.
//
// They are a deliberate DUPLICATE of `broker.ActionToolCallExecuted` and
// `broker.ActionToolCallResumed`, because `internal/store` cannot import
// `internal/broker` — the broker imports the store, so the dependency only runs
// one way. Duplicated constants drift, so the copy is not left to discipline:
// an external test (`store_test`, which may import the broker without creating
// a cycle) asserts these are byte-identical to the broker's own names.
const (
	AuditActionToolCallExecuted = "broker.tool_call.executed"
	AuditActionToolCallResumed  = "broker.tool_call.resumed"
)

// MaxTokenIDField bounds a presented token's `jti` on the audit trail. The SVID
// verifier already truncates to the same length; this is where the audit side
// states it, so the writer and the counter below agree on the exact bytes.
const MaxTokenIDField = 64

// AgentTokenAuditField renders the ` svid_jti:"…"` field exactly as it appears
// in a brokered call's audit detail.
//
// It exists for the same reason CredentialAAD does, and carries the same hazard:
// TWO sides must produce byte-identical output or the feature silently fails.
// The API writes this field onto every brokered call; CountAgentCallsForTokenSince
// searches the trail for it. If they diverged, the search would simply match
// nothing — and a ceiling that counts zero is a ceiling that never fires, which
// is the failure direction that does not announce itself. So neither side builds
// the string: both call this.
//
// The value is quoted through auditfmt.Field rather than concatenated raw,
// because a `jti` is chosen by the token's issuer and reaches an audit detail
// that is later SUBSTRING-matched. Quoting both delimits the value (so one jti
// cannot match as a prefix of another) and escapes anything that would let an
// issuer-chosen string forge a neighbouring `key:value` pair.
func AgentTokenAuditField(jti string) string {
	return " svid_jti:" + auditfmt.Field(jti, MaxTokenIDField)
}

// AgentKey is an AI-agent identity for the access broker: a bearer key whose
// SHA-256 hash is stored, granting only the ability to request brokered tool
// calls (never a credential). Owner is the accountable human/service recorded in
// every audit entry the agent produces.
//
// Lifecycle (Phase 159) mirrors EndpointAgent's: a key can be suspended
// (Disabled) without destroying it, can be given a hard end date, and records
// when it was last used — so an agent identity is a managed credential rather
// than an immortal standing bearer token.
type AgentKey struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Owner     string    `json:"owner"`
	TokenHash string    `json:"-"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
	// ExpiresAt is the instant the key stops authenticating. Nil means "never
	// expires", which is the behaviour every key had before this field existed
	// — so rows created earlier keep working unchanged.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// LastUsedAt is when the key last authenticated a broker call, stamped by
	// TouchAgentKey. Nil means it has never been used since the field was
	// added, which is exactly what a dormant-credential report wants to see.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	// BudgetPerDay is this agent's cumulative cap on brokered tool calls per
	// day (Phase 167) — the "how much in total" control a per-minute rate
	// limit cannot express, since 60 calls/minute still allows 86,400 a day.
	//
	// It is a POINTER because three states must stay distinguishable, and
	// conflating any two of them is a security bug:
	//
	//   nil  — no per-agent setting; the server-wide default budget applies.
	//          (In Python terms: the key is absent, not set to zero.)
	//   0    — a deliberate hard stop: this agent may make NO calls at all.
	//          This is an explicit administrative decision and must never be
	//          read as "unset" and quietly replaced by the server default.
	//   > 0  — exactly that many brokered tool calls per day.
	//
	// A plain int cannot hold that: Go zero-values an absent int to 0, so
	// "nobody configured this" and "forbid everything" would arrive at the
	// enforcement gate looking identical. Test the pointer for nil first, then
	// dereference; never compare *BudgetPerDay before the nil check.
	BudgetPerDay *int `json:"budget_per_day,omitempty"`
}

// Active reports whether the key may still authenticate at the given instant.
//
// Both halves matter and neither implies the other: Disabled is an explicit
// human act (suspend this agent now, keep the row so it can be re-enabled and
// so its audit history still resolves), while ExpiresAt is a policy clock that
// retires the key with no operator involved. A key can be enabled but expired,
// or unexpired but suspended; only "neither" means it still works. A nil
// ExpiresAt is treated as "never expires" rather than "expired long ago", so
// pre-Phase-159 rows stay usable.
func (k *AgentKey) Active(now time.Time) bool {
	if k.Disabled {
		return false
	}
	return k.ExpiresAt == nil || now.Before(*k.ExpiresAt)
}

// AgentQuarantine is a local stop-switch on one AI agent's identity, keyed by
// Subject — the agent's canonical identity name as the broker sees it: the
// agent-key name for a static bearer key, or the full SPIFFE ID (e.g.
// "spiffe://example.org/agent/planner") for an SVID-authenticated agent.
//
// It is keyed by name rather than by agent_keys row ID precisely because an
// SVID-authenticated agent has NO row in agent_keys at all — its identity is
// attested by the SPIFFE workload API, and PAMv1 never issued it a key it
// could disable. Without a subject-keyed quarantine there would be no local
// way to stop such an agent short of changing the trust domain itself.
// Quarantine is therefore the one containment control that covers every agent
// authentication path, static or attested.
type AgentQuarantine struct {
	ID        int64     `json:"id"`
	Subject   string    `json:"subject"`
	Reason    string    `json:"reason"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// AgentCallReservation is one compare-and-spend against an agent's daily budget
// and, when the call presented a token, that token's ceiling (Phase 219; the
// 2026-08-26 audit's M-3, reservation half).
//
// Both limits are COUNTED from the audit trail — that is what an operator
// reads, and it stays that way — but a count followed by a call is a
// check-then-act: two calls arriving together each read the same number, both
// pass, and the limit over-runs by the width of the burst. A reservation is the
// row the gate writes at the instant of its decision, under the store's own
// serialisation, so the comparison and the spend are one operation. It is kept
// when the call does work and released when it does not, and a row older than
// the rolling window is purged by the next reservation for that agent.
type AgentCallReservation struct {
	ID      int64
	Agent   string
	TokenID string
	At      time.Time
	// Refused names the limit that refused the reservation —
	// ReservationRefusedBudget or ReservationRefusedToken — and is empty when
	// the reservation was made (ID is then non-zero).
	Refused string
	// AgentUsed and TokenUsed are the reservations already standing in the
	// window for the agent and for the token at the instant of the decision,
	// this one excluded — the "used" an exhaustion record reports.
	AgentUsed int
	TokenUsed int
}

// The two limits ReserveAgentCall can refuse on, in the order it checks them.
const (
	ReservationRefusedBudget = "budget"
	ReservationRefusedToken  = "token"
)

// AgentIdentity records the accountable human behind an agent identity PAMv1
// never issued a key to: a SPIFFE/SVID-authenticated workload, whose credential
// is attested by the trust domain rather than minted here.
//
// It exists because "who owns this agent" is load-bearing in two places that
// both silently no-opped for an attested agent. Four-eyes approval refuses the
// human who owns an agent from approving that agent's own parked call — a
// comparison against `Identity.OnBehalfOf`, which for an SVID is the outermost
// SPIFFE ID in its delegation chain and can never equal a person's username, so
// the refusal could not fire and the human operating an agent could approve its
// privileged calls alone. And deleting a human suspends every agent key they
// owned, which reaches nothing when the agent has no key row. Both need one
// fact PAMv1 had nowhere to record: the person accountable for a SPIFFE ID.
//
// This is an OWNER registry, not enrollment or attestation. Recording an owner
// does not admit a workload (the trust domain already did that) and does not
// attest it (SPIRE workload attestation stays infra-bound, see
// docs/EXTERNAL-INFRA-GAPS.md). It answers "who do we hold responsible", which
// is the question both controls above were asking.
// Enrolled (Phase 174) separates the two ways a row gets here, which mean
// opposite things to an operator: an ENROLLED row was recorded deliberately by
// an admin, and an unenrolled one was created by PAMv1 the first time that
// SPIFFE ID authenticated — a workload nobody has claimed, listed so it can be
// reviewed rather than discovered from a refused approval. FirstSeen/LastSeen
// exist for the same reason: an inventory that only holds what somebody
// remembered to type is not an inventory.
type AgentIdentity struct {
	ID        int64      `json:"id"`
	SPIFFEID  string     `json:"spiffe_id"`
	Owner     string     `json:"owner"`
	Note      string     `json:"note,omitempty"`
	Enrolled  bool       `json:"enrolled"`
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
}

// Attributed reports whether this registration names an accountable human. An
// auto-discovered row has none, which is exactly the state the four-eyes gate
// must treat as unattributed — a row existing is not the same as somebody
// answering for it.
func (a *AgentIdentity) Attributed() bool { return strings.TrimSpace(a.Owner) != "" }

// AppKey is a non-human application identity for the application-secrets API
// (Phase 24, Tier-4 Conjur-style secret delivery): a bearer key whose SHA-256
// hash is stored, letting an application retrieve only the specific secrets it
// has been explicitly granted — nothing else. Owner is the accountable
// human/team recorded in the audit trail.
type AppKey struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	Owner     string    `json:"owner"`
	TokenHash string    `json:"-"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
	// OIDCSubject, when set, binds this application to a WORKLOAD identity
	// (Phase 303): it authenticates by presenting a short-lived OIDC token
	// from the deployment's trusted issuer whose `sub` is exactly this value
	// — a CI job, a cloud workload — and holds no credential of its own to
	// store, leak or rotate. Such an application has no usable bearer token.
	// At most one application may carry a given subject (ErrConflict), so a
	// token never resolves to two identities.
	// OIDCIssuer is the issuer the subject is bound under (Phase 314), one of
	// PAM_APP_OIDC_ISSUER's. Empty on a binding made before there could be
	// more than one: it means the first issuer configured.
	OIDCIssuer  string `json:"oidc_issuer,omitempty"`
	OIDCSubject string `json:"oidc_subject,omitempty"`
}

// Vendor is a third-party (external) identity whose access is governed by
// time-boxed contract grants (Phase 29). Username links to a users row (the
// vendor's login). A disabled vendor is offboarded — every grant is revoked and
// live sessions are cut.
type Vendor struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Org      string `json:"org"`
	// Email is an optional on-file contact address (Phase 116), used to
	// auto-fill a session-share invite issued in this vendor's context. Empty
	// on rows that predate the field; unrelated to Username, which is the
	// vendor's own login identity, not necessarily reachable by mail.
	Email     string    `json:"email,omitempty"`
	Disabled  bool      `json:"disabled"`
	CreatedAt time.Time `json:"created_at"`
}

// VendorGrant is a customer-approved, time-boxed authorization for a vendor to
// log in as Principal on a target. The vendor may connect only while
// Status=="approved", RevokedAt is nil, and now is within [NotBefore, NotAfter].
// Approver is the customer principal who approved it (never the vendor — four
// eyes).
type VendorGrant struct {
	ID         int64      `json:"id"`
	VendorID   int64      `json:"vendor_id"`
	TargetID   int64      `json:"target_id"`
	Principal  string     `json:"principal"`
	Status     string     `json:"status"` // pending | approved | revoked
	NotBefore  *time.Time `json:"not_before,omitempty"`
	NotAfter   time.Time  `json:"not_after"`
	Approver   string     `json:"approver,omitempty"`
	ApprovedAt *time.Time `json:"approved_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

// SSHCert records an operator-issued SSH certificate (Phase 28): PAMv1 signed the
// operator's own public key into a short-lived cert scoped to a target account.
// The row is the revocation handle — a KRL revoking Serial is published so a
// target's sshd cuts the cert off before ValidBefore. RevokedAt is nil until
// revoked.
type SSHCert struct {
	ID int64 `json:"id"`
	// Serial serializes as a JSON STRING (`,string`), not a number. It is seeded
	// from a nanosecond clock, so its value is far above 2^53 — the largest
	// integer JavaScript's number type represents exactly. As a JSON number it
	// arrived in the console rounded, and a rounded serial revokes nothing: the
	// KRL would name a certificate that does not exist while the real one stayed
	// valid until expiry. The /sign response already returned a string for this
	// reason; this listing did not, which is why the console's revoke option
	// could not revoke a real certificate.
	Serial      int64      `json:"serial,string"`
	KeyID       string     `json:"key_id"`
	Principal   string     `json:"principal"`
	Actor       string     `json:"actor"`
	IssuedAt    time.Time  `json:"issued_at"`
	ValidBefore *time.Time `json:"valid_before,omitempty"`
	RevokedAt   *time.Time `json:"revoked_at,omitempty"`
	RevokedBy   string     `json:"revoked_by,omitempty"`
}

// AppSecretGrant authorizes an application (AppKey) to retrieve one specific
// credential's secret through the application-secrets API. Access is
// default-deny: an app may fetch only the credentials it has an explicit grant
// for.
type AppSecretGrant struct {
	ID           int64 `json:"id"`
	AppID        int64 `json:"app_id"`
	CredentialID int64 `json:"credential_id"`
	// Alias is a stable, operator-chosen name for this grant, unique within the
	// app (Phase 197). It exists because a declarative consumer — an External
	// Secrets Operator SecretStore, say — has to name the secret in a manifest
	// held in git, and a credential's BIGSERIAL id is not stable across
	// environments, a restore, or a delete-and-recreate. Empty means the grant is
	// addressable by credential id only, which is every grant made before this
	// field existed.
	Alias     string    `json:"alias,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

// BrokerToken is a short-lived, single-use ticket the broker mints when a tool
// call is parked for approval (Phase 13). The agent presents its opaque token to
// resume and collect the post-approval result exactly once; the stored JTI is the
// token's SHA-256 hash, bound to the parked call and an expiry.
type BrokerToken struct {
	JTI    string `json:"-"` // SHA-256 hex of the opaque token
	CallID string `json:"call_id"`
	// Subject is the identity that parked the call and may therefore collect
	// its result (Phase 222; the 2026-08-26 audit's F-7): the same subject
	// string the broker uses to tell one agent from another — a static key's
	// row id, an attested workload's SPIFFE ID. Peek and Consume refuse any
	// other presenter as if the token did not exist. Empty on a row minted
	// before the binding existed, which spends for anyone for the remainder
	// of its TTL — the one-window upgrade path, not a bypass.
	Subject   string     `json:"-"`
	ExpiresAt time.Time  `json:"expires_at"`
	UsedAt    *time.Time `json:"used_at,omitempty"`
}

// Profile is a named, custom capability set (Phase 12) assignable to users as an
// alternative to the four built-in roles. Capabilities holds the stable
// capability names defined in internal/auth.
type Profile struct {
	ID           int64     `json:"id"`
	Name         string    `json:"name"`
	Capabilities []string  `json:"capabilities"`
	CreatedAt    time.Time `json:"created_at"`
}

// Setting is a persisted configuration override (Phase 12): a PAM_* key whose
// value takes precedence over the environment for the identity backends, SSO,
// and operational policy. Secret values (bind passwords, client secrets) are
// stored vault-encrypted (Value is a "v2:" token, Secret is true).
type Setting struct {
	Key       string    `json:"key"`
	Value     string    `json:"value"`
	Secret    bool      `json:"secret"`
	UpdatedAt time.Time `json:"updated_at"`
}

// BrokerAuditEvent is one entry in the broker's tamper-evident, keyed-HMAC
// hash-chained audit log (separate from the general audit_events trail). Each
// row's HMAC covers the previous row's HMAC, so any edit or truncation breaks
// the chain. The broker is the sole writer, so rows chain in id order.
type BrokerAuditEvent struct {
	ID         int64     `json:"id"`
	TS         time.Time `json:"ts"`
	Actor      string    `json:"actor"`        // agent name
	OnBehalfOf string    `json:"on_behalf_of"` // accountable owner / SVID on_behalf_of
	ActorChain string    `json:"actor_chain"`  // JSON array of the delegation actor chain
	Action     string    `json:"action"`
	Detail     string    `json:"detail"`
	Scope      string    `json:"scope"`
	PrevHash   []byte    `json:"-"`    // previous row's HMAC (chain link); derivable, not exposed
	HMAC       []byte    `json:"hmac"` // HMAC-SHA256(key, prev_hash || canonical(event))
}

// Session is a short-lived bearer token issued after a password login (e.g.
// Active Directory). Only the token's hex SHA-256 is stored (never serialized).
type Session struct {
	ID       int64  `json:"id"`
	Username string `json:"username"`
	Role     string `json:"role"`
	// Roles is the comma-separated set of directory-matched roles for a multi-group
	// login (empty for a single role), so the resolved principal gets their union.
	Roles     string    `json:"roles,omitempty"`
	Scope     string    `json:"scope"` // "" (full) | "enroll" (MFA enrollment only)
	TokenHash string    `json:"-"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// TargetID binds a session-MFA ticket (scope "session_mfa", Phase 244)
	// to the one target it was minted for; nil on every other session.
	TargetID *int64 `json:"target_id,omitempty"`
	// Remote and UserAgent record where the login was MINTED from (Phase 294):
	// the client address as the server resolved it, and the client's own
	// User-Agent, sanitised and bounded. They exist so a person looking at a
	// list of logins can tell their laptop from one they do not recognise —
	// nothing authorizes on them. UserAgent is client-supplied text and is
	// evidence of nothing; Remote is as trustworthy as PAM_TRUSTED_PROXY_HOPS
	// makes it. Both are empty on a row created before the columns existed.
	Remote string `json:"remote,omitempty"`
	// Groups are the groups the sign-in asserted (a directory's memberships,
	// an OIDC or SAML groups claim), in one spelling (PAMv2's Phase 16): kept
	// with the session and read at every use, so a grant to a group admits its
	// members until they sign in again without it. Empty for a token.
	Groups    []string `json:"groups,omitempty"`
	UserAgent string   `json:"user_agent,omitempty"`
	// CertSHA256 is the fingerprint of the client certificate a sign-in by
	// certificate was made with (PAMv2's Phase 19); "" for every other kind.
	// Every use of such a session presents that certificate, still good, or
	// is refused; and a door that cannot see one refuses it.
	CertSHA256 string `json:"cert_sha256,omitempty"`
	// LastUsedAt is when the session was last used (PAMv2's Phase 12),
	// stamped at most once a minute; nil when unused since it was made. A
	// portal login idle past PAM_LOGIN_IDLE_MIN is refused.
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// MFAEnrollment is a user's TOTP second factor. SecretEnc is the vault-encrypted
// TOTP secret (never serialized); Confirmed is set once the user proves they can
// generate a valid code.
type MFAEnrollment struct {
	Username  string    `json:"username"`
	SecretEnc string    `json:"-"`
	Confirmed bool      `json:"confirmed"`
	CreatedAt time.Time `json:"created_at"`
	// LastTOTPStep is the highest TOTP time-step counter accepted for this user,
	// used to reject a code replayed within the skew window.
	LastTOTPStep int64 `json:"-"`
	// SealedAs is the spelling of the name SecretEnc was sealed under, when it
	// is not Username: migration 0083 (PAMv2's Phase 9) renamed the row into
	// the one spelling, and SQL cannot re-seal a vaulted secret. Read it
	// through MFASecretAAD; an enrolment or a KEK rotation seals the secret
	// again under Username and clears it. Empty for every row sealed since.
	SealedAs string `json:"-"`
}

// MFASecretAAD is the AAD username's TOTP secret is sealed under: MFAAAD of
// the spelling the enrolment kept (sealedAs) when that is a spelling of
// username, and MFAAAD(username) otherwise. A spelling that names someone else
// is ignored, so the secret stays bound to its person: an envelope moved into
// another person's row does not open there.
func MFASecretAAD(username, sealedAs string) string {
	if sealedAs != "" && strings.ToLower(strings.TrimSpace(sealedAs)) == username {
		return MFAAAD(sealedAs)
	}
	return MFAAAD(username)
}

// WebAuthnCredential is one registered FIDO2/WebAuthn authenticator (a
// hardware key or a platform authenticator). A user may register several —
// unlike MFAEnrollment, Username is not the key: ID is a surrogate, since one
// account can hold more than one authenticator (a YubiKey and a phone).
//
// PublicKey is stored in the clear, deliberately: unlike MFAEnrollment's
// SecretEnc, this is a public key. Knowing it lets nobody forge an assertion —
// only the authenticator's private key, which never leaves the device, can do
// that — the same reasoning that already lets an SSH authorized_keys entry
// live unencrypted.
type WebAuthnCredential struct {
	ID                int64  `json:"id"`
	Username          string `json:"username"`
	CredentialID      []byte `json:"-"`
	PublicKey         []byte `json:"-"`
	AttestationType   string `json:"attestation_type,omitempty"`
	AttestationFormat string `json:"attestation_format,omitempty"`
	// Transports is a comma-separated hint list ("usb,nfc"), as reported by the
	// authenticator at registration; advisory only, never enforced.
	Transports string `json:"transports,omitempty"`
	AAGUID     []byte `json:"aaguid,omitempty"`
	// SignCount lets a future login detect a cloned authenticator: a genuine
	// device's counter only increases, so a login whose count does not exceed
	// the stored value indicates the credential was duplicated.
	SignCount    uint32     `json:"-"`
	CloneWarning bool       `json:"clone_warning,omitempty"`
	Name         string     `json:"name"` // user-chosen nickname, e.g. "YubiKey 5C"
	CreatedAt    time.Time  `json:"created_at"`
	LastUsedAt   *time.Time `json:"last_used_at,omitempty"`
}

// List-cursor semantics (Phase 44). Every top-level inventory list read takes a
// (limit, afterID) window: rows are returned in ascending id order, starting
// strictly after afterID, at most limit rows when limit > 0. limit <= 0 means
// "no cap" — reserved for in-process sweeps (rotation, reconciliation, the
// vendor sweeper); the HTTP handlers always pass a clamped limit so an
// authenticated client can never pull an unbounded result set. afterID <= 0
// starts from the beginning. Child lists scoped to one parent (a target's
// grants, a safe's members) stay unwindowed — they are bounded by their parent.

// The Store interface is composed from ROLE interfaces, one per domain, rather
// than written as one flat list. It had grown to 137 methods, which made it the
// main tax on every change — a new feature edits the interface and both
// implementations — and made it impossible for a consumer to state the small
// slice it actually needs.
//
// The pattern is not new here: `session.LiveStore`, `session.StepUpStore`,
// `ApprovalClaimStore` and `SafeReader` were already narrow views taken by the
// code that needed them. This applies the same idea to the whole surface.
//
// Store still embeds every role, so both implementations and every existing
// caller are unchanged — the method set is identical. What it buys is that a new
// consumer can depend on `store.CampaignStore` (14 methods) instead of
// `store.Store` (137), which is what makes a fake or a second backend tractable.

// TargetStore is the target inventory.
type TargetStore interface {
	// CreateTarget inserts a target, populating its ID and CreatedAt.
	//
	// SafeID on the passed struct is NOT persisted: a target's safe is set by
	// AssignTargetSafe and only there, the same way UpdateTarget never touches
	// it (see Target.SafeID), and no create path — the REST API included —
	// accepts a safe at creation. Set it here and pgstore drops it silently
	// while memstore happens to keep it, so a memstore-only test can pass while
	// the real backend has no assignment at all. Assign in a second call.
	CreateTarget(ctx context.Context, t *Target) error
	// ListTargets returns targets in the (limit, afterID) window, id-ascending.
	ListTargets(ctx context.Context, limit int, afterID int64) ([]Target, error)
	// GetTarget returns one target by ID, or ErrNotFound.
	GetTarget(ctx context.Context, id int64) (*Target, error)
	// UpdateTarget replaces the editable fields (Name, Host, Port, OSType,
	// Protocol, RequireApproval, RequireSessionMFA, RDPClipboard, RDPClipboardAudit) of the target
	// with t.ID, refreshing t's SafeID
	// and CreatedAt from the stored row. It deliberately does NOT touch the safe
	// assignment (AssignTargetSafe owns that). ErrNotFound if the target is
	// missing, ErrConflict if the new name is taken. Nor does it touch
	// RequireGrant, which it refreshes too (SetTargetRequireGrant owns that):
	// an edit of a host, made from a row read before a grant expired, must not
	// open the target — so fixing a host or port
	// no longer means delete + recreate, which cascades away the target's
	// credentials, grants, dependencies and safe assignment.
	UpdateTarget(ctx context.Context, t *Target) error
	// SetTargetRequireGrant sets or clears a target's RequireGrant, or
	// ErrNotFound. Clearing it is the only thing that opens a target the store
	// kept closed.
	SetTargetRequireGrant(ctx context.Context, id int64, require bool) error
	// DeleteTarget removes a target (cascading to its dependents), or ErrNotFound.
	DeleteTarget(ctx context.Context, id int64) error
}

// AgentInventoryStore is what only the agent broker asked of its inventory
// (PAMv2's Phase 5, over the columns of migration 0078): a target found by
// name and stopped for agents, a credential id reserved before its secret is
// sealed, a secret swapped only from the one its caller opened, an OAuth
// login completed the same way, and an agent's grants touched and removed.
type AgentInventoryStore interface {
	// GetTargetByName returns the target of exactly that name, or ErrNotFound.
	GetTargetByName(ctx context.Context, name string) (*Target, error)
	// DisableTarget stops a target for agents, keeping when, by whom and why,
	// only while it is not stopped: ErrConflict otherwise (of two at once,
	// exactly one does), ErrNotFound for an unknown id.
	DisableTarget(ctx context.Context, id int64, at time.Time, by, reason string) error
	// EnableTarget clears the stop: ErrConflict when the target is not
	// stopped, ErrNotFound for an unknown id.
	EnableTarget(ctx context.Context, id int64) error
	// ReserveCredentialID hands out the next credential id without a row, so
	// the caller can seal the secret under CredentialAAD(target, id) and
	// insert it already sealed: CreateCredential keeps an ID set on it.
	ReserveCredentialID(ctx context.Context) (int64, error)
	// SwapCredentialSecret replaces the sealed secret with newEnc and stamps
	// RotatedAt, only while the row still holds oldEnc (ErrConflict otherwise,
	// ErrNotFound when the row is gone), and clears any DoubleLock, as
	// RotateCredentialSecret does: a rotation on the target that never
	// overwrites a secret it did not verify.
	SwapCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error
	// ConnectCredential completes an OAuth login: the sealed secret swapped
	// from oldEnc, the scope set and ConnectedAt stamped, only on a credential
	// not yet connected (ErrConflict otherwise, ErrNotFound when gone).
	ConnectCredential(ctx context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error
	// SetScopeChallenge records the scope an upstream asked an oauth_login
	// credential for; ErrNotFound for an unknown id or another type.
	SetScopeChallenge(ctx context.Context, id int64, scope string) error
	// TouchTargetGrant stamps a grant's LastUsedAt; ErrNotFound for an unknown id.
	TouchTargetGrant(ctx context.Context, id int64, at time.Time) error
	// DeleteAgentGrants removes the grants to the agent (GrantSubjectAgent):
	// on one target when targetID > 0, ErrNotFound when it has none there, or
	// on every target when targetID is 0. It returns how many it removed.
	DeleteAgentGrants(ctx context.Context, targetID int64, agent string) (int, error)
	// ListAgentGrants returns the grants to agents, of one target when
	// targetID > 0 or of every target, in id order.
	ListAgentGrants(ctx context.Context, targetID int64) ([]TargetGrant, error)
	// DeleteAgentGrant removes the grant of that id only if it is a grant to
	// an agent: ErrNotFound otherwise, so the agent broker, which reads only
	// agents' grants, cannot remove a person's by naming its id.
	DeleteAgentGrant(ctx context.Context, id int64) error
}

// CredentialStore is the vaulted credentials and the consumers that
// depend on them.
type CredentialStore interface {
	// CreateCredential inserts a credential for a target, or ErrNotFound if
	// the target is missing. An ID set on c (from ReserveCredentialID) is kept,
	// so a secret sealed under it can be inserted in the same write.
	CreateCredential(ctx context.Context, c *Credential) error
	// ListCredentials returns credentials for one target (or all when targetID
	// is 0) in the (limit, afterID) window, id-ascending, WITH SecretEnc
	// populated. That is deliberate, not an oversight: several real internal
	// callers — -rotate-kek's exhaustive re-wrap, the credential lifecycle
	// reconciler, findProvisioner (db_zsp), and every JIT-decrypt path that
	// resolves "the target's credential" by username rather than by ID
	// (dbproxy.lookupTargetCred, the RDP/VNC viewer, REST WinRM, the broker's
	// ssh_exec/winrm_exec tools) — all list first and decrypt from the result
	// afterward, exactly so every authorization gate can run before any
	// plaintext exists. Stripping the secret here would silently break every
	// one of them. A caller that only needs to DISPLAY a list — the REST
	// inventory endpoint, the broker's own list_credentials tool — uses
	// ListCredentialsMeta instead (Phase 145).
	ListCredentials(ctx context.Context, targetID int64, limit int, afterID int64) ([]Credential, error)
	// ListCredentialsMeta is ListCredentials without SecretEnc, DoubleLockVerifier
	// or DoubleLockEnc (Phase 145) — all three are json:"-" and unbounded, so a
	// caller that only lists credentials for display (never decrypts one from
	// the result) uses this instead and skips paying for ciphertext it will
	// never read. A file-attachment secret makes that cost real: it is no
	// longer a small fixed-size token, potentially up to PAM_CREDENTIAL_FILE_MAX_KB
	// per row. Getting this wrong in the other direction is the dangerous one —
	// see ListCredentials's own doc comment before pointing a new caller here.
	ListCredentialsMeta(ctx context.Context, targetID int64, limit int, afterID int64) ([]Credential, error)
	// GetCredential returns one credential by ID, or ErrNotFound.
	GetCredential(ctx context.Context, id int64) (*Credential, error)
	// UpdateCredentialSecretEnc replaces a credential's encrypted secret (used
	// by vault key rotation). It deliberately does NOT touch rotated_at — a KEK
	// re-wrap is not a credential rotation.
	UpdateCredentialSecretEnc(ctx context.Context, id int64, secretEnc string) error
	// RotateCredentialSecret replaces the encrypted secret AND stamps rotated_at
	// (used by the credential-lifecycle rotation, where the secret on the target
	// actually changed). Also clears any DoubleLock (Phase 135): a DoubleLockEnc
	// sealed under the OLD secret is now stale, and the password that produced
	// it is not available here to re-seal a new one — the holder must re-enable
	// DoubleLock afterward. UpdateCredentialSecretEnc (the KEK re-wrap path,
	// same plaintext under a new KEK) deliberately does NOT do this.
	RotateCredentialSecret(ctx context.Context, id int64, secretEnc string, rotatedAt time.Time) error
	// SetCredentialDoubleLock enables DoubleLock on a credential (Phase 135):
	// holder is a display name (never the password), verifier is a salted
	// PBKDF2 hash used only to distinguish a wrong password from a corrupted
	// token, and enc is the secret re-encrypted under a key derived from the
	// password. ErrNotFound if absent.
	SetCredentialDoubleLock(ctx context.Context, id int64, holder, verifier, enc string) error
	// ClearCredentialDoubleLock disables DoubleLock on a credential, or
	// ErrNotFound if absent.
	ClearCredentialDoubleLock(ctx context.Context, id int64) error
	// DeleteCredential removes a credential by ID, or ErrNotFound.
	DeleteCredential(ctx context.Context, id int64) error

	// CreateCredentialDependency declares a consumer of a credential (ErrNotFound
	// if the credential does not exist).
	CreateCredentialDependency(ctx context.Context, d *CredentialDependency) error
	// ListCredentialDependencies returns a credential's declared consumers.
	ListCredentialDependencies(ctx context.Context, credentialID int64) ([]CredentialDependency, error)
	// DeleteCredentialDependency removes a dependency by ID, or ErrNotFound.
	DeleteCredentialDependency(ctx context.Context, id int64) error
}

// GrantStore is who may reach what: direct target grants, and safes with
// their members (the two paths EffectiveTargetGrants folds together).
type GrantStore interface {
	// CreateTargetGrant adds an authorization grant to a target.
	CreateTargetGrant(ctx context.Context, g *TargetGrant) error
	// CreateLabelRule adds a label rule (Phase 250), ErrConflict on a rule with
	// the same selector, subject and effect. The caller validates the selector
	// first: an unparsable one matches nothing, which would silently disarm a
	// deny rule.
	CreateLabelRule(ctx context.Context, r *LabelRule) error
	// ListLabelRules returns every label rule, ordered by id. Label rules are a
	// deployment-wide policy list, not a per-target one — there is no target to
	// scope the read by, since a rule names none.
	ListLabelRules(ctx context.Context) ([]LabelRule, error)
	// DeleteLabelRule removes a label rule by ID, or ErrNotFound. The targets
	// an allow rule matched are left requiring a grant (Target.RequireGrant).
	DeleteLabelRule(ctx context.Context, id int64) error
	// ListTargetGrants returns the grants for a target.
	ListTargetGrants(ctx context.Context, targetID int64) ([]TargetGrant, error)
	// DeleteTargetGrant removes a grant by ID, or ErrNotFound.
	DeleteTargetGrant(ctx context.Context, id int64) error
	// SweepExpiredGrants deletes every target grant and safe membership whose
	// ExpiresAt is at or before now (Phase 240), returning the deleted rows so
	// the caller can audit each one. Rows with no expiry are never touched. A
	// target that loses a grant this way is left requiring one
	// (Target.RequireGrant), so it does not open when its last grant expires.
	SweepExpiredGrants(ctx context.Context, now time.Time) ([]TargetGrant, []SafeMember, error)
	// EffectiveTargetGrants returns a target's direct grants unioned with the
	// grants derived from its safe's membership (Phase 17) and with every label
	// rule whose selector matches the target's labels (Phase 250, Via
	// GrantViaLabel, carrying the rule's Effect). The connect-time
	// authorization decision uses this, so a target in a safe is reachable by the
	// safe's members. An empty result means the target is unrestricted (open) —
	// and note that a DENY row is not emptiness: see auth.CanAccessTargetAt for
	// why a deny row refuses without gating.
	EffectiveTargetGrants(ctx context.Context, targetID int64) ([]TargetGrant, error)
	// GrantsForSubjects is EffectiveTargetGrants read from the other side
	// (Phase 189): instead of "who may reach this target", it answers "which
	// grants name any of these subjects", across the whole estate, in one read.
	// The subjects are the identifiers one principal presents — its username and
	// every role it holds — so a caller asks once rather than per target.
	//
	// The same three paths are folded as EffectiveTargetGrants folds them, and each
	// row records which one it came from in Via (GrantViaGrant / GrantViaSafe /
	// GrantViaLabel)
	// so a review can say WHY, not just that. Rows are ordered by target id, then
	// by path (GrantViaGrant before GrantViaSafe), then by subject — a
	// SubjectGrant carries no grant id of its own, so there is nothing finer to
	// order by, and callers that need one row per target pick it themselves (see
	// auth.bestGrant). An empty result does NOT mean "reaches nothing": a target with no
	// grants at all is open to any connect-capable principal, which is a fact
	// about the target, not about the subject — see GatedTargetIDs.
	GrantsForSubjects(ctx context.Context, subjects []GrantSubject) ([]SubjectGrant, error)
	// GatedTargetIDs returns the ids of every target that has at least one
	// effective ALLOW grant (a direct grant, a member of the safe it sits in,
	// or a matching allow label rule — a deny rule never gates, Phase 250),
	// ascending. It is the missing half of the subject-indexed view: a target
	// absent from this set has no grants, and an ungated target that is not in a
	// safe is open. Exactly equivalent to len(EffectiveTargetGrants(id)) > 0 for
	// every target, computed in one read instead of one per target.
	GatedTargetIDs(ctx context.Context) ([]int64, error)
	// ReachGrantSnapshot returns GrantsForSubjects and GatedTargetIDs together,
	// from ONE CONSISTENT VIEW of the estate. It exists because the two answers
	// are only meaningful against each other: "this target is gated" and "these
	// are the subject's grants on it" combine into a reachability decision, and
	// if the two halves come from different moments the combination describes an
	// estate that never existed.
	//
	// Read separately, either order is wrong in one direction. Gated first: a
	// grant created in the window leaves the target ungated in the older
	// snapshot and it is reported OPEN — reachable by anyone — at the moment
	// somebody restricted it. Grants first: revoking THIS subject's grant on a
	// target other grants still hold leaves the deleted row in hand and the
	// target still gated, so it is reported reachable via a grant that no longer
	// exists. Phase 191 swapped the order and closed the first; this closes both,
	// which is the only version that does not trade one window for another.
	//
	// Implementations must make the two reads atomic with respect to writers —
	// pgstore uses a read-only REPEATABLE READ transaction, memstore holds its
	// lock across both.
	ReachGrantSnapshot(ctx context.Context, subjects []GrantSubject) (grants []SubjectGrant, gated []int64, err error)

	// CreateSafe inserts a safe, populating its ID and CreatedAt.
	CreateSafe(ctx context.Context, s *Safe) error
	// ListSafes returns safes in the (limit, afterID) window, id-ascending
	// (creation order — the stable order a cursor needs).
	ListSafes(ctx context.Context, limit int, afterID int64) ([]Safe, error)
	// GetSafe returns a safe by ID, or ErrNotFound.
	GetSafe(ctx context.Context, id int64) (*Safe, error)
	// UpdateSafe replaces the Name and Description of the safe with s.ID,
	// refreshing s.CreatedAt from the stored row. ErrNotFound if the safe is
	// missing, ErrConflict if the new name is taken. Membership and target
	// assignment are untouched — renaming a safe never changes who may reach what.
	UpdateSafe(ctx context.Context, s *Safe) error
	// DeleteSafe removes a safe by ID (its members cascade; member targets are
	// unassigned and left requiring a grant, Target.RequireGrant), or
	// ErrNotFound.
	DeleteSafe(ctx context.Context, id int64) error
	// AddSafeMember adds a member to a safe (ErrConflict on a duplicate subject,
	// ErrNotFound if the safe does not exist).
	AddSafeMember(ctx context.Context, m *SafeMember) error
	// ListSafeMembers returns a safe's members ordered by id.
	ListSafeMembers(ctx context.Context, safeID int64) ([]SafeMember, error)
	// DeleteSafeMember removes a safe member by ID, or ErrNotFound.
	DeleteSafeMember(ctx context.Context, id int64) error
	// AssignTargetSafe sets (or clears, when safeID is nil) a target's safe.
	AssignTargetSafe(ctx context.Context, targetID int64, safeID *int64) error
}

// CertificationStore is access certification — campaigns, their items, and
// the recurrence and reminder schedules behind them.
type CertificationStore interface {
	// CreateCampaign inserts a certification campaign, populating ID/CreatedAt.
	CreateCampaign(ctx context.Context, c *Campaign) error
	// ListCampaigns returns all campaigns, newest first.
	ListCampaigns(ctx context.Context) ([]Campaign, error)
	// GetCampaign returns a campaign by ID, or ErrNotFound.
	GetCampaign(ctx context.Context, id int64) (*Campaign, error)
	// CloseCampaign marks a campaign closed at the given time, or ErrNotFound.
	// Closing a recurring anchor also ends the series, because ListDueCampaigns
	// only considers open ones.
	CloseCampaign(ctx context.Context, id int64, at time.Time) error
	// ListCampaignsToRemind returns the OPEN campaigns whose next reminder has
	// come due, oldest first. Closed is not a reminder: the review is over.
	ListCampaignsToRemind(ctx context.Context, now time.Time) ([]Campaign, error)
	// SetCampaignRemindAt schedules (or, with nil, cancels) a campaign's next
	// reminder. ErrNotFound if the campaign is absent.
	SetCampaignRemindAt(ctx context.Context, id int64, at *time.Time) error
	// ListDueCampaigns returns the OPEN recurring anchors whose next run has
	// arrived, oldest first. Scoped deliberately narrowly: a closed anchor is a
	// stopped series, and a campaign with no recurrence is not a schedule.
	ListDueCampaigns(ctx context.Context, now time.Time) ([]Campaign, error)
	// SetCampaignNextRun moves an anchor's next occurrence. ErrNotFound if the
	// campaign is absent. Called after a spawn, so a failure to advance repeats
	// the spawn on the next tick rather than skipping one — duplicating a review
	// is recoverable, silently missing a quarter's recertification is not.
	SetCampaignNextRun(ctx context.Context, id int64, next time.Time) error
	// AddCampaignItem adds one access item to a campaign (ErrNotFound if absent).
	AddCampaignItem(ctx context.Context, item *CampaignItem) error
	// ListCampaignItems returns a campaign's items ordered by id.
	ListCampaignItems(ctx context.Context, campaignID int64) ([]CampaignItem, error)
	// SetCampaignItemReviewer reassigns one item, or ErrNotFound. An empty
	// reviewer unassigns it.
	SetCampaignItemReviewer(ctx context.Context, itemID int64, reviewer string) error
	// ListItemsForReviewer returns the PENDING items assigned to reviewer across
	// every OPEN campaign, oldest first — a reviewer's queue. A campaign that is
	// closed is not work; an item already decided is not work.
	ListItemsForReviewer(ctx context.Context, reviewer string) ([]CampaignItem, error)
	// GetCampaignItem returns one item by ID, or ErrNotFound.
	GetCampaignItem(ctx context.Context, id int64) (*CampaignItem, error)
	// DecideCampaignItem records a certify/revoke decision on an item.
	DecideCampaignItem(ctx context.Context, id int64, decision, decidedBy string, at time.Time) error
}

// ApprovalStore is the four-eyes access-request workflow and the use-time
// approval claim.
type ApprovalStore interface {
	// Access requests (4-eyes approval workflow).
	CreateAccessRequest(ctx context.Context, ar *AccessRequest) error
	// GetAccessRequest returns one access request by ID, or ErrNotFound.
	GetAccessRequest(ctx context.Context, id int64) (*AccessRequest, error)
	// ListAccessRequests returns requests with the given status (all when
	// status is "") in the (limit, afterID) window, id-ascending.
	ListAccessRequests(ctx context.Context, status string, limit int, afterID int64) ([]AccessRequest, error)
	// DecideAccessRequest records an approve/deny decision by approver.
	DecideAccessRequest(ctx context.Context, id int64, status, approver string, decidedAt time.Time) error
	// SetApprovalState records a multi-approver decision (Phase 21): the updated
	// distinct-approver set, the resulting status ("pending" while partial,
	// "approved" once the required count is met), the final approver, and the
	// decided-at time (nil while still partial).
	// approvedAs is the parallel role snapshot (AccessRequest.ApprovedAs).
	SetApprovalState(ctx context.Context, id int64, approvedBy, approvedAs, status, approver string, decidedAt *time.Time) error
	// NoteAccessRequest appends "<approver>: <note>" to the request's Notes
	// (Phase 274), or ErrNotFound.
	NoteAccessRequest(ctx context.Context, id int64, approver, note string) error
	// ShortenAccessRequest moves the request's ExpiresAt EARLIER to expiresAt
	// (Phase 274: the approver's granted duration); a later instant is
	// ignored — an approver can shorten what was asked, never extend it.
	ShortenAccessRequest(ctx context.Context, id int64, expiresAt time.Time) error
	// CancelAccessRequest moves an APPROVED request to "cancelled" (Phase 274)
	// — compare-and-set on approved; ErrConflict if it is not approved,
	// ErrNotFound if absent.
	CancelAccessRequest(ctx context.Context, id int64, approver string, at time.Time) error
	// ExpirePendingAccessRequests moves every PENDING request created before
	// olderThan to "expired" (Phase 274, the approval timeout) and returns
	// the rows it changed.
	ExpirePendingAccessRequests(ctx context.Context, olderThan time.Time) ([]AccessRequest, error)
	// HasActiveApproval reports whether requester has an approved, unexpired
	// request for targetID as of now. A consumed single-use approval is not
	// active.
	HasActiveApproval(ctx context.Context, requester string, targetID int64, now time.Time) (bool, error)
	// ActiveApprovals returns EVERY approval that could admit requester to
	// targetID as of now, WITHOUT consuming any of them, most-preferred first
	// (standing approvals before single-use ones, then oldest id) and capped at
	// limit. It exists so a use-time check can inspect the admitting request
	// (its ITSM ticket, Phase 60) before deciding to burn it.
	//
	// It returns the whole set rather than the single front-runner because the
	// caller must be free to move on to the next candidate (Phase 61a's sibling
	// finding, fixed in 60a): peeking at one approval and then consuming
	// "whichever the store picks" let a use be admitted on an approval whose
	// ticket was never checked, and let one approval with a cancelled ticket
	// permanently shadow a valid one behind it.
	ActiveApprovals(ctx context.Context, requester string, targetID int64, now time.Time, limit int) ([]AccessRequest, error)
	// ConsumeApproval is the use-time twin of HasActiveApproval (Phase 26): it
	// reports whether requester holds an active approval for targetID and, when
	// the only active approval is single-use (OneTime), atomically burns it by
	// stamping ConsumedAt so it cannot admit a second use. A standing
	// (non-one-time) active approval is preferred and left untouched.
	// consumedID is the burned request's ID (0 when nothing was consumed).
	// Atomic under concurrent use: one single-use approval admits exactly one
	// of two racing consumers.
	ConsumeApproval(ctx context.Context, requester string, targetID int64, now time.Time) (ok bool, consumedID int64, err error)
	// ConsumeApprovalByID claims ONE NAMED approval — the one the caller
	// inspected — rather than whichever the store would have picked. ok is false
	// when that approval is no longer active for (requester, targetID) as of
	// now, which includes a concurrent use having burned it first; that is not
	// an error, it is the caller's cue to try its next candidate. A single-use
	// approval is burned atomically, so exactly one of two racing consumers
	// wins; a standing one is confirmed and left untouched.
	//
	// The requester and targetID are re-checked here and not taken on trust:
	// an id alone must never be able to claim somebody else's approval.
	ConsumeApprovalByID(ctx context.Context, id int64, requester string, targetID int64, now time.Time) (ok bool, err error)

	// ListDueAccessRequests returns the approved recurring anchors whose next
	// run has arrived, oldest first (Phase 120) — the AccessRequest analogue
	// of ListDueCampaigns. Scoped narrowly on purpose: a denied or still-
	// pending anchor is not a live series, and a request with no recurrence
	// is not a schedule.
	ListDueAccessRequests(ctx context.Context, now time.Time) ([]AccessRequest, error)
	// SetAccessRequestNextRun moves an anchor's next occurrence, or sets it
	// for the first time on approval. ErrNotFound if the request is absent.
	SetAccessRequestNextRun(ctx context.Context, id int64, next time.Time) error
	// StopAccessRequestRecurrence ends a recurring anchor's series (RecurDays
	// -> 0, NextRunAt -> nil) — the stop button an operator reaches for first,
	// so it has to just work. Idempotent: stopping an already one-off request
	// succeeds without error. ErrNotFound if the request is absent.
	StopAccessRequestRecurrence(ctx context.Context, id int64) error
}

// CheckoutStore is exclusive, time-boxed credential leases.
type CheckoutStore interface {
	// Credential checkout/check-in (exclusive time-boxed leases).
	// CreateCheckout fails with ErrConflict if the credential already has an
	// active (unreturned, unexpired) checkout as of now.
	CreateCheckout(ctx context.Context, co *Checkout, now time.Time) error
	// GetActiveCheckout returns the active checkout for a credential, or ErrNotFound.
	GetActiveCheckout(ctx context.Context, credentialID int64, now time.Time) (*Checkout, error)
	// CheckinCheckout marks a checkout returned; ErrNotFound if missing or already returned.
	CheckinCheckout(ctx context.Context, id int64, at time.Time) error
	// ReopenCheckout undoes a CheckinCheckout: the checkout is unreturned again,
	// with the expiry it had. It exists for one caller. Closing a lease is how
	// the server claims the right to rotate the secret its holder saw; when that
	// rotation then fails, the secret is still valid, and a lease that stayed
	// closed would let the credential be leased to someone else. ErrNotFound if
	// the checkout is missing or was not returned; ErrConflict if the credential
	// has gained another unreturned checkout in the meantime.
	ReopenCheckout(ctx context.Context, id int64) error
	// ListCheckouts lists checkouts in the (limit, afterID) window,
	// id-ascending; activeOnly limits to unreturned, unexpired ones.
	ListCheckouts(ctx context.Context, activeOnly bool, now time.Time, limit int, afterID int64) ([]Checkout, error)
	// GetCheckout returns one checkout by ID, or ErrNotFound (Phase 120) — the
	// by-ID twin of GetActiveCheckout (which looks up by credential instead),
	// needed so the extend handler can check the caller is the lease's own
	// holder before extending it.
	GetCheckout(ctx context.Context, id int64) (*Checkout, error)
	// ExtendCheckout pushes an active (unreturned, unexpired as of now)
	// checkout's expiry to newExpiresAt (Phase 120). ErrNotFound if the
	// checkout is missing, already returned, or already expired — an
	// extension is a continuation, not a resurrection: a lapsed lease must be
	// checked out again fresh rather than revived past its own deadline. The
	// caller (not the store) is responsible for validating newExpiresAt
	// against any configured ceiling, matching how CreateCheckout's own
	// expiry is entirely caller-computed.
	ExtendCheckout(ctx context.Context, id int64, newExpiresAt, now time.Time) error
}

// CredentialSecretVersion is a secret a credential USED to hold (Phase 302),
// kept — still encrypted — so that a rotation which went wrong can be undone
// from the vault instead of from somebody's memory.
//
// SecretEnc is the ciphertext exactly as it sat in the credential row: the
// same KEK envelope, the same AAD (CredentialAAD of TargetID and
// CredentialID). Restoring a version is therefore moving a ciphertext back,
// with no plaintext in between, and a version is unreadable by exactly the
// people the credential's own secret is unreadable by. It is never
// serialized.
type CredentialSecretVersion struct {
	ID           int64  `json:"id"`
	CredentialID int64  `json:"credential_id"`
	TargetID     int64  `json:"target_id"`
	SecretEnc    string `json:"-"`
	// ReplacedAt is when this secret stopped being the current one, and
	// ReplacedBy who or what replaced it. Reason says how: "rotate" (a
	// rotation set a new one), "restore" (an older version was put back,
	// and this is what it displaced) or "set" (the secret the target already
	// had was vaulted in its place).
	ReplacedAt time.Time `json:"replaced_at"`
	ReplacedBy string    `json:"replaced_by"`
	Reason     string    `json:"reason"`
}

// CredentialSecretVersionStore keeps the last few secrets a credential held
// (Phase 302, PAM_SECRET_VERSIONS).
type CredentialSecretVersionStore interface {
	// AddCredentialSecretVersion records v as the newest version of its
	// credential, populating ID and ReplacedAt, and prunes that credential's
	// versions to the newest keep in the same call. ErrNotFound if the
	// credential is gone.
	AddCredentialSecretVersion(ctx context.Context, v *CredentialSecretVersion, keep int) error
	// ListCredentialSecretVersions returns a credential's versions, newest
	// first. credentialID 0 returns EVERY version of every credential, by ID
	// — the read a KEK rotation needs to re-wrap them all.
	ListCredentialSecretVersions(ctx context.Context, credentialID int64) ([]CredentialSecretVersion, error)
	// TakeCredentialSecretVersion removes one version and returns it, or
	// ErrNotFound: restoring a version consumes it, and two concurrent
	// restores of one version cannot both succeed.
	TakeCredentialSecretVersion(ctx context.Context, id int64) (*CredentialSecretVersion, error)
	// UpdateCredentialSecretVersionEnc replaces a version's ciphertext (KEK
	// rotation), or ErrNotFound.
	UpdateCredentialSecretVersionEnc(ctx context.Context, id int64, secretEnc string) error
}

// PasswordHistoryStore is a credential's rotation history — SHA-256 hashes of
// its past secrets, never the secrets themselves — checked at rotation time
// to enforce PAM_PASSWORD_HISTORY_COUNT reuse prevention (Phase 120). A bare
// SHA-256 is sufficient here (not HMAC-keyed like a bearer token hash) because
// generated passwords are high-entropy random strings, not user-chosen
// low-entropy ones — nothing a rainbow table gains purchase on.
type PasswordHistoryStore interface {
	// RecordPasswordHistory appends secretHash to credentialID's history and
	// prunes anything beyond the most recent keep entries in the same call, so
	// the table never grows unbounded relative to what reuse-prevention can
	// actually check against. Callers gate this on keep > 0 themselves — a
	// deployment with history checking off should not pay even the write.
	RecordPasswordHistory(ctx context.Context, credentialID int64, secretHash string, at time.Time, keep int) error
	// RecentPasswordHashes returns up to limit of a credential's most recent
	// rotation hashes, newest first.
	RecentPasswordHashes(ctx context.Context, credentialID int64, limit int) ([]string, error)
}

// TrailStore is the one trail (PAMv2's Phase 6): the store side of the chain
// library (auditchain.Store) over the audit rows of ChainTrail, and the chain
// AppendAudit writes every row with once it is set (SetTrail).
type TrailStore interface {
	// SetTrail makes every AppendAudit from now on a row of the one trail,
	// chained by c. Call once at startup, before serving.
	SetTrail(c *auditchain.Chain)
	// AppendChainLinked appends a row of the one trail, linked to its head
	// under the store's append lock: link receives the head (nil for the first
	// row) and returns the row to write.
	AppendChainLinked(ctx context.Context, link func(head *auditchain.Event) auditchain.Event) (auditchain.Event, error)
	// ListChainAfter returns the one trail's rows after an id, in id order, at
	// most limit (0 is no limit).
	ListChainAfter(ctx context.Context, afterID int64, limit int) ([]auditchain.Event, error)
	// GetChainHead returns the one trail's last row, or (nil, nil) when it has none.
	GetChainHead(ctx context.Context) (*auditchain.Event, error)
	// ReserveAuditIDs makes the next audit row's id greater than above, under
	// the append lock; ids already past it are left as they are. The agent
	// broker lifts them above its own rows' when its trail joins this one, so
	// that a cursor into either is unambiguous (PAMv2's Phase 6).
	ReserveAuditIDs(ctx context.Context, above int64) error
	// ChainAnchor is the anchor the trail was last cut behind (PAMv2's Phase
	// 17); ok is false when it never was (auditchain.Anchored).
	ChainAnchor(ctx context.Context) (throughID int64, head []byte, ok bool, err error)
	// LastChainBefore is the trail's last row written before t, or nil.
	LastChainBefore(ctx context.Context, t time.Time) (*auditchain.Event, error)
	// CutTrail deletes the trail's rows through throughID and keeps head, the
	// HMAC of the last of them, as the anchor, in one transaction; it returns
	// how many rows went. Called only after they were archived and the cut
	// recorded (auditchain.ActionTrailCut).
	CutTrail(ctx context.Context, throughID int64, head []byte) (int64, error)
}

// RunSummary is one agent run reconstructed from the trail by its session:
// the agent broker's run view (PAMv2's Phase 6, over the one trail).
type RunSummary struct {
	SessionID string    `json:"session_id"`
	Agent     string    `json:"agent"`
	Owner     string    `json:"owner"`
	Client    string    `json:"client,omitempty"`
	FirstAt   time.Time `json:"first_at"`
	LastAt    time.Time `json:"last_at"`
	Events    int       `json:"events"`
	Executed  int       `json:"executed"`
	Denied    int       `json:"denied"`
	Pending   int       `json:"pending"`
}

// ChainQuery finds the trail's rows of one action, newest first: of an actor,
// a run, inside a window, whose detail contains every given part.
type ChainQuery struct {
	Action    string
	Actor     string
	SessionID string
	Since     time.Time
	Before    time.Time
	Contains  []string
	// Limit caps the rows; zero or less is DefaultChainQueryLimit.
	Limit int
}

// DefaultChainQueryLimit is ChainQuery's limit when it names none.
const DefaultChainQueryLimit = 64

// The agent broker's actions a run summary counts (PAMv2's Phase 6): its
// executed, denied and parked calls, and the decisions that settle a parked
// one (Pending is the parked minus these, never below zero).
const (
	RunActionExecuted       = "broker.tool_call.executed"
	RunActionDenied         = "broker.tool_call.denied"
	RunActionApprovalDenied = "broker.approval.denied"
	RunActionPending        = "broker.tool_call.pending_approval"
)

// RunDecidedActions settle a parked call.
var RunDecidedActions = []string{"broker.approval.granted", "broker.approval.denied", "broker.approval.expired", "broker.tool_call.withdrawn"}

// TrailReadStore is how the agent broker reads the one trail (PAMv2's Phase
// 6): its chain's rows (ChainTrail), the runs they make, what an actor did in
// a window, and the backlog its stream to a SIEM is behind by.
type TrailReadStore interface {
	// ListChain returns the trail's rows oldest first, at most limit (0 is all).
	ListChain(ctx context.Context, limit int) ([]auditchain.Event, error)
	// ListChainBySession returns one run's rows, oldest first ("" is none).
	ListChainBySession(ctx context.Context, sessionID string) ([]auditchain.Event, error)
	// FindChain returns the rows q finds, newest first.
	FindChain(ctx context.Context, q ChainQuery) ([]auditchain.Event, error)
	// CountChainActions counts an actor's trail rows of the given actions since a time.
	CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error)
	// ListRuns returns the runs, latest first, at most limit (0 is all).
	ListRuns(ctx context.Context, limit int) ([]RunSummary, error)
	// ListChainBetween returns the trail's rows stamped in [since, until)
	// after an id, oldest first, at most limit (0 is all).
	ListChainBetween(ctx context.Context, since, until time.Time, afterID int64, limit int) ([]auditchain.Event, error)
	// CountAuditActions counts an actor's audit rows of the given actions since
	// a time, in every chain.
	CountAuditActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error)
	// AuditBacklog reports how many audit rows lie after an id, up to max, and
	// the highest id.
	AuditBacklog(ctx context.Context, after int64, max int) (rows int, head int64, err error)
}

// AuditStore is the primary audit trail, its optional hash chain, and the
// reads that export or prune it.
type AuditStore interface {
	// AppendAudit appends an audit event, populating its ID and TS. When an audit
	// HMAC key has been configured (EnableAuditChain), the event is linked into the
	// tamper-evident chain (prev_hash/hmac) as part of the same atomic append.
	AppendAudit(ctx context.Context, e *AuditEvent) error
	// EnableAuditChain turns on tamper-evident chaining of the primary audit trail
	// using the given HMAC key (KeySize bytes). Passing nil/empty disables it (the
	// default). Call once at startup, before serving.
	EnableAuditChain(key []byte)
	// VerifyAuditChain recomputes the chain over every audit event in order and
	// reports whether it is intact. brokeAtID is the id of the first event whose
	// HMAC does not match (0 when ok). It errors if the chain is not enabled.
	VerifyAuditChain(ctx context.Context) (ok bool, brokeAtID int64, err error)
	// GetAuditHead returns the most recent chained audit event (for a signed
	// checkpoint that detects tail truncation), or (nil, nil) when the chain is
	// empty. Unaffected by whether chaining is enabled — it simply reads the latest
	// row that carries an HMAC. Since PAMv2's Phase 6 this and VerifyAuditChain
	// read the server's keyed chain from before (ChainKeyed) only; the one trail
	// is TrailStore's.
	GetAuditHead(ctx context.Context) (*AuditEvent, error)
	// ListAudit returns the most recent audit events, newest first.
	//
	// limit semantics are part of the contract, and both implementations must
	// obey them exactly:
	//   limit <= 0            → DefaultAuditPage events
	//   limit >  MaxAuditPage → MaxAuditPage events (capped, NOT reduced)
	//   otherwise             → at most limit events
	//
	// The "capped, not reduced" clause is the one that was wrong. pgstore used to
	// collapse any limit above 500 back to the 100 default, so asking for more
	// returned dramatically FEWER — while memstore returned everything it had.
	// A caller asking for 2000 got 2000 in tests and 100 in production, which is
	// the worst possible way for two implementations of one interface to differ.
	ListAudit(ctx context.Context, limit int) ([]AuditEvent, error)
	// QueryAudit is ListAudit filtered and paged (PAMv2's Phase 17): newest
	// first, within the window, by actor (any capitals) and action (exact, or
	// a prefix ending in "*"), before an id.
	QueryAudit(ctx context.Context, q AuditQuery) ([]AuditEvent, error)
	// ExportAudit returns every audit event with since <= ts < until, ordered
	// oldest-first (for NIS2 incident-report exports). A zero since means "from
	// the beginning"; a zero until means "up to now".
	ExportAudit(ctx context.Context, since, until time.Time) ([]AuditEvent, error)
	// ExportAuditActor is ExportAudit for one actor's rows, from since on:
	// what scoring one agent reads (the audit of 2026-12-10 found every
	// score reading the whole window).
	ExportAuditActor(ctx context.Context, actor string, since time.Time) ([]AuditEvent, error)
	// ExportAuditActions is ExportAudit restricted to the given actions
	// (review of 274-280): the reports read a year of trail but need only
	// the half-dozen actions that record access, and loading every
	// per-statement db.query row of a year to count logins was an
	// unbounded read any auditor could trigger. An empty list returns
	// nothing.
	ExportAuditActions(ctx context.Context, since, until time.Time, actions []string) ([]AuditEvent, error)
	// AuditActivityByActor counts, per actor, the audit rows in
	// [since, until) whose action is NOT in exclude (Phase 306). It answers
	// "which accounts did anything at all?" for the hygiene report without
	// loading the window: the count is made where the rows are. Actors with
	// no counted row are absent; an empty actor is never counted. A zero
	// since means from the beginning, a zero until means now.
	AuditActivityByActor(ctx context.Context, since, until time.Time, exclude []string) (map[string]int, error)
	// LatestAuditByAction returns the most recent audit event with the given
	// action, or (nil, nil) when there is none.
	//
	// It exists so a periodic job can find its own high-water mark in the trail
	// rather than keeping a separate cursor that could disagree with reality —
	// retention's archiver reads the last `audit.archived` to know where the
	// previous archive finished. Scanning a page of recent events instead would
	// silently lose the marker on a busy system, and losing it means re-exporting
	// history that is already archived.
	LatestAuditByAction(ctx context.Context, action string) (*AuditEvent, error)
	// AuditSince returns up to limit audit events with id > afterID, ordered
	// oldest-first (ascending id). It is the cursor read for the SIEM forwarder
	// (Phase 35): tail the trail by advancing afterID past the last event sent.
	AuditSince(ctx context.Context, afterID int64, limit int) ([]AuditEvent, error)
	// PruneAuditBefore deletes audit events with ts < cutoff and returns how many
	// were removed (Phase 36 retention). The caller must NOT prune when the
	// tamper-evident HMAC chain is enabled — deleting the chain head breaks
	// verification — so the retention worker skips it in that case.
	PruneAuditBefore(ctx context.Context, cutoff time.Time) (int, error)
	// FindAuditDetail reports whether any audit event with the given action has
	// a detail containing substr, matched literally (Phase 26). The playback
	// path uses it to verify a served session recording's SHA-256 against the
	// value audited when the recording was written.
	FindAuditDetail(ctx context.Context, action, substr string) (bool, error)
	// FindAuditEvents returns up to limit audit events with the given action
	// whose detail contains substr, matched literally, OLDEST first (Phase
	// 290). It is FindAuditDetail for a caller that must read the row rather
	// than trust that one exists: a substring can also sit inside a quoted,
	// operator-typed value, so "some row mentions this hash" is not "a row
	// attests this file". Oldest first, because the row that stamped an
	// artifact is written when it closes and anything planted later sorts
	// after it — a flood of later matches cannot push it out of the limit.
	FindAuditEvents(ctx context.Context, action, substr string, limit int) ([]AuditEvent, error)
}

// UserStore is local users and the custom permission profiles assignable to
// them.
type UserStore interface {
	// CreateUser inserts a user, populating its ID and CreatedAt.
	CreateUser(ctx context.Context, u *User) error
	// ListUsers returns users in the (limit, afterID) window, id-ascending.
	ListUsers(ctx context.Context, limit int, afterID int64) ([]User, error)
	// GetUser returns one user by ID, or ErrNotFound.
	GetUser(ctx context.Context, id int64) (*User, error)
	// GetUserByTokenHash returns the user whose token hash matches, or ErrNotFound.
	GetUserByTokenHash(ctx context.Context, tokenHashHex string) (*User, error)
	// UpdateUserRole changes a user's role (a built-in role or a custom profile
	// name), or ErrNotFound. The username and token are immutable: the username
	// is the subject key referenced by grants, sessions and vendor records, and
	// re-keying an identity is a delete + re-mint, not an edit. Local tokens are
	// re-resolved on every request, so a role change takes effect immediately.
	UpdateUserRole(ctx context.Context, id int64, role string) error
	// UpdateUserIPAllowlist sets a user's source-address restriction (Phase
	// 118, see User.IPAllowlist), or ErrNotFound. The caller (currently
	// POST/PUT /api/users) is responsible for validating it with
	// auth.ValidateCIDRList first — the store layer trusts that check rather
	// than re-enforcing it, the same division of responsibility every other
	// write-time validation in this codebase uses.
	UpdateUserIPAllowlist(ctx context.Context, id int64, allowlist string) error
	// UpdateUserDeviceFingerprint sets a user's enrolled device-certificate
	// fingerprint (Phase 133, see User.DeviceFingerprint), or ErrNotFound.
	UpdateUserDeviceFingerprint(ctx context.Context, id int64, fingerprint string) error
	// DeleteUser removes a user by ID, or ErrNotFound.
	DeleteUser(ctx context.Context, id int64) error
	// GetUserByUsername returns one user by username, or ErrNotFound — the
	// lookup SCIM's idempotent-provisioning filter (Phase 149,
	// `filter=userName eq "..."`) needs, the same attribute an IdP checks
	// before deciding whether to POST a create or treat a user as existing.
	GetUserByUsername(ctx context.Context, username string) (*User, error)
	// ListUsersNamed returns every user whose username equals username
	// ignoring case, in id order; none is an empty slice, not an error. It is
	// how a control that restricts a person (a lock, a deactivation, an IP
	// allowlist) finds the row for a session: a directory sign-in is named in
	// lower case and a row keeps the capitals it was created with, so an exact
	// lookup finds nothing and the control binds nobody. More than one row can
	// come back, because usernames are unique exactly, not ignoring case.
	ListUsersNamed(ctx context.Context, username string) ([]User, error)
	// GetUserByExternalID returns one user by their IdP-assigned ExternalID
	// (Phase 149), or ErrNotFound. An empty externalID always misses — the
	// column's own default, shared by every non-SCIM user, must never
	// resolve to an arbitrary one of them.
	GetUserByExternalID(ctx context.Context, externalID string) (*User, error)
	// SetUserLock places (non-empty reason) or clears (empty reason) an
	// administrator's lock on a user (Phase 242, see User.LockedReason /
	// LockedUntil); ErrNotFound if absent. until is stored only with a
	// non-empty reason.
	SetUserLock(ctx context.Context, id int64, reason string, until *time.Time) error
	// SetUserSignInGroups replaces the groups a user's latest full sign-in
	// asserted (User.SignInGroups, fixed in v0.3.1); ErrNotFound if absent.
	SetUserSignInGroups(ctx context.Context, id int64, groups []string) error
	// UpdateUserGroups changes the groups on a user's row (User.Groups,
	// PAMv2's Phase 23): change is given the row's groups as they are and
	// answers what they become, and runs while the row is held, so two changes
	// to one row made at once both hold. A name the change takes away is, in
	// the same step, taken from the row's sign-in groups and from the groups
	// of that person's login sessions: leaving a group ends what it gave at
	// the next request, whatever last asserted it. It returns the row's groups
	// before and after; ErrNotFound if absent. The caller gives names in their
	// one spelling (auth.CanonicalGroups).
	// With WithGroupsRoleGuard on ctx, the row's role is compared under the
	// same hold, and a row whose role is no longer the one named is not
	// changed (ErrConflict).
	UpdateUserGroups(ctx context.Context, id int64, change func(current []string) []string) (before, after []string, err error)
	// ListUsersInGroup returns the users whose row holds group (User.Groups;
	// what a sign-in asserted is not membership a provider gave), by ID.
	ListUsersInGroup(ctx context.Context, group string) ([]User, error)
	// RotateUserToken replaces a user's access-token hash and its expiry
	// (Phase 242); ErrNotFound if absent, ErrConflict if another user already
	// holds the same hash.
	RotateUserToken(ctx context.Context, id int64, tokenHashHex string, expiresAt *time.Time) error
	// UpdateUserActive sets a user's SCIM active flag (Phase 149, see
	// User.Active), or ErrNotFound. false blocks the user's own local
	// access token from resolving; see auth.Resolver.Resolve.
	UpdateUserActive(ctx context.Context, id int64, active bool) error
	// UpdateUserExternalID sets a user's IdP correlation key (Phase 149, see
	// User.ExternalID), or ErrNotFound. ErrConflict if another user already
	// claims the same non-empty value.
	UpdateUserExternalID(ctx context.Context, id int64, externalID string) error
	// GetUserBySlackUserID returns one user by their linked Slack member ID
	// (Phase 236, see User.SlackUserID), or ErrNotFound. An empty id always
	// misses — the column's default, shared by every unlinked user, must
	// never resolve to an arbitrary one of them.
	GetUserBySlackUserID(ctx context.Context, slackUserID string) (*User, error)
	// UpdateUserSlackUserID sets a user's linked Slack member ID (Phase 236,
	// see User.SlackUserID), or ErrNotFound. ErrConflict if another user
	// already claims the same non-empty value.
	UpdateUserSlackUserID(ctx context.Context, id int64, slackUserID string) error
	// UpdateUserManager sets or clears a user's direct manager (Phase 256).
	UpdateUserManager(ctx context.Context, id int64, manager string) error

	// CreateProfile inserts a custom permission profile; ErrConflict on a
	// duplicate name.
	CreateProfile(ctx context.Context, p *Profile) error
	// GetProfile returns the profile with the given name, or ErrNotFound.
	GetProfile(ctx context.Context, name string) (*Profile, error)
	// ListProfiles returns all custom profiles.
	ListProfiles(ctx context.Context) ([]Profile, error)
	// DeleteProfile removes a profile by ID, or ErrNotFound.
	DeleteProfile(ctx context.Context, id int64) error
}

// LoginSessionStore is portal login sessions and the OIDC handshake state
// shared across replicas.
type LoginSessionStore interface {
	// CreateSession inserts a login session, populating its ID and CreatedAt.
	CreateSession(ctx context.Context, s *Session) error
	// GetSessionByTokenHash returns a non-expired session, or ErrNotFound.
	GetSessionByTokenHash(ctx context.Context, tokenHashHex string) (*Session, error)
	// DeleteSession removes the session with the given token hash, or ErrNotFound.
	DeleteSession(ctx context.Context, tokenHashHex string) error
	// ListSessions returns all non-expired login sessions (newest first), so an
	// admin can see and revoke active logins.
	ListSessions(ctx context.Context) ([]Session, error)
	// DeleteSessionByID removes ONE login session by its row id and returns the
	// row it removed, or ErrNotFound (Phase 294). The id, not the token hash:
	// the caller is somebody looking at a list, who has never held the token.
	// Returning the row lets the caller audit whose login it was — and lets a
	// self-service caller's ownership check and the delete be judged on the
	// same row.
	DeleteSessionByID(ctx context.Context, id int64) (*Session, error)
	// DeleteSessionsByUsername revokes every login session for a username (e.g. a
	// directory user disabled upstream, or a compromised account), returning how
	// many were removed. It is idempotent — zero is not an error.
	DeleteSessionsByUsername(ctx context.Context, username string) (int, error)
	// TouchSession stamps a session's LastUsedAt (PAMv2's Phase 12);
	// ErrNotFound when it is gone. Best-effort for callers.
	TouchSession(ctx context.Context, id int64, at time.Time) error
	// DeleteExpiredSessions removes login sessions whose expiry has passed,
	// returning how many were deleted.
	//
	// Expiry was previously enforced only by FILTERING reads, never by removing
	// rows: the sole deletes were an explicit logout and per-username revocation.
	// Every portal login, every break-glass activation and every 60-second RDP
	// viewer token therefore left a row behind forever — table bloat in
	// PostgreSQL, and in memstore a genuine leak of one permanent map entry per
	// RDP viewer open. Broker tokens and OIDC states already had this sweep; login
	// sessions were the omission.
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error)

	// OIDC login PKCE/nonce state, shared across replicas so the auth-code
	// callback can land on any instance (HA).
	PutOIDCState(ctx context.Context, state, verifier, nonce string, expiresAt time.Time) error
	// TakeOIDCState atomically fetches and deletes an unexpired state; ok is false
	// if it is missing or expired.
	TakeOIDCState(ctx context.Context, state string, now time.Time) (verifier, nonce string, ok bool, err error)
}

// MFAStore is TOTP enrollment, its replay guard, and recovery codes.
type MFAStore interface {
	// UpsertMFAEnrollment creates or replaces a user's TOTP enrollment.
	UpsertMFAEnrollment(ctx context.Context, e *MFAEnrollment) error
	// GetMFAEnrollment returns a user's TOTP enrollment, or ErrNotFound.
	GetMFAEnrollment(ctx context.Context, username string) (*MFAEnrollment, error)
	// ListMFAEnrollments returns all TOTP enrollments.
	ListMFAEnrollments(ctx context.Context) ([]MFAEnrollment, error)
	// DeleteMFAEnrollment removes a user's enrollment (and recovery codes), or ErrNotFound.
	DeleteMFAEnrollment(ctx context.Context, username string) error
	// ConsumeTOTPStep atomically records step as the user's last-used TOTP
	// time-step, returning true if step is newer than the last recorded one
	// (accept) and false if it was already used (a replay to reject).
	ConsumeTOTPStep(ctx context.Context, username string, step int64) (bool, error)

	// ReplaceMFARecoveryCodes stores a fresh set of recovery-code hashes for a
	// user, discarding any previous set.
	ReplaceMFARecoveryCodes(ctx context.Context, username string, codeHashes []string) error
	// ConsumeMFARecoveryCode removes a matching unused recovery code and reports
	// whether one was consumed.
	ConsumeMFARecoveryCode(ctx context.Context, username, codeHash string) (bool, error)
	// CountMFARecoveryCodes returns how many recovery codes remain.
	CountMFARecoveryCodes(ctx context.Context, username string) (int, error)

	// CreateWebAuthnCredential registers a new authenticator, populating ID and
	// CreatedAt.
	CreateWebAuthnCredential(ctx context.Context, c *WebAuthnCredential) error
	// ListWebAuthnCredentials returns every authenticator a user has registered,
	// oldest first.
	ListWebAuthnCredentials(ctx context.Context, username string) ([]WebAuthnCredential, error)
	// GetWebAuthnCredentialByCredentialID looks up an authenticator by the
	// credential ID an assertion presents, or ErrNotFound.
	GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID []byte) (*WebAuthnCredential, error)
	// UpdateWebAuthnSignCount writes back the sign counter and clone-warning flag
	// after a successful login, and stamps LastUsedAt — the three fields the
	// WebAuthn ceremony requires be persisted on every use, not just at
	// registration.
	UpdateWebAuthnSignCount(ctx context.Context, id int64, signCount uint32, cloneWarning bool, usedAt time.Time) error
	// DeleteWebAuthnCredential removes one authenticator by ID, scoped to
	// username so a user cannot delete another's, or ErrNotFound.
	DeleteWebAuthnCredential(ctx context.Context, id int64, username string) error

	// PutWebAuthnChallenge stores (or replaces) the in-flight ceremony state for
	// a (username, purpose) pair — purpose is "register" or "login" — so a
	// second Begin call simply supersedes an abandoned first one, the same
	// overwrite-on-conflict shape PutOIDCState uses.
	PutWebAuthnChallenge(ctx context.Context, username, purpose string, sessionData []byte, expiresAt time.Time) error
	// TakeWebAuthnChallenge atomically fetches and deletes an unexpired
	// challenge; ok is false if it is missing or expired. Single-use: a Finish
	// call consumes the state a Begin call produced, so it cannot be replayed.
	TakeWebAuthnChallenge(ctx context.Context, username, purpose string, now time.Time) (sessionData []byte, ok bool, err error)
}

// BrokerAuditStore is the agent broker's own hash-chained audit — a separate
// chain from the primary trail, with its own head and verification. Split out
// because auditchain.Chain needs exactly these three methods and nothing else;
// it used to take the whole 149-method Store to reach them.
type BrokerAuditStore interface {
	// AppendBrokerAuditLinked appends one broker audit event whose hash-chain
	// link is computed from the CURRENT persisted head under a serialization
	// that also holds across processes (a Postgres advisory lock in pgstore),
	// so two writers — e.g. an old and a new pod overlapping during a rolling
	// deploy, or HA replicas — cannot fork the chain. link receives the current
	// head (nil at genesis) and returns the fully-linked event (its PrevHash and
	// HMAC set from that head); the store assigns ID and TS, inserts it, and
	// returns the stored event. Reading the head and inserting are one atomic
	// step, so the in-memory head an appender may cache is only advisory.
	AppendBrokerAuditLinked(ctx context.Context, link func(head *BrokerAuditEvent) BrokerAuditEvent) (BrokerAuditEvent, error)
	// ListBrokerAudit returns broker audit events ordered oldest-first (id ASC);
	// limit <= 0 returns all (used by the chain verifier).
	ListBrokerAudit(ctx context.Context, limit int) ([]BrokerAuditEvent, error)
	// GetBrokerAuditHead returns the most recent broker audit event, or (nil, nil)
	// when the log is empty (genesis).
	GetBrokerAuditHead(ctx context.Context) (*BrokerAuditEvent, error)
}

// AppSecretStore is the application-secrets API: app identities and the
// grants that let one fetch a credential.
type AppSecretStore interface {
	// CreateAppKey inserts an application identity key, populating ID and CreatedAt
	// (ErrConflict on a duplicate token hash).
	CreateAppKey(ctx context.Context, k *AppKey) error
	// GetAppKeyByTokenHash returns the enabled app key whose token hash matches, or
	// ErrNotFound (a disabled key is treated as not found).
	GetAppKeyByTokenHash(ctx context.Context, tokenHashHex string) (*AppKey, error)
	// ListAppKeys returns all application keys.
	ListAppKeys(ctx context.Context) ([]AppKey, error)
	// DeleteAppKey removes an app key by ID (cascading its secret grants), or ErrNotFound.
	DeleteAppKey(ctx context.Context, id int64) error
	// GrantAppSecret authorizes an app to retrieve a credential's secret
	// (ErrConflict on a duplicate grant, ErrNotFound if the app or credential is missing).
	GrantAppSecret(ctx context.Context, g *AppSecretGrant) error
	// ListAppSecretGrants returns an app's secret grants ordered by id.
	ListAppSecretGrants(ctx context.Context, appID int64) ([]AppSecretGrant, error)
	// DeleteAppSecretGrant removes a grant by ID, or ErrNotFound.
	DeleteAppSecretGrant(ctx context.Context, id int64) error
	// AppMayAccessCredential reports whether app appID has a grant for credentialID.
	AppMayAccessCredential(ctx context.Context, appID, credentialID int64) (bool, error)
	// SetAppGrantAlias sets (or, with an empty alias, clears) a grant's stable
	// name. ErrConflict if the app already uses that alias for another grant,
	// ErrNotFound if the grant does not exist.
	SetAppGrantAlias(ctx context.Context, grantID int64, alias string) error
	// AppCredentialByAlias resolves one of app appID's own grants by alias to the
	// credential id it names. It is scoped to the app on purpose: resolution and
	// authorization are the same lookup, so an alias can never name a credential
	// this app was not granted. ErrNotFound when the app has no such alias.
	AppCredentialByAlias(ctx context.Context, appID int64, alias string) (int64, error)
}

// ScimStore is the SCIM 2.0 provisioning API's client-key registry (Phase
// 149) — the IdP-facing counterpart to UserStore's own CRUD, which the SCIM
// handlers call directly for the user roster itself (no separate SCIM-side
// user table).
type ScimStore interface {
	// CreateScimKey inserts a SCIM client identity key, populating ID and
	// CreatedAt (ErrConflict on a duplicate token hash).
	CreateScimKey(ctx context.Context, k *ScimKey) error
	// GetScimKeyByTokenHash returns the enabled SCIM key whose token hash
	// matches, or ErrNotFound (a disabled key is treated as not found).
	GetScimKeyByTokenHash(ctx context.Context, tokenHashHex string) (*ScimKey, error)
	// ListScimKeys returns all SCIM client keys.
	ListScimKeys(ctx context.Context) ([]ScimKey, error)
	// DeleteScimKey removes a SCIM key by ID, or ErrNotFound.
	DeleteScimKey(ctx context.Context, id int64) error
	// CreateScimGroup inserts a provider's group (PAMv2's Phase 23),
	// populating ID, CreatedAt and UpdatedAt. ErrConflict when its Name, or a
	// non-empty ExternalID, is another group's.
	CreateScimGroup(ctx context.Context, g *ScimGroup) error
	// GetScimGroup returns one provider's group by ID, or ErrNotFound.
	GetScimGroup(ctx context.Context, id int64) (*ScimGroup, error)
	// ListScimGroups returns every provider's group, by ID.
	ListScimGroups(ctx context.Context) ([]ScimGroup, error)
	// UpdateScimGroup sets how a group is written and the provider's own key
	// for it, and stamps UpdatedAt; a change of members stamps it the same
	// way. Name is not among them: it never changes. ErrNotFound if absent,
	// ErrConflict when a non-empty externalID is another group's.
	UpdateScimGroup(ctx context.Context, id int64, displayName, externalID string) error
	// DeleteScimGroup removes a provider's group by ID, or ErrNotFound. It
	// takes the name from nobody's row: the caller does, person by person.
	DeleteScimGroup(ctx context.Context, id int64) error
}

// EndpointAgentStore is the registry of outbound-only endpoint agents (Phase
// 153). Live connectivity (which agents are connected right now) is NOT here —
// it is in-process state in session.EndpointAgents; this is the durable half:
// identity, key hash, target binding, revocation and last-seen.
type EndpointAgentStore interface {
	// CreateEndpointAgent inserts an agent, populating ID and CreatedAt.
	// ErrConflict if the key hash is taken or the target already has an
	// unrevoked agent (one agent per target); ErrNotFound if the target does
	// not exist.
	CreateEndpointAgent(ctx context.Context, a *EndpointAgent) error
	// GetEndpointAgentByKeyHash returns the agent whose key hash matches,
	// revoked or not (the caller checks Active so a revoked key's attempt can
	// be audited as such), or ErrNotFound.
	GetEndpointAgentByKeyHash(ctx context.Context, keyHashHex string) (*EndpointAgent, error)
	// GetEndpointAgentForTarget returns the target's unrevoked agent, or
	// ErrNotFound when the target is dialed directly.
	GetEndpointAgentForTarget(ctx context.Context, targetID int64) (*EndpointAgent, error)
	// ListEndpointAgents returns every agent (revoked included) ordered by ID.
	ListEndpointAgents(ctx context.Context) ([]EndpointAgent, error)
	// RevokeEndpointAgent stamps RevokedAt (idempotent), or ErrNotFound.
	RevokeEndpointAgent(ctx context.Context, id int64, at time.Time) error
	// TouchEndpointAgent records when the agent last connected, or ErrNotFound.
	TouchEndpointAgent(ctx context.Context, id int64, at time.Time) error
}

// RestrictionRule (Phase 275) is one thing a subject — a user or a role —
// may not do inside a session, per sub-protocol: WALLIX's user-group
// Restrictions. Pattern is a regular expression matched against the command
// (`Subprotocol` ssh_exec, winrm, sql, kubernetes, or "*" for every one) or,
// with Subprotocol "sftp", a size rule: "$filesize:>10m" refuses an upload
// larger than that, "$downsize:>100m" a download. Action "kill" ends the
// session (refuses the call where there is no session to end); "notify"
// audits the match and lets it through. A user's rules and the rules of
// every role they hold add up.
type RestrictionRule struct {
	ID          int64     `json:"id"`
	SubjectType string    `json:"subject_type"` // user | role
	Subject     string    `json:"subject"`
	Subprotocol string    `json:"subprotocol"`
	Pattern     string    `json:"pattern"`
	Action      string    `json:"action"`
	Note        string    `json:"note,omitempty"`
	CreatedBy   string    `json:"created_by"`
	CreatedAt   time.Time `json:"created_at"`
}

// RecordingCollection is a named set of session recordings with its own
// readers (Phase 295): the people in Members may replay exactly the
// recordings in Recordings, and nothing else, without holding the estate-wide
// `read_audit` capability. It is how an investigator or an external auditor
// is given the evidence for one case instead of every session ever recorded.
//
// A collection grants nothing by existing: only a member reads through it,
// only while it has not expired, and only the files it names. Recordings are
// named, not copied — a recording later pruned or purged simply stops being
// replayable, and the collection keeps the name as a record that it was once
// evidence.
type RecordingCollection struct {
	ID          int64  `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	CreatedBy   string `json:"created_by"`
	// ExpiresAt, when set, ends every member's access at that instant. The
	// row is kept — who could read what, until when, is itself the record.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	CreatedAt time.Time  `json:"created_at"`
	// Recordings and Members are the collection's contents, sorted. Both are
	// read with the row and never nil, so a caller cannot mistake "not
	// loaded" for "empty".
	Recordings []string `json:"recordings"`
	Members    []string `json:"members"`
}

// Expired reports whether the collection's access has ended at now.
func (c *RecordingCollection) Expired(now time.Time) bool {
	return c.ExpiresAt != nil && !now.Before(*c.ExpiresAt)
}

// Admits reports whether username may replay recording through this
// collection at now: a member, an unexpired collection, and a recording the
// collection names. All three, in one place, so the list route and the replay
// route cannot come to different answers.
func (c *RecordingCollection) Admits(username, recording string, now time.Time) bool {
	return !c.Expired(now) && slices.Contains(c.Members, username) && slices.Contains(c.Recordings, recording)
}

// CredentialGroup is a shared-secret account group (Phase 315): credentials
// that hold one password by design and are rotated together to one new
// secret. Members are credential ids, ascending.
type CredentialGroup struct {
	ID        int64     `json:"id"`
	Name      string    `json:"name"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
	Members   []int64   `json:"members"`
}

// CredentialGroupStore holds shared-secret account groups (Phase 315).
type CredentialGroupStore interface {
	// CreateCredentialGroup inserts an empty group, populating ID and
	// CreatedAt; ErrConflict if the name is taken.
	CreateCredentialGroup(ctx context.Context, g *CredentialGroup) error
	// ListCredentialGroups returns every group with its members, by ID.
	ListCredentialGroups(ctx context.Context) ([]CredentialGroup, error)
	// GetCredentialGroup returns one group with its members, or ErrNotFound.
	GetCredentialGroup(ctx context.Context, id int64) (*CredentialGroup, error)
	// DeleteCredentialGroup removes a group (its memberships go with it), or
	// ErrNotFound. The credentials themselves are untouched.
	DeleteCredentialGroup(ctx context.Context, id int64) error
	// AddCredentialGroupMember puts a credential in a group: ErrNotFound if
	// either is missing, ErrConflict if the credential is already in a group.
	AddCredentialGroupMember(ctx context.Context, groupID, credentialID int64, addedBy string) error
	// RemoveCredentialGroupMember takes a credential out of a group, or ErrNotFound.
	RemoveCredentialGroupMember(ctx context.Context, groupID, credentialID int64) error
	// CredentialGroupOf returns the group a credential belongs to, or ErrNotFound.
	CredentialGroupOf(ctx context.Context, credentialID int64) (*CredentialGroup, error)
}

// RecordingCollectionStore holds recording collections, their recordings and
// their members (Phase 295).
type RecordingCollectionStore interface {
	// CreateRecordingCollection inserts an empty collection, populating ID
	// and CreatedAt; ErrConflict if the name is taken.
	CreateRecordingCollection(ctx context.Context, c *RecordingCollection) error
	// ListRecordingCollections returns every collection with its contents,
	// ordered by ID.
	ListRecordingCollections(ctx context.Context) ([]RecordingCollection, error)
	// GetRecordingCollection returns one collection with its contents, or
	// ErrNotFound.
	GetRecordingCollection(ctx context.Context, id int64) (*RecordingCollection, error)
	// DeleteRecordingCollection removes a collection with its contents, or
	// ErrNotFound.
	DeleteRecordingCollection(ctx context.Context, id int64) error
	// AddRecordingCollectionItem names a recording in a collection:
	// ErrNotFound if the collection is gone, ErrConflict if already named.
	AddRecordingCollectionItem(ctx context.Context, id int64, recording, addedBy string) error
	// RemoveRecordingCollectionItem takes a recording out, or ErrNotFound.
	RemoveRecordingCollectionItem(ctx context.Context, id int64, recording string) error
	// AddRecordingCollectionMember lets a username read the collection:
	// ErrNotFound if the collection is gone, ErrConflict if already a member.
	AddRecordingCollectionMember(ctx context.Context, id int64, username, addedBy string) error
	// RemoveRecordingCollectionMember ends a username's access, or ErrNotFound.
	RemoveRecordingCollectionMember(ctx context.Context, id int64, username string) error
}

// RestrictionStore holds the per-subject restriction rules (Phase 275).
type RestrictionStore interface {
	// CreateRestrictionRule inserts a rule, populating ID and CreatedAt.
	CreateRestrictionRule(ctx context.Context, r *RestrictionRule) error
	// ListRestrictionRules returns every rule ordered by ID.
	ListRestrictionRules(ctx context.Context) ([]RestrictionRule, error)
	// DeleteRestrictionRule removes a rule, or ErrNotFound.
	DeleteRestrictionRule(ctx context.Context, id int64) error
}

// TargetHostKey is the SSH host key a target presented the first time the
// proxy reached it (Phase 272, trust-on-first-use): every later connection is
// checked against it, a mismatch refuses the session and is audited, and an
// administrator resets the pin explicitly when a host is re-keyed. One per
// target. PublicKey is the authorized_keys-format line; Fingerprint is the
// OpenSSH "SHA256:…" form an operator can compare with `ssh-keygen -lf`.
type TargetHostKey struct {
	TargetID    int64     `json:"target_id"`
	KeyType     string    `json:"key_type"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"public_key"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

// TargetHostKeyStore keeps the per-target host-key pins (Phase 272).
type TargetHostKeyStore interface {
	// GetTargetHostKey returns the target's pin, or ErrNotFound.
	GetTargetHostKey(ctx context.Context, targetID int64) (*TargetHostKey, error)
	// PutTargetHostKey stores or replaces the target's pin (FirstSeen is kept
	// on a replace only if the key is unchanged; LastSeen is set to now); a
	// missing target is ErrNotFound.
	PutTargetHostKey(ctx context.Context, k *TargetHostKey) error
	// DeleteTargetHostKey removes the pin, or ErrNotFound.
	DeleteTargetHostKey(ctx context.Context, targetID int64) error
}

// ProbeRuleStore holds the block rules session probes enforce (Phase 266).
// The rules are durable; which probes are connected right now is in-process
// state in probe.Hub, which re-pushes the rule set to every probe of a target
// whenever it changes.
type ProbeRuleStore interface {
	// CreateProbeRule inserts a rule, populating ID and CreatedAt; a
	// TargetID that names no target is ErrNotFound.
	CreateProbeRule(ctx context.Context, r *ProbeRule) error
	// ListProbeRules returns every rule ordered by ID.
	ListProbeRules(ctx context.Context) ([]ProbeRule, error)
	// DeleteProbeRule removes a rule, or ErrNotFound.
	DeleteProbeRule(ctx context.Context, id int64) error
}

// VendorStore is the third-party vendor access gate.
type VendorStore interface {
	// Third-party vendor access gate (Phase 29).
	// CreateVendor registers a vendor (ErrConflict on a duplicate username).
	CreateVendor(ctx context.Context, v *Vendor) error
	// GetVendorByUsername returns the vendor for a login, or ErrNotFound.
	GetVendorByUsername(ctx context.Context, username string) (*Vendor, error)
	// ListVendors returns vendors in the (limit, afterID) window, id-ascending.
	ListVendors(ctx context.Context, limit int, afterID int64) ([]Vendor, error)
	// UpdateVendorOrg changes a vendor's organization label, or ErrNotFound. The
	// username is immutable (it links the vendor to its users row); disabling is
	// OffboardVendor, never an edit.
	UpdateVendorOrg(ctx context.Context, id int64, org string) error
	// UpdateVendorEmail sets the vendor's on-file contact address (Phase 116),
	// or ErrNotFound. Empty clears it.
	UpdateVendorEmail(ctx context.Context, id int64, email string) error
	// CreateVendorGrant records a pending contract grant, populating ID/CreatedAt;
	// ErrNotFound if the vendor or target is missing.
	CreateVendorGrant(ctx context.Context, g *VendorGrant) error
	// ApproveVendorGrant flips a pending grant to approved by approver; ErrNotFound
	// if unknown, ErrConflict if not pending.
	ApproveVendorGrant(ctx context.Context, id int64, approver string, at time.Time) error
	// RevokeVendorGrant marks a grant revoked; ErrNotFound if unknown.
	RevokeVendorGrant(ctx context.Context, id int64, at time.Time) error
	// ListVendorGrants lists a vendor's grants (newest first) — for review + evidence.
	ListVendorGrants(ctx context.Context, vendorID int64) ([]VendorGrant, error)
	// OffboardVendor disables the vendor and revokes all its grants atomically; the
	// caller then kills live sessions. ErrNotFound if the vendor is missing.
	OffboardVendor(ctx context.Context, id int64, at time.Time) error
	// VendorSessionAllowed reports, for a login username connecting to target NAME
	// as the account `account`, whether username is a vendor and (if so) whether an
	// approved, unrevoked, in-window grant to that target is active as of now AND
	// authorizes that account (grant.Principal must equal `account`, or be empty
	// for an any-account grant). A blank `account` means "any account" — used by
	// the sweeper to ask "does this vendor still have ANY active grant to this
	// target". A non-vendor returns (isVendor=false, allowed=true) so non-vendor
	// users are unaffected.
	VendorSessionAllowed(ctx context.Context, username, targetName, account string, now time.Time) (isVendor, allowed bool, err error)
}

// ShareInviteStore is the request/approve/redeem lifecycle for session-sharing
// invites (Phase 116). See SessionShareInvite's doc comment for the shape.
type ShareInviteStore interface {
	// CreateSessionShareInvite records a pending request, populating
	// ID/CreatedAt. Nothing is redeemable yet — TokenHash/ExpiresAt are set
	// only by DecideSessionShareInvite on approval.
	CreateSessionShareInvite(ctx context.Context, inv *SessionShareInvite) error
	// GetSessionShareInvite returns one invite by id, or ErrNotFound.
	GetSessionShareInvite(ctx context.Context, id int64) (*SessionShareInvite, error)
	// ListSessionShareInvites lists a session's invites (requested, active and
	// ended), newest first (created_at then id, both descending) — backs the
	// console roster and the outstanding-invite screen.
	ListSessionShareInvites(ctx context.Context, sessionID string) ([]SessionShareInvite, error)
	// DecideSessionShareInvite records an approver's decision. Approving stamps
	// tokenHash and expiresAt (the redemption window starts NOW, not at the
	// original request time) and moves Status to "approved"; denying leaves
	// them empty — whatever the caller passed — and moves Status to "denied",
	// so a denial can never be redeemed by a hash minted before the decision.
	// ErrNotFound if unknown. Matching
	// DecideAccessRequest's own convention, the caller — not this method — is
	// responsible for checking the invite is still pending and that approver
	// differs from Requester before calling this.
	DecideSessionShareInvite(ctx context.Context, id int64, status, approver string, at time.Time, tokenHash string, expiresAt *time.Time) error
	// RevokeSessionShareInvite marks an approved-but-not-yet-consumed invite
	// revoked, so a later redemption attempt fails even though the token and
	// TTL would otherwise still be valid. ErrNotFound if unknown.
	RevokeSessionShareInvite(ctx context.Context, id int64, at time.Time) error
	// ConsumeSessionShareInviteByTokenHash atomically finds the invite matching
	// tokenHash and, only if it is approved, unexpired (ExpiresAt > now),
	// unrevoked and not already consumed, stamps ConsumedAt and returns it —
	// single-use redemption. ErrNotFound covers every refusal reason (unknown
	// hash, expired, revoked, already consumed): the caller does not get to
	// distinguish "expired" from "wrong token" from the store layer, the same
	// fail-closed shape TakeOIDCState/TakeWebAuthnChallenge use elsewhere.
	ConsumeSessionShareInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*SessionShareInvite, error)
}

// SSOSubject pins a name to the single-sign-on identity that first signed in
// under it (2026-12 review, finding DF). An OIDC user is named by the ID
// token's `preferred_username`, and OpenID Connect Core tells a relying party
// not to rely on that claim being unique (§5.1): only `iss` and `sub` together
// identify a person (§5.7). The name is still the identity everywhere else in
// PAMv1 (grants, four-eyes, the actor of the audit trail), so the first
// (source, issuer, subject) to sign in under a name holds it, and anybody
// else presenting it is refused until an administrator releases it.
//
// It renames nobody and it is not a user row: a name is held whether or not a
// local row of that name exists. One subject may hold several names, which is
// what a rename at the provider leaves behind; the old name stays its own.
type SSOSubject struct {
	ID        int64     `json:"id"`
	Username  string    `json:"username"` // as first presented; compared ignoring case
	Source    string    `json:"source"`   // "oidc"
	Issuer    string    `json:"issuer"`
	Subject   string    `json:"subject"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
}

// PersonalToken is an API token a person made for themselves (PAMv2's Phase
// 11). It acts as its owner, with exactly their rights and never more, while
// its owner's row is active and unlocked and until it expires; it always
// expires. Only its hash is kept.
type PersonalToken struct {
	ID         int64      `json:"id"`
	Username   string     `json:"username"` // its owner, a users row, canonical
	Name       string     `json:"name"`     // the owner's label for it
	TokenHash  string     `json:"-"`
	ExpiresAt  time.Time  `json:"expires_at"`
	CreatedAt  time.Time  `json:"created_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

// PersonalTokenStore keeps people's own tokens.
type PersonalTokenStore interface {
	// CreatePersonalToken inserts t, assigning ID and CreatedAt; a name the
	// owner already gave a token is ErrConflict.
	CreatePersonalToken(ctx context.Context, t *PersonalToken) error
	// GetPersonalTokenByHash returns the token with that hash, expired or
	// not, or ErrNotFound.
	GetPersonalTokenByHash(ctx context.Context, tokenHashHex string) (*PersonalToken, error)
	// ListPersonalTokens returns username's tokens, or everyone's when it is
	// empty, oldest first.
	ListPersonalTokens(ctx context.Context, username string) ([]PersonalToken, error)
	// DeletePersonalToken removes one, or ErrNotFound.
	DeletePersonalToken(ctx context.Context, id int64) error
	// TouchPersonalToken stamps LastUsedAt; best-effort for callers.
	TouchPersonalToken(ctx context.Context, id int64, at time.Time) error
}

// MFARescue is an administrator's single-use rescue code for a person who
// lost their second factor (PAMv2's Phase 12). CodeHash is empty while it
// waits for a second administrator's approval (four-eyes); it works once,
// before ExpiresAt, in place of the factor at sign-in.
type MFARescue struct {
	ID          int64      `json:"id"`
	Username    string     `json:"username"`
	CodeHash    string     `json:"-"`
	RequestedBy string     `json:"requested_by"`
	ApprovedBy  string     `json:"approved_by,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ExpiresAt   time.Time  `json:"expires_at"`
	UsedAt      *time.Time `json:"used_at,omitempty"`
}

// SSHLoginKey is a public key a person registered to sign in to the SSH
// proxy with (PAMv2's Phase 12): an OpenSSH key or a FIDO2 security key
// (sk-). PublicKey is the authorized_keys line; Fingerprint its SHA256.
type SSHLoginKey struct {
	ID          int64     `json:"id"`
	Username    string    `json:"username"`
	Name        string    `json:"name"`
	Fingerprint string    `json:"fingerprint"`
	PublicKey   string    `json:"public_key"`
	CreatedAt   time.Time `json:"created_at"`
	// ExpiresAt is when the key stops signing in (PAMv2's Phase 14, finding
	// EE): the expiry of the token its owner was signed in with when they
	// registered it, nil when that token had none or they signed in another
	// way, and for every key registered before.
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
}

// Expired reports whether k has an expiry and now is not before it.
func (k *SSHLoginKey) Expired(now time.Time) bool {
	return k != nil && k.ExpiresAt != nil && !now.Before(*k.ExpiresAt)
}

// SSHLoginKeyStore keeps the keys people sign in to the proxy with.
type SSHLoginKeyStore interface {
	// CreateSSHLoginKey inserts k, assigning ID and CreatedAt: its owner must
	// be a users row (ErrNotFound), and a fingerprint anyone registered, or a
	// name its owner used, is ErrConflict.
	CreateSSHLoginKey(ctx context.Context, k *SSHLoginKey) error
	// GetSSHLoginKeyByFingerprint returns the key of that fingerprint, or ErrNotFound.
	GetSSHLoginKeyByFingerprint(ctx context.Context, fingerprint string) (*SSHLoginKey, error)
	// ListSSHLoginKeys returns username's keys, or everyone's when it is
	// empty (an administrator's view), oldest first.
	ListSSHLoginKeys(ctx context.Context, username string) ([]SSHLoginKey, error)
	// DeleteSSHLoginKey removes username's key of that id, or ErrNotFound.
	DeleteSSHLoginKey(ctx context.Context, id int64, username string) error
}

// MFARememberStore keeps the browsers that may skip a second factor for a
// while (PAMv2's Phase 12, PAM_MFA_REMEMBER_MIN).
type MFARememberStore interface {
	// RememberMFA records that the holder of the token hashing to tokenHash
	// proved username's second factor, until expiresAt, with or without a
	// users row.
	RememberMFA(ctx context.Context, username, tokenHash string, expiresAt time.Time) error
	// MFARemembered reports whether tokenHash is username's and unexpired at now.
	MFARemembered(ctx context.Context, username, tokenHash string, now time.Time) (bool, error)
	// ForgetMFA forgets every browser remembered for username, and says how
	// many: their factor changed, or their sign-ins were revoked, and a
	// browser's memory of the old proof is worth nothing (audit of
	// 2026-12-10).
	ForgetMFA(ctx context.Context, username string) (int64, error)
	// DeleteExpiredSignInState removes what sign-in depth leaves behind:
	// remembered browsers past their window, and rescues and personal tokens
	// expired for more than keep (they are shown, expired, until then). It
	// says how many rows went.
	DeleteExpiredSignInState(ctx context.Context, now time.Time, keep time.Duration) (int64, error)
}

// MFARescueStore keeps the rescue codes administrators issue.
type MFARescueStore interface {
	// CreateMFARescue inserts r, assigning ID and CreatedAt. Its person is
	// named, with or without a users row: a directory's people have none.
	CreateMFARescue(ctx context.Context, r *MFARescue) error
	// ListMFARescues returns every rescue, newest first.
	ListMFARescues(ctx context.Context) ([]MFARescue, error)
	// ApproveMFARescue sets the approver and the code of a rescue still
	// waiting for one (no code yet, unused, unexpired at now): ErrConflict
	// otherwise, ErrNotFound for no such rescue.
	ApproveMFARescue(ctx context.Context, id int64, approver, codeHash string, now time.Time) error
	// ConsumeMFARescue spends username's rescue whose code hashes to
	// codeHash, approved, unused and unexpired at now, in one step: true when
	// it did.
	ConsumeMFARescue(ctx context.Context, username, codeHash string, now time.Time) (bool, error)
}

// SSOSubjectStore keeps which single-sign-on subject holds which name.
type SSOSubjectStore interface {
	// BindSSOSubject records that b.Username is (b.Source, b.Issuer,
	// b.Subject)'s, as of at. A name nobody holds is taken (created is true and
	// b gains its ID and times); a name the same subject holds has its LastSeen
	// moved; a name ANOTHER subject holds is ErrConflict and nothing changes.
	// Names are compared ignoring case; source, issuer and subject exactly.
	// The check and the write are one step, so two first sign-ins under one
	// name cannot both win.
	BindSSOSubject(ctx context.Context, b *SSOSubject, at time.Time) (created bool, err error)
	// ListSSOSubjects returns every held name, oldest first (by id).
	ListSSOSubjects(ctx context.Context) ([]SSOSubject, error)
	// DeleteSSOSubject releases one held name, or ErrNotFound. The next
	// subject to sign in under it takes it.
	DeleteSSOSubject(ctx context.Context, id int64) error
}

// ApprovalInviteStore is the create/preview/redeem lifecycle for magic-link
// access-request approval (Phase 137). See ApprovalInvite's doc comment for
// the shape.
type ApprovalInviteStore interface {
	// CreateApprovalInvite records a new invite, populating ID/CreatedAt. The
	// caller has already generated and hashed the token and computed
	// ExpiresAt — unlike SessionShareInvite, there is no separate approval
	// stage for the invite itself: minting one already requires CapApprove,
	// so the invite IS the delegation. ErrNotFound if the access request does
	// not exist and ErrConflict on a duplicate token hash — the two
	// constraints the schema enforces, which the demo store must too (Phase 217).
	CreateApprovalInvite(ctx context.Context, inv *ApprovalInvite) error
	// GetApprovalInvite returns one invite by id, or ErrNotFound.
	GetApprovalInvite(ctx context.Context, id int64) (*ApprovalInvite, error)
	// ListApprovalInvitesForRequest lists an access request's invites
	// (outstanding, consumed and revoked), newest first — created_at then id,
	// both descending, the tie-break both backends share so two invites
	// minted in one instant list identically everywhere.
	ListApprovalInvitesForRequest(ctx context.Context, accessRequestID int64) ([]ApprovalInvite, error)
	// RevokeApprovalInvite marks a not-yet-consumed invite revoked, so a later
	// redemption attempt fails even though the token and TTL would otherwise
	// still be valid. ErrNotFound if unknown.
	RevokeApprovalInvite(ctx context.Context, id int64, at time.Time) error
	// GetApprovalInviteByTokenHash is a READ-ONLY lookup for the redemption
	// page's preview step (show the request's target/requester/reason before
	// asking for a decision) — it does NOT consume the invite, so it is safe
	// to call from a bare page load an email link-scanner might trigger.
	// Refuses (ErrNotFound) an expired, revoked or already-consumed invite,
	// the same as the consuming lookup below, so a preview never leaks a
	// dead invite's request details either.
	GetApprovalInviteByTokenHash(ctx context.Context, tokenHash string) (*ApprovalInvite, error)
	// ConsumeApprovalInviteByTokenHash atomically finds the invite matching
	// tokenHash and, only if it is unexpired (ExpiresAt > now), unrevoked and
	// not already consumed, stamps ConsumedAt and returns it — single-use
	// redemption. ErrNotFound covers every refusal reason, the same
	// fail-closed shape ConsumeSessionShareInviteByTokenHash uses.
	ConsumeApprovalInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*ApprovalInvite, error)
	// RecordApprovalInviteDecision stamps the outcome (approved | denied) on
	// an already-consumed invite, purely for the creator's own visibility —
	// it does not itself decide the underlying AccessRequest (the caller does
	// that separately, via the same decideAccessRequest every authenticated
	// approve/deny call already goes through). ErrNotFound if unknown.
	RecordApprovalInviteDecision(ctx context.Context, id int64, decision string) error
}

// SSHCertStore is operator-issued SSH certificates and their revocation list.
type SSHCertStore interface {
	// Operator-issued SSH certificates + KRL revocation (Phase 28).
	// RecordSSHCert stores an issued certificate (its serial is the revocation
	// handle), populating ID and IssuedAt.
	RecordSSHCert(ctx context.Context, c *SSHCert) error
	// RevokeSSHCert stamps a certificate serial revoked; ErrNotFound if unknown,
	// ErrConflict if already revoked.
	RevokeSSHCert(ctx context.Context, serial int64, by string, at time.Time) error
	// ListRevokedSSHCertSerials returns the serials of every revoked certificate,
	// for KRL generation.
	ListRevokedSSHCertSerials(ctx context.Context) ([]int64, error)
	// ListSSHCerts returns recent issued certificates (newest first, capped).
	ListSSHCerts(ctx context.Context, limit int) ([]SSHCert, error)
}

// KeyMaterialStore is shared custody of long-lived keys (the SSH host key,
// the ZSP CA, the broker and bus keys), each held KEK-sealed.
type KeyMaterialStore interface {
	// EnsureKeyMaterial claims custody of a named long-lived key. It stores value
	// only if no row exists for name, and returns whatever is stored either way —
	// so N replicas starting at the same moment all converge on ONE key instead of
	// each generating its own (Phase 42). value is the vault envelope of the PEM:
	// the database never holds usable key material.
	EnsureKeyMaterial(ctx context.Context, name, value string) (string, error)
	// ListKeyMaterial returns every named key envelope, ordered by name. It exists
	// so KEK rotation can re-wrap them: without a read path, `-rotate-kek` could
	// re-encrypt credentials, MFA secrets and settings but silently leave the SSH
	// host key and the ZSP CA key sealed under the OLD key, and the next startup
	// would fail to unwrap them (which is deliberately fatal). Values are vault
	// envelopes; the database never holds usable key material.
	ListKeyMaterial(ctx context.Context) ([]KeyMaterial, error)
	// UpdateKeyMaterial replaces a named key's envelope — the re-wrap half of the
	// pair above. ErrNotFound when the name is absent, so a rotation cannot
	// silently create custody of a key nobody claimed.
	UpdateKeyMaterial(ctx context.Context, name, value string) error
}

// SettingStore is the runtime configuration overrides.
type SettingStore interface {
	// PutSetting upserts a configuration override, stamping UpdatedAt.
	PutSetting(ctx context.Context, s *Setting) error
	// GetSetting returns the override for key, or ErrNotFound.
	GetSetting(ctx context.Context, key string) (*Setting, error)
	// ListSettings returns all configuration overrides.
	ListSettings(ctx context.Context) ([]Setting, error)
	// DeleteSetting removes the override for key, or ErrNotFound.
	DeleteSetting(ctx context.Context, key string) error
	// SwapSetting writes value under key only while key holds old (absent when
	// old is ""), else ErrConflict: a compare-and-swap for state two replicas
	// may change at once, such as the SIEM stream's cursor and lease (PAMv2's
	// Phase 6; the agent broker's, on the same table).
	SwapSetting(ctx context.Context, key, old, value string) error
}

// SessionBusStore is the cross-replica session surface: the kill broadcast,
// the live-monitoring relay and the step-up decision bus.
type SessionBusStore interface {
	// PublishSessionKill broadcasts a live-session kill to every replica so the
	// kill-switch works in HA (Postgres LISTEN/NOTIFY; an in-process hub for the
	// memory store). SubscribeSessionKills returns a stream of kills published by
	// any replica, delivered until ctx is cancelled — the local session registry
	// applies each to the sessions it hosts.
	PublishSessionKill(ctx context.Context, sel session.KillSelector) error
	SubscribeSessionKills(ctx context.Context) (<-chan session.KillSelector, error)

	// session.LiveStore is the cross-replica live-monitoring surface (Phase 55):
	// the frame + interest bus that fans a watched session's output to the
	// replica whose supervisor is watching it, and the shared live-session
	// inventory behind cluster-wide GET /api/sessions. pgstore rides
	// LISTEN/NOTIFY plus an UNLOGGED table; memstore fans out in-process, so
	// the demo and tests drive the same session.Cluster code the HA path does.
	session.LiveStore

	// session.StepUpStore is the cross-replica step-up surface (Phase 56): the
	// shared pending-pause inventory behind cluster-wide GET
	// /api/sessions/stepups (statements sealed under the cluster bus key —
	// this store carries them opaque), and the sealed-decision bus that lets a
	// supervisor on any replica release or refuse a statement paused on
	// another. pgstore rides an UNLOGGED table plus LISTEN/NOTIFY; memstore is
	// in-process, so the demo and tests drive the same session.StepUp code the
	// HA path does.
	session.StepUpStore
}

// SystemStore is the backend itself — reachability, leader election and
// shutdown.
type SystemStore interface {
	// Ping reports whether the backend is reachable (readiness probe).
	Ping(ctx context.Context) error

	// WithLeaderLock runs fn only if it can immediately acquire the advisory lock
	// for key (a non-blocking try). It returns ran=false without calling fn when
	// another process already holds the lock, so exactly one replica runs a periodic
	// job per tick (leader election for the background workers). The single-process
	// memstore always runs fn (ran=true). fn's error is returned unchanged.
	WithLeaderLock(ctx context.Context, key int64, fn func(context.Context) error) (ran bool, err error)

	// Close releases the backend's resources.
	Close()
}

// Store is the whole persistence surface: every role above, in one interface,
// so existing callers and both implementations are untouched.
type Store interface {
	SharedAccountStore
	DeletedStore
	RotationNoticeStore
	SSHKeyStore
	DirectoryGroupStore
	MySQLAccountStore
	SSHKeyRemovalStore
	SessionIndexStore
	TargetStore
	CredentialStore
	GrantStore
	AgentInventoryStore
	CertificationStore
	ApprovalStore
	CheckoutStore
	PasswordHistoryStore
	AuditStore
	TrailStore
	TrailReadStore
	UserStore
	LoginSessionStore
	MFAStore
	BrokerAuditStore
	AppSecretStore
	ScimStore
	EndpointAgentStore
	ProbeRuleStore
	TargetHostKeyStore
	RestrictionStore
	RecordingCollectionStore
	CredentialSecretVersionStore
	CredentialGroupStore
	VendorStore
	ShareInviteStore
	ApprovalInviteStore
	SSOSubjectStore
	PersonalTokenStore
	MFARescueStore
	MFARememberStore
	SSHLoginKeyStore
	SSHCertStore
	KeyMaterialStore
	SettingStore
	SessionBusStore
	SystemStore
}

// SharedAccount is one account vaulted once and attached to many targets
// (PAMv2's Phase 18): a domain account that signs in to many servers. Each
// attachment is a credential on its target (Credential.SharedAccountID), so a
// grant still names a target, and the account opened at one opens at no
// other; its secret is this envelope, sealed under SharedAccountAAD, which a
// rotation through any attachment replaces once for all.
type SharedAccount struct {
	ID         int64  `json:"id"`
	Name       string `json:"name"`
	Username   string `json:"username"`
	SecretType string `json:"secret_type"`
	SecretEnc  string `json:"-"`
	// HomeTargetID is where the account lives (the directory's controller, or
	// the one host that owns it): a rotation through any attachment runs
	// there, once. nil: the account is not rotated by PAMv2.
	HomeTargetID *int64     `json:"home_target_id,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	RotatedAt    *time.Time `json:"rotated_at,omitempty"`
	// RestoredAt is Credential.RestoredAt, for the account.
	RestoredAt *time.Time `json:"restored_at,omitempty"`
	// Attached is how many targets hold it, as listed.
	Attached int `json:"attached"`
}

// SharedAccountStore keeps shared accounts (PAMv2's Phase 18). A credential
// attached to one reads its secret from it (GetCredential, ListCredentials…
// fill SecretEnc with the account's), and a write to that credential's secret
// (UpdateCredentialSecretEnc, RotateCredentialSecret) writes the account's.
type SharedAccountStore interface {
	// CreateSharedAccount inserts a, assigning ID and CreatedAt, with no
	// secret: the caller seals it under SharedAccountAAD(a.ID) and sets it.
	// A name taken is ErrConflict.
	CreateSharedAccount(ctx context.Context, a *SharedAccount) error
	// SetSharedAccountSecret sets an account's envelope; ErrNotFound if absent.
	SetSharedAccountSecret(ctx context.Context, id int64, secretEnc string) error
	// GetSharedAccount returns an account with its envelope, or ErrNotFound.
	GetSharedAccount(ctx context.Context, id int64) (*SharedAccount, error)
	// ListSharedAccounts returns every account, without envelopes, with how
	// many targets each is attached to, in id order.
	ListSharedAccounts(ctx context.Context) ([]SharedAccount, error)
	// DeleteSharedAccount removes an account: ErrConflict while a target holds
	// it, ErrNotFound if absent.
	DeleteSharedAccount(ctx context.Context, id int64) error
	// AttachSharedAccount attaches an account to a target: a credential on the
	// target, named and typed as the account, that holds no secret of its own.
	// ErrNotFound for no such account or target; ErrConflict when the target
	// already holds it.
	AttachSharedAccount(ctx context.Context, accountID, targetID int64) (*Credential, error)
	// AdoptCredential makes an existing credential an attachment of an
	// account: its row and id stay (grants, dependencies and versions keep
	// naming it), its own envelope and DoubleLock are cleared, and it reads
	// the account's secret from then on. ErrNotFound for no such account or
	// credential; ErrConflict when it is already attached, or its target
	// already holds the account.
	AdoptCredential(ctx context.Context, accountID, credentialID int64) error
}
