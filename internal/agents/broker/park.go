package broker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// Human-in-the-loop (Phase 4, made replica-safe in Phase 9). A require_approval
// decision PARKS the call in the store: the arguments and the verified identity
// are held server-side, a single-use resume token goes back to the agent, and
// nothing runs until a human who is allowed to decide — a member of the rule's
// approver groups who is NOT the agent's owner — approves it. Then whichever
// replica took the decision executes the call with the just-in-time credential
// and stores the outcome, sealed by the vault, for the agent to collect by
// spending the token on any replica. Deleting the parked row is the claim, so
// two humans deciding at once cannot both execute.

// Approval action names, spelled once for both trails.
const (
	ActionApprovalGranted = store.ActionApprovalGranted
	ActionApprovalDenied  = store.ActionApprovalDenied
	ActionApprovalRefused = store.ActionApprovalRefused
	ActionApprovalExpired = store.ActionApprovalExpired
)

// maxParked bounds simultaneously pending approvals deployment-wide, and
// maxParkedPerAgent bounds one agent's share so a single agent cannot fill the
// queue for everyone (gap G9). Both fail closed.
const (
	maxParked         = 1024
	maxParkedPerAgent = 32
)

var (
	ErrNoSuchApproval = errors.New("broker: no such pending approval")
	ErrNotApprover    = errors.New("broker: not a member of the rule's approver groups")
	ErrFourEyes       = errors.New("broker: neither an owner of the agent nor the user the call was made for may approve it")
	// ErrFourEyesUnchecked: who the call was made for could not be resolved
	// (Phase 50), so nobody is let decide it for now; the call stays parked.
	ErrFourEyesUnchecked = errors.New("broker: the user the call was made for could not be resolved; the decision was not taken")
	// ErrProofUnchecked: whether the approver has proven an account at the
	// call's issuer could not be read (Phase 52). It is an
	// ErrFourEyesUnchecked, so nothing is decided, and it says which lookup
	// failed (gap G67).
	ErrProofUnchecked = fmt.Errorf("%w: whether the approver has proven an account at the issuer could not be read", ErrFourEyesUnchecked)
	// ErrApproverUnproven: the call was made for a user of an issuer that
	// requires its approvers to have proven who they are there (Phase 52),
	// and this human has not.
	ErrApproverUnproven = errors.New("broker: calls made for this issuer's users are decided only by a human who has proven a subject at it")
	ErrAgentInvalid     = errors.New("broker: the requesting agent is no longer valid; call dropped")
	// ErrAuditUnavailable is returned when a human decision cannot be written to
	// the chain; the call is not executed (gap G7).
	ErrAuditUnavailable = errors.New("broker: audit chain unavailable; decision not recorded, call refused")
	// ErrKillSwitch: the cluster-wide stop is engaged (Phase 22); the parked
	// call stays parked and nothing is decided.
	ErrKillSwitch = errors.New("broker: kill switch engaged; decisions are refused until it is released")
	// ErrOutcomeUnstored is returned WITH the outcome of a decision that was
	// taken and recorded, and whose call (when approved) ran, but whose outcome
	// could not be stored for the agent to collect (gap G53). The human who
	// decided has to know: the agent never will.
	ErrOutcomeUnstored = errors.New("broker: the call was decided but its outcome could not be stored; the agent cannot collect it")
)

// outcomeRetry is the wait before each further attempt to store a decided
// outcome: three attempts in all, so a store that blinks does not cost an
// agent the result of a call that ran.
var outcomeRetry = []time.Duration{100 * time.Millisecond, 400 * time.Millisecond}

// ApprovalStore is the slice of the store the approval flow needs.
type ApprovalStore interface {
	store.ResumeTokenStore
	store.ParkedCallStore
	store.CallOutcomeStore
	// UserBySubject resolves the PAMvMCP human bound to a session's user
	// (Phase 50). It is part of this store and not an option of its own, so
	// an approval flow cannot be wired without the half of four-eyes that
	// needs it.
	UserBySubject(ctx context.Context, issuer, subject string) (*store.User, error)
	// SignedInAs is who signed in to the server with that subject (PAMv2's
	// Phase 4): the person behind a session when nobody is bound here, a
	// person of a directory included, who has no row to bind.
	SignedInAs(ctx context.Context, issuer, subject string) (string, error)
	// ProvenAt is when a human last proved a binding at an issuer, or
	// ErrNotFound (Phase 52): what an issuer that requires proven approvers
	// asks of whoever decides its users' calls.
	ProvenAt(ctx context.Context, username, issuer string) (time.Time, error)
}

// Sealer protects a stored outcome at rest; the vault satisfies it.
type Sealer interface {
	Encrypt(ctx context.Context, plaintext, aad string) (string, error)
	Decrypt(ctx context.Context, token, aad string) (string, error)
}

// Approver is the human deciding a parked call.
type Approver struct {
	Name    string
	Groups  []string
	IsAdmin bool
}

// PendingApproval is the approver-facing view of a parked call: what a human
// needs to decide, never a credential or a result.
type PendingApproval struct {
	CallID      string    `json:"call_id"`
	Tool        string    `json:"tool"`
	Args        Args      `json:"args"`
	Agent       string    `json:"agent"`
	Owner       string    `json:"owner"`
	RuleID      string    `json:"rule_id,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	Scope       string    `json:"scope,omitempty"`
	Approvers   []string  `json:"approvers"`
	RequestedAt time.Time `json:"requested_at"`
	ExpiresAt   time.Time `json:"expires_at"`
	// ActorChain is set for a call a delegated identity made (Phase 31), so the
	// approver sees which agents the authority passed through.
	ActorChain string `json:"actor_chain,omitempty"`
	// User is the human behind the session that parked the call (Phase 47):
	// the approver sees for whom, and may not be that person.
	User string `json:"user,omitempty"`
	// UserAccount is the PAMvMCP human bound to that user's (issuer, subject)
	// when there is one (Phase 50): who the `sub` is, for an approver reading
	// an opaque id.
	UserAccount string `json:"user_account,omitempty"`
	// Plan is a request_plan call's plan (Phase 58): every step in full, and
	// which asked for a human. Its purpose is the agent's own words.
	Plan *PlanView `json:"plan,omitempty"`
	// AgentPurpose is the purpose an administrator registered for the agent
	// (Phase 19), beside what the agent says it is doing (filled by the api,
	// which holds the registry).
	AgentPurpose string `json:"agent_purpose,omitempty"`
	// Asked names the approvers the call is being put to on their own
	// authenticator (Phase 67; filled by the api).
	Asked []string `json:"asked,omitempty"`
}

// WithApproval wires the approval flow: the store that holds tokens, parked
// calls and outcomes, the sealer for outcomes at rest, and the deployment's
// approval window. Without it a require_approval call fails closed.
func (b *Broker) WithApproval(st ApprovalStore, sealer Sealer, ttl time.Duration) *Broker {
	b.approvals, b.sealer = st, sealer
	if ttl > 0 {
		b.approvalTTL = ttl
	}
	return b
}

// WithApprovalGrace is how long after a decision the agent may still collect
// its outcome, even when the approval window has lapsed (gap G10; default 5m).
func (b *Broker) WithApprovalGrace(d time.Duration) *Broker { b.approvalGrace = d; return b }

// WithProvenApprovers installs which issuers require that whoever decides a
// call made for one of their users has proven a subject at them (Phase 52):
// the issuers file's `signin: {approvers: proven}`, read on every decision so
// a reload applies at once. Nil requires it of none.
func (b *Broker) WithProvenApprovers(required func(issuer string) bool) *Broker {
	b.provenRequired = required
	return b
}

// Unproven reports whether name may not decide the parked call for want of a
// proof (Phase 52): the call was made for a user whose issuer requires its
// approvers to have proven a subject at it, and name holds no proven binding
// there. It is the one check Decide and the minting of decision links share.
// An error is the store's: the caller must not read it as either answer.
func (b *Broker) Unproven(ctx context.Context, p *store.ParkedCall, name string) (bool, error) {
	if b.approvals == nil || b.provenRequired == nil || p.SessionUser == "" || p.SessionUserIssuer == "" || !b.provenRequired(p.SessionUserIssuer) {
		return false, nil
	}
	_, err := b.approvals.ProvenAt(ctx, name, p.SessionUserIssuer)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return true, nil
	case err != nil:
		return false, err
	}
	return false, nil
}

func (b *Broker) grace() time.Duration {
	if b.approvalGrace <= 0 {
		return 5 * time.Minute
	}
	return b.approvalGrace
}

// WithRevalidator sets the hook run at decision time to confirm the parked
// agent still authenticates. The hook also fills in what policy reads of the
// agent and the parked row does not keep (its registry context, how it
// authenticates, a delegated bearer's tools), so that policy asked again
// before an approved call runs (Phase 58) judges the agent as it now is.
func (b *Broker) WithRevalidator(fn func(ctx context.Context, id *agentid.Identity) bool) *Broker {
	b.revalidate = fn
	return b
}

// effectiveTTL is the deployment window narrowed by the rule's ttl_seconds. A
// rule may only NARROW: a line of YAML must not hand an agent a longer-lived
// approval than the deployment allows.
func (b *Broker) effectiveTTL(rule time.Duration) time.Duration {
	ttl := b.approvalTTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	if rule > 0 && rule < ttl {
		return rule
	}
	return ttl
}

// VersionedTool is a tool whose definition can change under its name (gap
// G71): an upstream tool, re-pinned. A call is held to the version it was
// asked against.
type VersionedTool interface {
	Tool
	ToolVersion() string
}

// toolVersion is the version of the tool registered under name now: an
// upstream tool's pin, "" for a native tool and for a tool not registered.
func (b *Broker) toolVersion(name string) string {
	if t, ok := b.registry.Get(name); ok {
		if v, ok := t.(VersionedTool); ok {
			return v.ToolVersion()
		}
	}
	return ""
}

// ReasonToolChanged is the refusal of an approved call whose tool changed
// while it waited (gap G71).
const ReasonToolChanged = "the tool changed since this call was asked (its upstream was re-pinned): the approval is for a tool that is no longer there; ask again"

// park stores a require_approval call and mints its resume token.
func (b *Broker) park(ctx context.Context, id *agentid.Identity, c Call, d policy.Decision, out Outcome) Outcome {
	return b.parkWith(ctx, id, c, d, out, newOpaqueToken())
}

// parkWith is park with the resume token already minted: a plan (Phase 58)
// keeps the token's digest before it is parked.
func (b *Broker) parkWith(ctx context.Context, id *agentid.Identity, c Call, d policy.Decision, out Outcome, token string) Outcome {
	if b.approvals == nil || b.sealer == nil {
		return b.finish(ctx, id, c, out, StatusFailed, "approvals are not configured on this deployment", false)
	}
	now := time.Now().UTC()
	expires := now.Add(b.effectiveTTL(d.TTL))
	n, err := b.approvals.CountParkedCalls(ctx, "", now)
	if err != nil {
		return b.finish(ctx, id, c, out, StatusFailed, "cannot park the call; try again", false)
	}
	if n >= maxParked {
		b.log.Warn("parked-approval cap reached; refusing new require_approval call", "cap", maxParked)
		return b.finish(ctx, id, c, out, StatusFailed, "too many pending approvals; try again later", false)
	}
	mine, err := b.approvals.CountParkedCalls(ctx, id.Subject(), now)
	if err != nil {
		return b.finish(ctx, id, c, out, StatusFailed, "cannot park the call; try again", false)
	}
	if mine >= maxParkedPerAgent {
		return b.finish(ctx, id, c, out, StatusFailed, fmt.Sprintf("this agent already has %d calls awaiting approval; wait for a decision", maxParkedPerAgent), false)
	}
	jti := auth.TokenHash(token)
	args, _ := json.Marshal(c.Args)
	if len(args) == 0 || string(args) == "null" {
		args = []byte("{}")
	}
	p := &store.ParkedCall{
		CallID: out.CallID, Agent: id.AgentName, Owner: id.OnBehalfOf, KeyID: id.KeyID, Subject: id.Subject(),
		SessionID: c.SessionID, Client: c.Client, Tool: c.Tool, Args: args,
		RuleID: d.RuleID, Reason: d.Reason, Scope: d.Scope, Approvers: d.Approvers, JTI: jti, RequestedAt: now, ExpiresAt: expires,
		ActorChain: id.Chain(), Owners: id.Owners, SessionUser: id.User, SessionUserIssuer: id.UserIssuer, Actors: id.Actors, Proven: id.Proven, Proof: id.ProofMethod,
		ToolVersion: b.toolVersion(c.Tool),
	}
	if err := b.approvals.CreateParkedCall(ctx, p); err != nil {
		b.log.Error("parking failed", "call", out.CallID, "err", err)
		return b.finish(ctx, id, c, out, StatusFailed, "cannot park the call; try again", false)
	}
	if err := b.approvals.CreateResumeToken(ctx, &store.ResumeToken{JTI: jti, CallID: out.CallID, Subject: id.Subject(), ExpiresAt: expires}); err != nil {
		b.unpark(ctx, out.CallID)
		b.log.Error("resume token mint failed", "call", out.CallID, "err", err)
		return b.finish(ctx, id, c, out, StatusFailed, "cannot park the call; try again", false)
	}
	out.Status, out.ApprovalID, out.ResumeToken, out.ExpiresAt = StatusPendingApproval, out.CallID, token, &expires
	stored := out
	stored.ResumeToken = "" // the token is the agent's alone; never cached or stored
	// The pending row is fail-closed like `requested` (gap G35): a call the chain
	// cannot show as parked is not parked. The row is dropped again, the token —
	// never handed out — expires on its own, and the agent is told the record is
	// unavailable rather than given a ticket to a call nobody can account for.
	if err := b.chainEvent(ctx, id, c, ActionToolCallPending, stored, d.Reason+" resume_jti:"+jti[:16]); err != nil {
		b.log.Error("audit chain unavailable; un-parking call", "call", out.CallID, "err", err)
		b.unpark(ctx, out.CallID)
		out = Outcome{CallID: out.CallID, Tool: out.Tool, SessionID: out.SessionID, RuleID: out.RuleID, Scope: out.Scope, Status: StatusFailed, Reason: "audit log unavailable; call refused"}
		b.remember(out)
		return out
	}
	b.remember(stored)
	return out
}

// unpark drops a row park has just written. It runs under Settled: the reason
// the row is being dropped may be that the requester went away, and a parked
// call nobody holds a token for must not stay decidable (gap G50).
func (b *Broker) unpark(ctx context.Context, callID string) {
	sctx, done := Settled(ctx)
	defer done()
	_ = b.approvals.DeleteParkedCall(sctx, callID)
}

// ReasonWithdrawn is the outcome of a call its own agent cancelled.
const ReasonWithdrawn = "withdrawn by the requesting agent"

// identityOf rebuilds the parked agent's identity from the row. A delegated
// call keeps its delegation (from the subject), its chain and its owners, so
// the decision-time check re-walks the delegation, the trail rows written
// after the decision carry the chain, and an approved execution intersects
// the same grants the request would have (Phase 31).
func identityOf(p *store.ParkedCall) *agentid.Identity {
	// The session's user rides with the call (Phase 47): the rows a decision
	// writes carry it, and an approved execution runs for that human.
	id := &agentid.Identity{AgentName: p.Agent, OnBehalfOf: p.Owner, KeyID: p.KeyID, User: p.SessionUser, UserIssuer: p.SessionUserIssuer, Actors: p.Actors, Proven: p.Proven, ProofMethod: p.Proof}
	if d := agentid.DelegationOf(p.Subject); d > 0 {
		id.Delegation, id.Kind, id.Owners = d, agentid.KindDelegated, p.Owners
		id.ActorChain = agentid.SplitChain(p.ActorChain)
		if n := len(id.ActorChain); n >= 2 {
			id.Delegator = id.ActorChain[n-2]
		}
	}
	return id
}

// inChain reports whether agent is the parked call's presenter or any agent
// its authority passed through.
func inChain(p *store.ParkedCall, agent string) bool {
	return p.Agent == agent || slices.Contains(agentid.SplitChain(p.ActorChain), agent)
}

// callOf rebuilds the parked call.
func callOf(p *store.ParkedCall) Call {
	var args Args
	_ = json.Unmarshal(p.Args, &args)
	if args == nil {
		args = Args{}
	}
	return Call{SessionID: p.SessionID, Client: p.Client, Tool: p.Tool, Args: args}
}

// outcomeOf is the pending outcome a parked row represents.
func outcomeOf(p *store.ParkedCall) Outcome {
	exp := p.ExpiresAt
	_, hash := canonicalArgs(callOf(p).Args)
	return Outcome{CallID: p.CallID, Tool: p.Tool, SessionID: p.SessionID, Status: StatusPendingApproval, RuleID: p.RuleID, Reason: p.Reason, Scope: p.Scope, ApprovalID: p.CallID, ExpiresAt: &exp,
		argsHash: hash}
}

// PendingApprovals lists live parked calls oldest-first, from the store.
func (b *Broker) PendingApprovals(ctx context.Context) ([]PendingApproval, error) {
	if b.approvals == nil {
		return []PendingApproval{}, nil
	}
	rows, err := b.approvals.ListParkedCalls(ctx, time.Now().UTC())
	if err != nil {
		return nil, err
	}
	out := make([]PendingApproval, 0, len(rows))
	for i := range rows {
		p := &rows[i]
		// The queue names who the user is when someone is bound to them
		// (Phase 50). A lookup that fails fails the listing: an approver is
		// not shown a queue that may be hiding whose call one is.
		account, err := b.SessionAccount(ctx, p)
		if err != nil {
			return nil, err
		}
		pa := PendingApproval{
			CallID: p.CallID, Tool: p.Tool, Args: callOf(p).Args, Agent: p.Agent, Owner: p.Owner,
			RuleID: p.RuleID, Reason: p.Reason, Scope: p.Scope, Approvers: p.Approvers, RequestedAt: p.RequestedAt, ExpiresAt: p.ExpiresAt,
			ActorChain: p.ActorChain, User: p.SessionUser, UserAccount: account,
		}
		// A plan is shown whole, with which steps asked for a human (Phase
		// 58); one that cannot be read fails the listing as the binding does.
		if p.Tool == PlanTool && b.plans != nil {
			if pa.Plan, err = b.PlanOf(ctx, p.CallID); err != nil {
				return nil, err
			}
		}
		out = append(out, pa)
	}
	return out, nil
}

// SessionAccount names the PAMvMCP human bound to the user behind a parked
// call (Phase 50): the username whose (issuer, subject) binding matches the
// session's user, else (PAMv2's Phase 4) the name the server's single sign-on
// pinned to that subject, or "" when the call has no user, the row carries no
// issuer (it predates the binding) or nobody is bound or signed in with it. It is the one resolution the
// decision, the queue, the card and the decision links share, so they cannot
// disagree on who a call was made for. An error is the store's: the caller
// must not read it as "nobody".
func (b *Broker) SessionAccount(ctx context.Context, p *store.ParkedCall) (string, error) {
	if b.approvals == nil || p.SessionUser == "" || p.SessionUserIssuer == "" {
		return "", nil
	}
	u, err := b.approvals.UserBySubject(ctx, p.SessionUserIssuer, p.SessionUser)
	switch {
	case errors.Is(err, store.ErrNotFound):
	case err != nil:
		return "", err
	default:
		return u.Username, nil
	}
	// Nobody is bound here: whoever signed in to the server with that subject
	// (PAMv2's Phase 4), who may be a person of a directory with no row.
	name, err := b.approvals.SignedInAs(ctx, p.SessionUserIssuer, p.SessionUser)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return "", nil
	case err != nil:
		return "", err
	}
	return name, nil
}

// Excluded reports whether name may not be the second pair of eyes on the
// parked call: an owner of an agent in it (the root owner and, for a
// delegated call, every owner along the chain, Phase 31), the human behind
// the session when their `sub` is that username (Phase 47), or the PAMvMCP
// human bound to the session user's (issuer, subject), which is account
// (SessionAccount, Phase 50). Decide and the minting of decision links both
// ask here.
func Excluded(p *store.ParkedCall, account, name string) bool {
	is := func(o string) bool { return o != "" && strings.EqualFold(name, o) }
	return is(p.Owner) || slices.ContainsFunc(p.Owners, is) || is(p.SessionUser) || is(account)
}

// PendingApprovalsFor is PendingApprovals narrowed to what the deciding human
// may actually decide (gap G22): an approver outside a rule's groups has no
// business reading the arguments of calls they cannot act on. Administrators
// see everything, as they may decide everything.
func (b *Broker) PendingApprovalsFor(ctx context.Context, a Approver) ([]PendingApproval, error) {
	all, err := b.PendingApprovals(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]PendingApproval, 0, len(all))
	for _, p := range all {
		if approverPermitted(a, p.Approvers) {
			out = append(out, p)
		}
	}
	return out, nil
}

func approverPermitted(a Approver, required []string) bool {
	if a.IsAdmin {
		return true
	}
	for _, g := range a.Groups {
		if slices.Contains(required, g) {
			return true
		}
	}
	return false
}

// Decide approves or denies a parked call. Gates, in order: the call exists
// and is live; the decider is permitted; the decider is not the agent's owner
// (four-eyes, no administrator exception); the claim (delete) succeeds — on any
// replica, exactly one decider wins; the agent still authenticates. On approve
// the call executes now and its outcome is sealed into the store.
func (b *Broker) Decide(ctx context.Context, callID string, a Approver, approve bool, note string) (Outcome, error) {
	if b.approvals == nil {
		return Outcome{}, ErrNoSuchApproval
	}
	p, err := b.approvals.GetParkedCall(ctx, callID)
	if err != nil || !time.Now().Before(p.ExpiresAt) {
		return Outcome{}, ErrNoSuchApproval
	}
	id, call, pending := identityOf(p), callOf(p), outcomeOf(p)
	if on, why := b.engaged(ctx); on {
		_ = b.chainApproval(ctx, id, p, a.Name, ActionApprovalRefused, "reason:kill-switch")
		return Outcome{}, fmt.Errorf("%w: %s", ErrKillSwitch, why)
	}
	if !approverPermitted(a, p.Approvers) {
		_ = b.chainApproval(ctx, id, p, a.Name, ActionApprovalRefused, "reason:not-an-approver")
		return Outcome{}, ErrNotApprover
	}
	// Four-eyes covers the root owner the call is on behalf of and, for a
	// delegated call, every owner of an agent in the chain (Phase 31); and the
	// human behind the session (Phase 47), who asked for the call through the
	// agent and so cannot be the second pair of eyes on it. That human is
	// recognised by a username equal to the token's `sub` and, since Phase
	// 50, by who they are: the PAMvMCP human bound to the (issuer, subject)
	// the session carried, resolved now, so a binding made while the call
	// waited counts. A resolution that fails refuses the decision and leaves
	// the call parked: nobody is waved through because the store could not
	// say who they are.
	account, err := b.SessionAccount(ctx, p)
	if err != nil {
		b.log.Error("four-eyes: the session user's binding could not be read; decision refused", "call", callID, "err", err)
		_ = b.chainApproval(ctx, id, p, a.Name, ActionApprovalRefused, "reason:four-eyes-unchecked")
		return Outcome{}, ErrFourEyesUnchecked
	}
	if Excluded(p, account, a.Name) {
		_ = b.chainApproval(ctx, id, p, a.Name, ActionApprovalRefused, "reason:four-eyes")
		return Outcome{}, ErrFourEyes
	}
	// An issuer can require the proof (Phase 52): then only a human who has
	// proven a subject at it decides its users' calls, which is what makes
	// four-eyes hold by who they are rather than by an administrator's word.
	// No administrator exception, and a lookup that fails decides nothing.
	switch unproven, err := b.Unproven(ctx, p, a.Name); {
	case err != nil:
		b.log.Error("four-eyes: whether the approver has proven a subject could not be read; decision refused", "call", callID, "err", err)
		_ = b.chainApproval(ctx, id, p, a.Name, ActionApprovalRefused, "reason:four-eyes-unchecked")
		return Outcome{}, ErrProofUnchecked
	case unproven:
		_ = b.chainApproval(ctx, id, p, a.Name, ActionApprovalRefused, "reason:approver-unproven")
		return Outcome{}, ErrApproverUnproven
	}
	if err := b.approvals.DeleteParkedCall(ctx, callID); err != nil {
		return Outcome{}, ErrNoSuchApproval // another replica or human got there first
	}
	// The claim is taken: nobody else can decide this call now. What follows
	// settles it whatever the deciding human's connection does (gap G50); a
	// decision that stopped here would leave a call no one can decide and the
	// agent can never collect.
	ctx = context.WithoutCancel(ctx)
	b.rememberJTI(callID, p.JTI)
	sctx, done := Settled(ctx)
	defer done()
	if b.revalidate != nil && !b.revalidate(sctx, id) {
		out := pending
		out.Status, out.Reason = StatusFailed, "agent no longer valid at decision time"
		_ = b.storeOutcome(sctx, out, p.Client, p.ExpiresAt)
		_ = b.chainApproval(sctx, id, p, a.Name, ActionApprovalRefused, "reason:agent-invalid")
		return decidedBy(out, p), ErrAgentInvalid
	}
	// The human decision is chained FAIL-CLOSED (gap G7): an execution must never
	// appear in the authoritative record without the decision that allowed it.
	// The row is already claimed, so refusing here loses nothing but the call,
	// and the agent learns why through its stored outcome.
	action := ActionApprovalGranted
	if !approve {
		action = ActionApprovalDenied
	}
	if err := b.chainApproval(sctx, id, p, a.Name, action, "note:"+Field(note, 160)); err != nil {
		out := pending
		out.Status, out.Reason = StatusFailed, "audit log unavailable; decision not recorded"
		_ = b.storeOutcome(sctx, out, p.Client, p.ExpiresAt)
		return decidedBy(out, p), ErrAuditUnavailable
	}
	if !approve {
		out := pending
		out.Status, out.Reason = StatusDenied, firstNonEmpty(note, "denied by approver")
		if err := b.storeOutcome(sctx, out, p.Client, p.ExpiresAt); err != nil {
			return decidedBy(out, p), ErrOutcomeUnstored
		}
		return decidedBy(out, p), nil
	}
	// The call runs against the tool it was asked against, or not at all
	// (gap G71): a tool re-pinned while it waited is not what was approved.
	// A row from before versions were kept says nothing and is not held.
	if p.ToolVersion != "" && b.toolVersion(call.Tool) != p.ToolVersion {
		out := b.finish(sctx, id, call, pending, StatusDenied, ReasonToolChanged, false)
		if err := b.storeOutcome(sctx, out, p.Client, p.ExpiresAt); err != nil {
			return decidedBy(out, p), ErrOutcomeUnstored
		}
		return decidedBy(out, p), nil
	}
	// Policy is asked again before an approved call runs (Phase 58): a rule
	// changed while it waited, to deny it, wins over the approval. The
	// decision stays on record; the call does not run.
	why, external, unjudged := b.refusedNow(withJudgedCall(sctx, callID), id, call, a)
	pending.external = external
	if unjudged != nil {
		// Nobody could judge it (gap G75): the approval stands on record and
		// the call ends stopped, not denied.
		out := b.unjudged(sctx, id, call, pending, unjudged, why)
		if err := b.storeOutcome(sctx, out, p.Client, p.ExpiresAt); err != nil {
			return decidedBy(out, p), ErrOutcomeUnstored
		}
		return decidedBy(out, p), nil
	}
	if why != "" {
		out := b.finish(sctx, id, call, pending, StatusDenied, why, false)
		if err := b.storeOutcome(sctx, out, p.Client, p.ExpiresAt); err != nil {
			return decidedBy(out, p), ErrOutcomeUnstored
		}
		return decidedBy(out, p), nil
	}
	// The execution may take minutes (its own ceiling bounds it), so the
	// outcome is stored under a context of its own, counted from now.
	out := b.execute(WithApproved(ctx, a.Name), id, call, pending)
	octx, stored := Settled(ctx)
	defer stored()
	if err := b.storeOutcome(octx, out, p.Client, p.ExpiresAt); err != nil {
		return decidedBy(out, p), ErrOutcomeUnstored
	}
	return decidedBy(out, p), nil
}

// decidedBy stamps the agent on the outcome a human decision returns (gap
// G36). It runs after storeOutcome, so the sealed copy the agent collects
// carries no such field.
func decidedBy(out Outcome, p *store.ParkedCall) Outcome {
	out.Agent, out.User = p.Agent, p.SessionUser
	return out
}

// sealedOutcome is what rests in the store: the outcome plus the run provenance
// the resumed chain row needs (the agent-visible Outcome carries no Client).
type sealedOutcome struct {
	Outcome
	Client string `json:"client,omitempty"`
	// ArgsHash is the digest of the call's arguments, for its collection's
	// row (gap G73); empty in an outcome sealed before it was kept.
	ArgsHash string `json:"args_sha256,omitempty"`
}

// jtis remembers the resume-token hash of each call being decided, so
// storeOutcome can extend the token after the parked row (which carried it) is
// gone. Entries live for the length of one Decide/Withdraw/Sweep.
func (b *Broker) rememberJTI(callID, jti string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.jtis == nil {
		b.jtis = map[string]string{}
	}
	b.jtis[callID] = jti
}

func (b *Broker) jtiFor(callID string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	j := b.jtis[callID]
	delete(b.jtis, callID)
	return j
}

// storeOutcome seals a decided outcome for collection on any replica, and
// drops it from the in-memory cache so a secret-bearing result lives in one
// place: the sealed row, until the token is spent. A seal or an insert that
// fails is tried again (outcomeRetry; the insert replaces, so a retry after a
// write that did land is harmless); the error it returns means the agent will
// not be able to collect this call (gap G53).
func (b *Broker) storeOutcome(ctx context.Context, out Outcome, client string, expires time.Time) error {
	// A decision taken late in the window still leaves a grace period to collect
	// (gap G10): the outcome and the token both live until the later of the
	// original expiry and now + grace.
	if g := time.Now().UTC().Add(b.grace()); g.After(expires) {
		expires = g
	}
	if jti := b.jtiFor(out.CallID); jti != "" {
		_ = b.approvals.ExtendResumeToken(ctx, jti, expires)
	}
	out.ResumeToken = ""
	raw, _ := json.Marshal(sealedOutcome{Outcome: out, Client: client, ArgsHash: out.argsHash})
	var err error
	for attempt := 0; ; attempt++ {
		var sealed string
		if sealed, err = b.sealer.Encrypt(ctx, string(raw), store.CallOutcomeAAD(out.CallID)); err == nil {
			err = b.approvals.PutCallOutcome(ctx, out.CallID, sealed, expires)
		}
		if err == nil || attempt == len(outcomeRetry) {
			break
		}
		select {
		case <-ctx.Done():
			attempt = len(outcomeRetry) - 1 // one last try, then give up
		case <-time.After(outcomeRetry[attempt]):
		}
	}
	b.mu.Lock()
	delete(b.calls, out.CallID)
	b.mu.Unlock()
	if err != nil {
		b.log.Error("storing outcome failed; the agent cannot collect this call", "call", out.CallID, "status", out.Status, "err", err)
	}
	return err
}

// WithdrawByToken is Withdraw addressed the way an agent can address it: by the
// resume token it holds (gap G23). The token is peeked, not spent — a withdrawn
// call's outcome is still collectable, so the agent learns the cancellation took.
func (b *Broker) WithdrawByToken(ctx context.Context, requester *agentid.Identity, token string) (Outcome, bool) {
	if b.approvals == nil || token == "" {
		return Outcome{}, false
	}
	callID, err := b.approvals.PeekResumeToken(ctx, auth.TokenHash(token), requester.Subject(), time.Now().UTC())
	if err != nil {
		return Outcome{}, false
	}
	if on, why := b.engaged(ctx); on {
		return Outcome{CallID: callID, Status: StatusFailed, Reason: why, killed: true}, true
	}
	return b.Withdraw(ctx, callID, requester)
}

// Withdraw lets the REQUESTING agent cancel its own parked call.
func (b *Broker) Withdraw(ctx context.Context, callID string, requester *agentid.Identity) (Outcome, bool) {
	if b.approvals == nil {
		return Outcome{}, false
	}
	p, err := b.approvals.GetParkedCall(ctx, callID)
	if err != nil || p.Subject != requester.Subject() {
		return Outcome{}, false
	}
	if err := b.approvals.DeleteParkedCall(ctx, callID); err != nil {
		return Outcome{}, false
	}
	// Claimed: settled whatever the agent's connection does (gap G50).
	ctx, done := Settled(ctx)
	defer done()
	b.rememberJTI(callID, p.JTI)
	out := outcomeOf(p)
	out.Status, out.Reason = StatusFailed, ReasonWithdrawn
	_ = b.storeOutcome(ctx, out, p.Client, p.ExpiresAt)
	if err := b.chainEvent(ctx, identityOf(p), callOf(p), ActionToolCallWithdrawn, out, ""); err != nil {
		b.log.Error("audit chain append failed", "call", callID, "err", err)
	}
	return out, true
}

// WithdrawAllOf cancels every parked call of one agent on behalf of an
// administrator (Phase 19: retirement, and whatever else ends an agent's run),
// including every call made under a delegation that passed through it (Phase
// 31): stopping a parent stops its children. Each row delete is the claim, so
// a human deciding the same call at the same instant loses or wins whole; the
// agent collects `failed: <reason>` on any replica. Returns how many calls
// were withdrawn.
func (b *Broker) WithdrawAllOf(ctx context.Context, agent, reason string) int {
	return b.WithdrawWhere(ctx, func(p *store.ParkedCall) bool { return inChain(p, agent) }, reason)
}

// WithdrawSubjects cancels every parked call bound to one of the subjects (a
// revoked delegation and those below it, Phase 31).
func (b *Broker) WithdrawSubjects(ctx context.Context, subjects []string, reason string) int {
	return b.WithdrawWhere(ctx, func(p *store.ParkedCall) bool { return slices.Contains(subjects, p.Subject) }, reason)
}

// WithdrawWhere cancels every parked call match selects, as WithdrawAllOf.
func (b *Broker) WithdrawWhere(ctx context.Context, match func(p *store.ParkedCall) bool, reason string) int {
	if b.approvals == nil {
		return 0
	}
	rows, err := b.approvals.ListParkedCalls(ctx, time.Now().UTC())
	if err != nil {
		b.log.Error("withdraw: listing parked calls failed", "reason", reason, "err", err)
		return 0
	}
	n := 0
	for i := range rows {
		p := &rows[i]
		if !match(p) {
			continue
		}
		if err := b.approvals.DeleteParkedCall(ctx, p.CallID); err != nil {
			continue
		}
		b.settleWithdrawn(ctx, p, reason)
		n++
	}
	return n
}

// settleWithdrawn records a claimed call as withdrawn: the outcome the agent
// will collect, then the chain row. Under Settled, so a kill, a retirement or
// a revocation whose requester went away still leaves every call it claimed
// accounted for (gap G50).
func (b *Broker) settleWithdrawn(ctx context.Context, p *store.ParkedCall, reason string) {
	sctx, done := Settled(ctx)
	defer done()
	b.rememberJTI(p.CallID, p.JTI)
	out := outcomeOf(p)
	out.Status, out.Reason = StatusFailed, reason
	_ = b.storeOutcome(sctx, out, p.Client, p.ExpiresAt)
	if err := b.chainEvent(sctx, identityOf(p), callOf(p), ActionToolCallWithdrawn, out, ""); err != nil {
		b.log.Error("audit chain append failed", "call", p.CallID, "err", err)
	}
}

// Resume spends a resume token and returns the call's outcome. While the call
// is still parked the token is NOT spent and the pending outcome is returned,
// so an agent may poll; once decided, the first spend wins, the sealed outcome
// is deleted, and the token is dead. Only the parking agent can spend it.
func (b *Broker) Resume(ctx context.Context, id *agentid.Identity, token string) (Outcome, bool) {
	if b.approvals == nil || token == "" {
		return Outcome{}, false
	}
	now := time.Now().UTC()
	jti := auth.TokenHash(token)
	callID, err := b.approvals.PeekResumeToken(ctx, jti, id.Subject(), now)
	if err != nil {
		return Outcome{}, false
	}
	// While the kill switch holds nothing is collected and the token is not
	// spent: the agent may poll again once it is released (Phase 22).
	if on, why := b.engaged(ctx); on {
		return Outcome{CallID: callID, Status: StatusFailed, Reason: why, killed: true}, true
	}
	if p, err := b.approvals.GetParkedCall(ctx, callID); err == nil {
		if on, why := b.runStopped(ctx, p.SessionID); on {
			return Outcome{CallID: callID, Status: StatusFailed, Reason: why, killed: true}, true
		}
		return outcomeOf(p), true // still waiting for a human
	}
	sealed, err := b.approvals.GetCallOutcome(ctx, callID)
	if err != nil {
		// The token is live but neither the parked row nor an outcome exists:
		// a human has just claimed the call and it is executing (gap G10). The
		// honest answer is "still pending", not "your token is dead".
		return Outcome{CallID: callID, Status: StatusPendingApproval, Reason: "decided; executing — collect again shortly"}, true
	}
	// The outcome is opened before the token is spent: a call of a run a
	// human stopped (Phase 57) collects nothing, and the token stays as it
	// was, as under the kill switch.
	raw, err := b.sealer.Decrypt(ctx, sealed, store.CallOutcomeAAD(callID))
	if err != nil {
		b.log.Error("opening stored outcome failed", "call", callID, "err", err)
		return Outcome{}, false
	}
	var so sealedOutcome
	if err := json.Unmarshal([]byte(raw), &so); err != nil {
		return Outcome{}, false
	}
	if on, why := b.runStopped(ctx, so.Outcome.SessionID); on {
		return Outcome{CallID: callID, Status: StatusFailed, Reason: why, killed: true}, true
	}
	if _, err := b.approvals.ConsumeResumeToken(ctx, jti, id.Subject(), now); err != nil {
		return Outcome{}, false
	}
	// The token is spent: the delivery is recorded whatever the agent's
	// connection does (gap G50), so a collection always counts.
	ctx, done := Settled(ctx)
	defer done()
	out := so.Outcome
	_ = b.approvals.DeleteCallOutcome(ctx, callID) // delivered once
	if err := b.chainEvent(ctx, id, Call{Tool: out.Tool, SessionID: out.SessionID, Client: so.Client, argsHash: so.ArgsHash}, ActionToolCallResumed, out, "resume_jti:"+jti[:16]); err != nil {
		b.log.Error("audit chain append failed", "call", callID, "err", err)
	}
	return out, true
}

// SweepExpiredParked drops parked calls past their window (any replica may run
// it; the delete is the claim) and expired stored outcomes.
func (b *Broker) SweepExpiredParked(ctx context.Context, now time.Time) []string {
	if b.approvals == nil {
		return nil
	}
	rows, err := b.approvals.ListExpiredParkedCalls(ctx, now)
	if err != nil {
		b.log.Error("sweep: listing expired parked calls failed", "err", err)
		return nil
	}
	var ids []string
	for i := range rows {
		p := &rows[i]
		if err := b.approvals.DeleteParkedCall(ctx, p.CallID); err != nil {
			continue
		}
		out := outcomeOf(p)
		out.Status, out.Reason = StatusFailed, "approval window expired"
		b.remember(out)
		// Claimed: recorded even when the sweep's own context ends (a shutdown).
		sctx, done := Settled(ctx)
		_ = b.chainApproval(sctx, identityOf(p), p, "system", ActionApprovalExpired, "")
		done()
		ids = append(ids, p.CallID)
	}
	if _, err := b.approvals.SweepCallOutcomes(ctx, now); err != nil {
		b.log.Error("sweep: expiring stored outcomes failed", "err", err)
	}
	if _, err := b.approvals.SweepResumeTokens(ctx, now); err != nil {
		b.log.Error("sweep: expiring resume tokens failed", "err", err)
	}
	return ids
}

// chainApproval records a human decision (or its refusal) on the chain and
// returns the append error so Decide can fail closed on it; refusals and the
// sweeper log and continue.
func (b *Broker) chainApproval(ctx context.Context, id *agentid.Identity, p *store.ParkedCall, decider, action, extra string) error {
	_, argsHash := canonicalArgs(callOf(p).Args)
	detail := fmt.Sprintf("call:%s tool:%s args_sha256:%s decider:%s", p.CallID, Field(p.Tool, 64), argsHash, Field(decider, 64))
	if extra != "" {
		detail += " " + extra
	}
	if chain := id.Chain(); chain != "" {
		detail += " actor_chain:" + chain
	}
	detail += userField(id)
	_, err := b.chain.Append(ctx, store.ChainEvent{Actor: id.AgentName, OnBehalfOf: id.OnBehalfOf, Action: action, Detail: detail, Scope: p.Scope, SessionID: p.SessionID, Client: p.Client})
	if err != nil {
		b.log.Error("audit chain append failed", "call", p.CallID, "action", action, "err", err)
	}
	return err
}

type approvedKey struct{}

// WithApproved marks a context as carrying a human approval for the call being
// executed.
func WithApproved(ctx context.Context, approver string) context.Context {
	return context.WithValue(ctx, approvedKey{}, approver)
}

// ApprovedBy returns the approver a context carries, or "".
func ApprovedBy(ctx context.Context) string {
	v, _ := ctx.Value(approvedKey{}).(string)
	return v
}

func newOpaqueToken() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
