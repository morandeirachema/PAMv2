package broker

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/agentid"
	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/policy"
	"github.com/morandeirachema/pamvmcp/internal/store"
)

// Human-in-the-loop (Phase 4). A require_approval decision PARKS the call: the
// arguments and the verified identity are held server-side, a single-use resume
// token goes back to the agent, and nothing runs until a human who is allowed
// to decide — a member of the rule's approver groups who is NOT the agent's
// owner — approves it. Then the broker executes the call itself, with the
// just-in-time credential, and the agent collects the result by spending the
// token. Parked calls live in memory (bounded, swept); tokens live in the store.

// Approval action names, spelled once for both trails.
const (
	ActionApprovalGranted = "broker.approval.granted"
	ActionApprovalDenied  = "broker.approval.denied"
	ActionApprovalRefused = "broker.approval.refused"
	ActionApprovalExpired = "broker.approval.expired"
)

// maxParked bounds simultaneously pending approvals (fail closed, DoS guard).
const maxParked = 1024

var (
	// ErrNoSuchApproval is returned for an unknown or already decided call.
	ErrNoSuchApproval = errors.New("broker: no such pending approval")
	// ErrNotApprover is returned when the decider is in none of the rule's groups.
	ErrNotApprover = errors.New("broker: not a member of the rule's approver groups")
	// ErrFourEyes is returned when the decider owns the requesting agent.
	ErrFourEyes = errors.New("broker: the agent's owner may not approve its own call")
	// ErrAgentInvalid is returned when the parked agent no longer authenticates.
	ErrAgentInvalid = errors.New("broker: the requesting agent is no longer valid; call dropped")
)

// TokenStore mints and spends resume tokens.
type TokenStore = store.ResumeTokenStore

// Approver is the human deciding a parked call.
type Approver struct {
	Name    string
	Groups  []string // the human's approver set (name, role, groups)
	IsAdmin bool
}

// parkedCall is a call awaiting a human.
type parkedCall struct {
	id        *agentid.Identity
	call      Call
	decision  policy.Decision
	outcome   Outcome
	requested time.Time
	expiresAt time.Time
	jti       string
}

// PendingApproval is the approver-facing view of a parked call. No credential,
// no result — only what a human needs to decide.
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
}

// WithApproval wires the approval flow: the token store and the deployment's
// approval window (PAM_APPROVAL_TTL_MIN). Without it a require_approval call is
// recorded as pending and immediately expires, since nobody could ever decide it.
func (b *Broker) WithApproval(tokens TokenStore, ttl time.Duration) *Broker {
	b.tokens = tokens
	if ttl > 0 {
		b.approvalTTL = ttl
	}
	return b
}

// WithRevalidator sets the hook run at decision time to confirm the parked
// agent still authenticates (key not disabled, not expired, not deleted).
func (b *Broker) WithRevalidator(fn func(ctx context.Context, id *agentid.Identity) bool) *Broker {
	b.revalidate = fn
	return b
}

// effectiveTTL is the deployment window narrowed by the rule's ttl_seconds. A
// rule may only NARROW: a policy file is edited by more people, more often, than
// a deployment's configuration, and a line of YAML must not hand an agent a
// longer-lived approval than the deployment allows.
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

// park holds a require_approval call and mints its resume token.
func (b *Broker) park(ctx context.Context, id *agentid.Identity, c Call, d policy.Decision, out Outcome) Outcome {
	if b.tokens == nil {
		return b.finish(ctx, id, c, out, StatusFailed, "approvals are not configured on this deployment", false)
	}
	now := time.Now().UTC()
	expires := now.Add(b.effectiveTTL(d.TTL))
	token := newOpaqueToken()
	jti := auth.TokenHash(token)
	if err := b.tokens.CreateResumeToken(ctx, &store.ResumeToken{JTI: jti, CallID: out.CallID, Subject: id.Subject(), ExpiresAt: expires}); err != nil {
		b.log.Error("resume token mint failed", "call", out.CallID, "err", err)
		return b.finish(ctx, id, c, out, StatusFailed, "cannot park the call; try again", false)
	}
	out.Status, out.ApprovalID, out.ResumeToken, out.ExpiresAt = StatusPendingApproval, out.CallID, token, &expires

	b.mu.Lock()
	full := len(b.parked) >= maxParked
	if !full {
		stored := out
		stored.ResumeToken = "" // the token is the agent's alone; never cached
		b.parked[out.CallID] = &parkedCall{id: id, call: c, decision: d, outcome: stored, requested: now, expiresAt: expires, jti: jti}
	}
	b.mu.Unlock()
	if full {
		b.log.Warn("parked-approval cap reached; refusing new require_approval call", "cap", maxParked)
		out.ResumeToken, out.ApprovalID, out.ExpiresAt = "", "", nil
		return b.finish(ctx, id, c, out, StatusFailed, "too many pending approvals; try again later", false)
	}
	stored := out
	stored.ResumeToken = ""
	b.remember(stored)
	if err := b.chainEvent(ctx, id, c, ActionToolCallPending, stored, d.Reason+" resume_jti:"+jti[:16]); err != nil {
		b.log.Error("audit chain append failed", "call", out.CallID, "err", err)
	}
	return out
}

// PendingApprovals lists parked calls oldest-first.
func (b *Broker) PendingApprovals() []PendingApproval {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]PendingApproval, 0, len(b.parked))
	for callID, p := range b.parked {
		out = append(out, PendingApproval{
			CallID: callID, Tool: p.call.Tool, Args: p.call.Args, Agent: p.id.AgentName, Owner: p.id.OnBehalfOf,
			RuleID: p.decision.RuleID, Reason: p.decision.Reason, Scope: p.decision.Scope, Approvers: p.decision.Approvers,
			RequestedAt: p.requested, ExpiresAt: p.expiresAt,
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RequestedAt.Before(out[j].RequestedAt) })
	return out
}

// approverPermitted applies separation of duties: an administrator may decide
// any group; anyone else must belong to one of the rule's groups.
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

// Decide approves or denies a parked call. On approve the call executes now,
// server-side, and its outcome is held for the agent's resume. The gates, in
// order: the call exists and is live; the decider is permitted; the decider is
// not the agent's owner (four-eyes, no administrator exception — the person
// accountable for an agent must never also be the one who waves it through);
// the agent still authenticates.
func (b *Broker) Decide(ctx context.Context, callID string, a Approver, approve bool, note string) (Outcome, error) {
	b.mu.Lock()
	p, ok := b.parked[callID]
	if ok && !time.Now().Before(p.expiresAt) {
		ok = false
	}
	if !ok {
		b.mu.Unlock()
		return Outcome{}, ErrNoSuchApproval
	}
	if !approverPermitted(a, p.decision.Approvers) {
		b.mu.Unlock()
		b.chainApproval(ctx, p, a.Name, ActionApprovalRefused, "reason:not-an-approver")
		return Outcome{}, ErrNotApprover
	}
	if strings.EqualFold(a.Name, p.id.OnBehalfOf) {
		b.mu.Unlock()
		b.chainApproval(ctx, p, a.Name, ActionApprovalRefused, "reason:four-eyes")
		return Outcome{}, ErrFourEyes
	}
	delete(b.parked, callID) // decided: one way or another it leaves the queue
	b.mu.Unlock()

	if b.revalidate != nil && !b.revalidate(ctx, p.id) {
		out := p.outcome
		out.Status, out.Reason = StatusFailed, "agent no longer valid at decision time"
		b.remember(out)
		b.chainApproval(ctx, p, a.Name, ActionApprovalRefused, "reason:agent-invalid")
		return out, ErrAgentInvalid
	}
	if !approve {
		out := p.outcome
		out.Status, out.Reason = StatusDenied, firstNonEmpty(note, "denied by approver")
		b.remember(out)
		b.chainApproval(ctx, p, a.Name, ActionApprovalDenied, "note:"+Field(note, 160))
		return out, nil
	}
	b.chainApproval(ctx, p, a.Name, ActionApprovalGranted, "note:"+Field(note, 160))
	// Execute with the approval in the context, through the same path an allow
	// takes: capability backstop, chain-before-execute, result cap.
	out := b.execute(WithApproved(ctx, a.Name), p.id, p.call, p.outcome)
	return out, nil
}

// Withdraw lets the REQUESTING agent cancel its own parked call. You may always
// cancel what you asked for; it needs no approver.
func (b *Broker) Withdraw(ctx context.Context, callID string, requester *agentid.Identity) (Outcome, bool) {
	b.mu.Lock()
	p, ok := b.parked[callID]
	if !ok || p.id.Subject() != requester.Subject() {
		b.mu.Unlock()
		return Outcome{}, false
	}
	delete(b.parked, callID)
	b.mu.Unlock()
	out := p.outcome
	out.Status, out.Reason = StatusFailed, "withdrawn by the requesting agent"
	b.remember(out)
	if err := b.chainEvent(ctx, p.id, p.call, ActionToolCallWithdrawn, out, ""); err != nil {
		b.log.Error("audit chain append failed", "call", callID, "err", err)
	}
	return out, true
}

// Resume spends a resume token and returns the call's outcome. While the call
// is still parked the token is NOT spent and the pending outcome is returned,
// so an agent may poll; once a human has decided, the first spend wins and the
// token is dead. Only the agent that parked the call can spend its token.
func (b *Broker) Resume(ctx context.Context, id *agentid.Identity, token string) (Outcome, bool) {
	if b.tokens == nil || token == "" {
		return Outcome{}, false
	}
	now := time.Now().UTC()
	jti := auth.TokenHash(token)
	callID, err := b.tokens.PeekResumeToken(ctx, jti, id.Subject(), now)
	if err != nil {
		return Outcome{}, false
	}
	b.mu.Lock()
	_, stillParked := b.parked[callID]
	b.mu.Unlock()
	out, ok := b.Lookup(callID)
	if !ok {
		return Outcome{}, false
	}
	if stillParked {
		return out, true
	}
	if _, err := b.tokens.ConsumeResumeToken(ctx, jti, id.Subject(), now); err != nil {
		return Outcome{}, false
	}
	b.mu.Lock()
	if o, ok := b.calls[callID]; ok && o.Result != nil && o.Status == StatusExecuted {
		// Delivered once: an executed result leaves the cache with the token.
		o.Result = nil
		b.calls[callID] = o
	}
	b.mu.Unlock()
	if err := b.chainEvent(ctx, id, Call{Tool: out.Tool, SessionID: out.SessionID}, ActionToolCallResumed, out, "resume_jti:"+jti[:16]); err != nil {
		b.log.Error("audit chain append failed", "call", callID, "err", err)
	}
	return out, true
}

// SweepExpiredParked drops parked calls past their window and returns their ids.
func (b *Broker) SweepExpiredParked(ctx context.Context, now time.Time) []string {
	b.mu.Lock()
	var expired []*parkedCall
	for callID, p := range b.parked {
		if !now.Before(p.expiresAt) {
			expired = append(expired, p)
			delete(b.parked, callID)
		}
	}
	b.mu.Unlock()
	ids := make([]string, 0, len(expired))
	for _, p := range expired {
		out := p.outcome
		out.Status, out.Reason = StatusFailed, "approval window expired"
		b.remember(out)
		b.chainApproval(ctx, p, "system", ActionApprovalExpired, "")
		ids = append(ids, out.CallID)
	}
	return ids
}

// chainApproval records a human decision (or its refusal) on the chain, under
// the agent as actor with the deciding human in the detail.
func (b *Broker) chainApproval(ctx context.Context, p *parkedCall, decider, action, extra string) {
	detail := fmt.Sprintf("call:%s tool:%s decider:%s", p.outcome.CallID, Field(p.call.Tool, 64), Field(decider, 64))
	if extra != "" {
		detail += " " + extra
	}
	if _, err := b.chain.Append(ctx, store.ChainEvent{Actor: p.id.AgentName, OnBehalfOf: p.id.OnBehalfOf, Action: action, Detail: detail, Scope: p.decision.Scope}); err != nil {
		b.log.Error("audit chain append failed", "call", p.outcome.CallID, "err", err)
	}
}

type approvedKey struct{}

// WithApproved marks a context as carrying a human approval for the call being
// executed; tools that gate on a target-level approval may read it.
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
