// Package broker is the one decision loop every transport shares. It takes a
// verified agent identity and a tool call, validates the arguments against the
// tool's declared schema, asks the policy engine for a decision, and on allow
// executes the tool server-side — which is where a credential is opened
// just-in-time — returning ONLY the result. Every outcome is written to the
// hash-chained audit trail, and a side-effecting execution is chained BEFORE it
// runs: if the chain cannot be written the call is refused.
package broker

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/policy"
	"github.com/morandeirachema/pamv2/internal/agents/redact"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// Status is a tool-call outcome. Callers key on this, never on an HTTP status.
type Status string

const (
	StatusExecuted        Status = "executed"
	StatusPendingApproval Status = "pending_approval"
	StatusDenied          Status = "denied"
	StatusFailed          Status = "failed"
)

// The audit action names of a call's lifecycle, spelled once and used by both
// trails so a SIEM classifier and the chain agree on the literal.
const (
	ActionToolCallRequested = store.ActionToolCallRequested
	ActionToolCallExecuted  = store.ActionToolCallExecuted
	ActionToolCallPending   = store.ActionToolCallPending
	ActionToolCallDenied    = store.ActionToolCallDenied
	ActionToolCallFailed    = store.ActionToolCallFailed
	ActionToolCallWithdrawn = store.ActionToolCallWithdrawn
	ActionToolCallResumed   = store.ActionToolCallResumed
	ActionToolCallStopped   = store.ActionToolCallStopped
	ActionResultRedacted    = store.ActionResultRedacted
)

// ActionFor maps a status to its audit action. An unknown status still yields
// a well-formed name rather than a lie.
func ActionFor(s Status) string {
	switch s {
	case StatusExecuted:
		return ActionToolCallExecuted
	case StatusPendingApproval:
		return ActionToolCallPending
	case StatusDenied:
		return ActionToolCallDenied
	case StatusFailed:
		return ActionToolCallFailed
	}
	return "broker.tool_call." + string(s)
}

// Args are a call's arguments as decoded from JSON.
type Args = map[string]any

// Result is a tool's output. Sensitive marks a result that carries a secret on
// purpose: it is never truncated and never handed to the recording hook
// (Phase 32), so session recording does not retain it. One shipped tool sets
// it: `delegate`, whose result is the bearer it minted (Phase 31).
type Result struct {
	Data      map[string]any
	Sensitive bool
}

// Tool is one brokered operation.
type Tool interface {
	Name() string
	Description() string
	// InputSchema declares each argument's type: "string", "int" or "bool", with
	// a trailing "?" marking it optional. This is a contract, not documentation:
	// ValidateArgs enforces it before policy sees the call, and tools/list renders
	// the JSON Schema from it. An undeclared argument is refused, not ignored.
	InputSchema() map[string]string
	Capability() auth.Capability
	Execute(ctx context.Context, p *auth.Principal, args Args) (Result, error)
}

// ArgChecker is an optional Tool extension: bounds on the arguments that the
// type schema cannot express, enforced by ProcessCall after ValidateArgs and
// before policy. A refusal is a `failed` outcome, never a verdict.
type ArgChecker interface {
	CheckArgs(args Args) error
}

// Registry holds tools by name.
type Registry struct {
	mu    sync.RWMutex
	tools map[string]Tool
}

// NewRegistry returns an empty registry.
func NewRegistry() *Registry { return &Registry{tools: map[string]Tool{}} }

// Register adds a tool; the last registration for a name wins. A reserved
// name (policy.ReservedTool, Phase 45) is not registered: the front door
// answers it before the registry is consulted, so a tool under it could be
// listed and never called.
func (r *Registry) Register(t Tool) {
	if policy.ReservedTool(t.Name()) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tools[t.Name()] = t
}

// Unregister removes a tool.
func (r *Registry) Unregister(name string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.tools, name)
}

// Get returns a tool by name.
func (r *Registry) Get(name string) (Tool, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	t, ok := r.tools[name]
	return t, ok
}

// List returns the tools sorted by name.
func (r *Registry) List() []Tool {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Tool, 0, len(r.tools))
	for _, t := range r.tools {
		out = append(out, t)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name() < out[j].Name() })
	return out
}

// Call is a tool-call request. SessionID and Client are DECLARED by the caller
// and unverified: they exist so an investigator can reassemble one agent run
// out of a trail of otherwise unrelated rows, and they never influence a
// decision. They are quoted and bounded before reaching the trail.
type Call struct {
	SessionID string
	Client    string
	Tool      string
	Args      Args
	// argsHash is the digest of arguments not at hand: a collection's row
	// names the call's own (gap G73), and has no summary to show.
	argsHash string
}

// Outcome is the terminal (or pending) result of a call.
type Outcome struct {
	CallID    string `json:"call_id"`
	Tool      string `json:"tool,omitempty"`
	SessionID string `json:"session_id,omitempty"`
	// Plan names the step of an approved plan the call ran as (Phase 58),
	// `<plan call>#<step>`; "" for every other call.
	Plan string `json:"plan,omitempty"`
	// argsHash is the digest of the call's arguments, kept with a parked
	// call's outcome so that the row of its collection names it (gap G73).
	argsHash string
	Status   Status         `json:"status"`
	Result   map[string]any `json:"result,omitempty"`
	// Redactions counts the values removed from Result before it was handed
	// out (Phase 21): the agent is told something was taken, never what.
	Redactions  int        `json:"redactions,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	RuleID      string     `json:"rule_id,omitempty"`
	Scope       string     `json:"scope,omitempty"`
	ApprovalID  string     `json:"approval_id,omitempty"`
	ResumeToken string     `json:"resume_token,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	// Next tells an agent what to do with a pending_approval outcome (Phase
	// 45): which tool collects it and which withdraws it. The front door sets
	// it on what it hands out; nothing stored or chained carries it.
	Next string `json:"next,omitempty"`
	// Agent is set only on the outcome a human decision returns (gap G36), so
	// the approver's trail can name whose call was decided; an agent's own
	// outcomes never carry it. User, set the same way, is the human behind the
	// session that parked the call (Phase 47), "" when there was none.
	Agent string `json:"agent,omitempty"`
	User  string `json:"user,omitempty"`
	// killed marks an outcome the kill switch produced (Phase 22): a call it
	// stopped (chained as ActionToolCallStopped, gap G41), or a collection or
	// withdrawal it refused (nothing spent or changed, nothing recorded).
	killed bool
	// stopped marks a call an operator's stop on what it needed refused at
	// execution (a disabled target, Phase 46), and stopReason is what the
	// record says of it. Reason stays what the agent is told, which is what
	// it would be told without the stop.
	stopped    bool
	stopReason string
	// external is what the external decision point said of the call (Phase
	// 68), as its chain rows carry it.
	external string
	// needsLogin is the target the call failed on because the session's user
	// has connected no login of their own there (NeedsLogin, gap G76).
	needsLogin string
}

const maxRemembered = 4096

// toolNameRE is the MCP tool-name shape. A name outside it can never be
// registered or named by a rule, so it is refused before any work (gap G32):
// the raw string would otherwise be cached, echoed and chained at whatever
// length the caller chose.
var toolNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Broker runs the shared policy loop.
type Broker struct {
	engine         atomic.Pointer[policy.Engine]
	registry       *Registry
	chain          *auditchain.Chain
	log            *slog.Logger
	maxArgBytes    int
	maxResultBytes int

	approvals     ApprovalStore
	args          store.CallArgsStore
	sealer        Sealer
	approvalTTL   time.Duration
	approvalGrace time.Duration
	execTimeout   time.Duration
	revalidate    func(ctx context.Context, id *agentid.Identity) bool
	// provenRequired reports the issuers whose users' calls only a human
	// with a proven binding there may decide (Phase 52).
	provenRequired func(issuer string) bool
	redactor       func() *redact.Set
	onRedacted     func(ctx context.Context, agent, tool, callID string, n int)
	// onExecuted receives every executed result as the agent received it, for
	// session recording (Phase 32); nil records nothing.
	onExecuted func(ctx context.Context, e Executed)
	// onUsed runs after every call that executed, sensitive or not, whatever
	// path ran it: directly, approved, or a plan's step (Phase 59: what each
	// agent uses).
	onUsed func(ctx context.Context, id *agentid.Identity, c Call, callID string)
	// killSwitch reports whether the cluster-wide stop is engaged (Phase 22);
	// nil means never.
	killSwitch func(ctx context.Context) (bool, string)
	// runStop reports whether a human stopped one run (Phase 57), and why.
	runStop func(ctx context.Context, run string) (bool, string)
	// plans keeps the plans of Phase 58; nil turns them off.
	plans PlanStore
	// across is the record and the state policy reads across calls (Phase
	// 64), and onPolicy hears what it did.
	across   AcrossStore
	onPolicy func(ctx context.Context, id *agentid.Identity, ev PolicyEvent)
	// pdp is the external decision point every call policy does not deny is
	// put to as well, and pdpArgs whether it is sent the arguments (Phase 68).
	pdp     DecisionPoint
	pdpArgs bool

	mu    sync.Mutex
	calls map[string]Outcome
	order []string
	jtis  map[string]string // call id -> resume-token hash, for the length of a decision
}

// New builds a Broker over a policy engine, a tool registry and the chain.
func New(engine *policy.Engine, reg *Registry, chain *auditchain.Chain) *Broker {
	b := &Broker{registry: reg, chain: chain, log: logging.Component("broker"), calls: map[string]Outcome{}}
	b.engine.Store(engine)
	return b
}

// SetEngine swaps the policy in force atomically (gap G27): calls already past
// Evaluate finish under the old rules; the next call sees the new ones.
func (b *Broker) SetEngine(e *policy.Engine) { b.engine.Store(e) }

// Engine returns the policy currently in force.
func (b *Broker) Engine() *policy.Engine { return b.engine.Load() }

// WithArgCap caps a call's serialized arguments (0 = none).
func (b *Broker) WithArgCap(n int) *Broker { b.maxArgBytes = n; return b }

// WithResultCap caps the result bytes returned to the agent (0 = none). The
// transcript, where one exists, keeps the full output.
func (b *Broker) WithResultCap(n int) *Broker { b.maxResultBytes = n; return b }

// WithExecTimeout caps one tool execution regardless of the requester's
// connection (default 10 minutes).
func (b *Broker) WithExecTimeout(d time.Duration) *Broker { b.execTimeout = d; return b }

// WithKillSwitch installs the cluster-wide stop (Phase 22): while get reports
// engaged, every call is denied before policy, no parked call is collected or
// withdrawn, and no decision is taken. The getter is consulted per call, so a
// switch thrown on another replica holds here on the next request.
func (b *Broker) WithKillSwitch(get func(ctx context.Context) (engaged bool, reason string)) *Broker {
	b.killSwitch = get
	return b
}

// WithRunStop installs the stop for one run (Phase 57): a call made in a
// run stop reports stopped is refused before anything else is done, chained
// as an operator's stop, and the run's decided outcomes collect nothing.
func (b *Broker) WithRunStop(get func(ctx context.Context, run string) (stopped bool, reason string)) *Broker {
	b.runStop = get
	return b
}

// RunStopReason prefixes every refusal a stopped run causes.
const RunStopReason = "run stopped"

// runStopped consults the stop for one run.
func (b *Broker) runStopped(ctx context.Context, run string) (bool, string) {
	if b.runStop == nil || run == "" {
		return false, ""
	}
	on, why := b.runStop(ctx, run)
	if !on {
		return false, ""
	}
	if why == "" {
		return true, RunStopReason
	}
	return true, RunStopReason + ": " + why
}

// KillSwitchReason prefixes every refusal the kill switch causes.
const KillSwitchReason = "kill switch engaged"

// engaged consults the kill switch and renders the refusal reason.
func (b *Broker) engaged(ctx context.Context) (bool, string) {
	if b.killSwitch == nil {
		return false, ""
	}
	on, why := b.killSwitch(ctx)
	if !on {
		return false, ""
	}
	if why == "" {
		return true, KillSwitchReason
	}
	return true, KillSwitchReason + ": " + why
}

// IsKillSwitchRefusal reports whether out is something the kill switch did (a
// stopped call, a refused collection or withdrawal) rather than an outcome the
// agent's request earned: an operator stop is never the agent's risk (gap G41).
func IsKillSwitchRefusal(out Outcome) bool { return out.killed }

// stopError is what Stopped returns.
type stopError struct {
	err error
	why string
}

func (e *stopError) Error() string { return e.err.Error() }
func (e *stopError) Unwrap() error { return e.err }

// Stopped wraps the error a tool answers when an operator's stop on what the
// call needs, and not the call, is why it did not run (a disabled target,
// Phase 46). The agent is told err, word for word what it would be told
// without the stop. The record is told the truth: the call is chained as
// `broker.tool_call.stopped` with why as its reason, so a reviewer reads what
// happened and the refusal is not counted among the agent's failures.
func Stopped(err error, why string) error { return &stopError{err: err, why: why} }

// loginError is what NeedsLogin returns.
type loginError struct {
	err    error
	target string
}

func (e *loginError) Error() string { return e.err.Error() }
func (e *loginError) Unwrap() error { return e.err }

// NeedsLogin wraps the error a tool answers when the call did not run
// because the human it was made for has connected no login of their own on
// target (Phase 48). The agent is told err, as always. What the wrapper adds
// is that PAMvMCP itself says so (LoginNeeded), in a way no text a server
// sends back can imitate (gap G76).
func NeedsLogin(err error, target string) error { return &loginError{err: err, target: target} }

// LoginNeeded names the target an outcome failed on for want of the session
// user's own login, by PAMvMCP's own finding; "" for every other outcome,
// whatever its reason reads like.
func LoginNeeded(out Outcome) string { return out.needsLogin }

// IsOperatorStop reports whether an operator's stop, the kill switch or a
// disabled target, produced the outcome rather than the agent's request: such
// an outcome is never the agent's risk signal (gap G41, Phase 46).
func IsOperatorStop(out Outcome) bool { return out.killed || out.stopped }

// RecordReason is the reason the record gives for an outcome: what the agent
// was told, except for a call a disabled target stopped, where the record
// says so and the agent is told what an agent without the target is told.
func RecordReason(out Outcome) string {
	if out.stopped && out.stopReason != "" {
		return out.stopReason
	}
	return out.Reason
}

// ActionOf names the record of an outcome: a call the kill switch stopped is
// `broker.tool_call.stopped` though the agent is told `denied` (gap G41), and
// so is a call a disabled target stopped though the agent is told `failed`
// (Phase 46); everything else is ActionFor its status.
func ActionOf(out Outcome) string {
	if (out.killed && out.Status == StatusDenied) || (out.stopped && out.Status == StatusFailed) {
		return ActionToolCallStopped
	}
	return ActionFor(out.Status)
}

func (b *Broker) execCeiling() time.Duration {
	if b.execTimeout <= 0 {
		return 10 * time.Minute
	}
	return b.execTimeout
}

// settleTimeout bounds the record-keeping that follows a point of no return.
const settleTimeout = 30 * time.Second

// SettleTimeout is how long a Settled context lasts: what a caller that holds
// a lease across such record-keeping has to allow for (gap G56).
const SettleTimeout = settleTimeout

// Settled returns the context for what must be recorded once something that
// cannot be undone has happened: a side effect was requested, a parked call
// was claimed, a resume token was spent. It keeps ctx's values and drops its
// cancellation, because the requester (an agent, an approver) must not decide
// which rows get written by hanging up: net/http cancels a request's context
// when its client goes away, and a store refuses a call whose context is done
// (gap G50, completing G17). It is bounded, so a store that hangs cannot hold
// the goroutine for ever.
func Settled(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), settleTimeout)
}

// WithArgsStore persists every call's full arguments by digest (gap G1). Without
// it the chain still carries args_sha256, but nothing resolves the digest.
func (b *Broker) WithArgsStore(st store.CallArgsStore) *Broker { b.args = st; return b }

// WithRedactor installs the getter for the redaction set applied to every
// result (Phase 21). A getter, so a reloaded file is seen on the next call.
// Without one the built-in patterns apply; there is no way to scrub nothing.
func (b *Broker) WithRedactor(get func() *redact.Set) *Broker { b.redactor = get; return b }

// WithOnRedacted sets the hook run after a result lost n > 0 values, so the
// api layer can put the event in the primary trail and alert on it.
func (b *Broker) WithOnRedacted(fn func(ctx context.Context, agent, tool, callID string, n int)) *Broker {
	b.onRedacted = fn
	return b
}

// Executed is what the recording hook receives for an executed call (Phase
// 32): the result exactly as the agent received it — after redaction and the
// result cap — as the very bytes the executed chain row's result_sha256 and
// result_bytes describe, so a retained copy can be checked against the chain.
type Executed struct {
	CallID    string
	SessionID string
	Agent     string
	Tool      string
	Result    []byte // canonical JSON of the result
	SHA256    string // hex SHA-256 of Result, as on the chain row
}

// WithOnExecuted sets the hook run after every executed call whose result is
// not Sensitive, on direct execution and on execution at decision time alike.
// It runs after the chain row is written and cannot change the outcome: the
// call has already happened.
func (b *Broker) WithOnExecuted(fn func(ctx context.Context, e Executed)) *Broker {
	b.onExecuted = fn
	return b
}

// WithOnUsed sets the hook run after every executed call (Phase 59).
func (b *Broker) WithOnUsed(fn func(ctx context.Context, id *agentid.Identity, c Call, callID string)) *Broker {
	b.onUsed = fn
	return b
}

func (b *Broker) redactSet() *redact.Set {
	if b.redactor != nil {
		if s := b.redactor(); s != nil {
			return s
		}
	}
	return redact.Builtin()
}

// RedactSet is the redaction set in force, for text that leaves PAMvMCP by
// another door than a tool result (a parked call's arguments on an approval
// card, Phase 38).
func (b *Broker) RedactSet() *redact.Set { return b.redactSet() }

// Registry exposes the tool registry so the api layer can register tools.
func (b *Broker) Registry() *Registry { return b.registry }

// Chain exposes the audit chain for verification endpoints.
func (b *Broker) Chain() *auditchain.Chain { return b.chain }

// ToolsFor lists the tools policy could ever allow this identity: what a
// listing should return. The full registry would tell every agent which tools
// exist even when no rule would ever let it near them — a map of the surface,
// handed out for free. It narrows a LISTING, never a call.
func (b *Broker) ToolsFor(id *agentid.Identity) []Tool {
	all := b.registry.List()
	caller := callerOf(id)
	out := make([]Tool, 0, len(all))
	for _, t := range all {
		if id.MayUse(t.Name()) && b.Engine().MayEverAllow(caller, t.Name()) {
			out = append(out, t)
		}
	}
	return out
}

// ProcessCall runs the loop and returns the outcome.
func (b *Broker) ProcessCall(ctx context.Context, id *agentid.Identity, c Call) Outcome {
	out := Outcome{CallID: newCallID(), SessionID: c.SessionID, Tool: c.Tool}

	if !toolNameRE.MatchString(c.Tool) {
		out.Tool = clipRunes(c.Tool, 64)
		return b.finish(ctx, id, c, out, StatusFailed, "tool name must match ^[A-Za-z0-9_-]{1,64}$", false)
	}
	// The kill switch (Phase 22) is the first gate after the name's shape: a
	// stop thrown on any replica refuses here, before arguments are stored or
	// policy consulted, and the refusal is chained (as `stopped`, gap G41) so
	// the record shows every call that hit it.
	if on, why := b.engaged(ctx); on {
		out.killed = true
		return b.finish(ctx, id, c, out, StatusDenied, why, false)
	}
	// A run a human stopped (Phase 57) refuses the same way, and as early:
	// the agent may go on in another run, never in this one.
	if on, why := b.runStopped(ctx, c.SessionID); on {
		out.killed = true
		return b.finish(ctx, id, c, out, StatusDenied, why, false)
	}
	// Oversized arguments are refused before any work: the cap bounds what one
	// call can make PAMvMCP store.
	canon, argsHash := canonicalArgs(c.Args)
	if b.maxArgBytes > 0 && len(canon) > b.maxArgBytes {
		return b.finish(ctx, id, c, out, StatusFailed, fmt.Sprintf("arguments exceed %d-byte limit", b.maxArgBytes), false)
	}
	// The FULL arguments are persisted, keyed by their digest, before any other
	// gate (gaps G1 and G52): the chain detail bounds each value for
	// readability, and the digest it carries must point at something a reviewer
	// can fetch, most of all for a call that was refused: a tool outside a
	// delegated subset, an undeclared or mistyped argument, a request shape a
	// tool would not take. Three rows carry a digest with nothing stored behind
	// it, each by design: a malformed tool name and a kill-switch stop, refused
	// above before any work, and arguments over the cap, which are too large to
	// keep. Unstorable arguments refuse the call for the same reason an
	// unavailable chain does: nothing runs that cannot be reconstructed afterwards.
	if b.args != nil {
		if err := b.args.PutCallArgs(ctx, argsHash, canon); err != nil {
			b.log.Error("storing call arguments failed; refusing tool call", "call", out.CallID, "err", err)
			out.Status, out.Reason = StatusFailed, "audit log unavailable; call refused"
			b.remember(out)
			return out
		}
	}
	// A delegated identity names only the tools it was handed (Phase 31). The
	// refusal is a verdict: the child asked for authority it does not hold.
	if !id.MayUse(c.Tool) {
		return b.finish(ctx, id, c, out, StatusDenied, ReasonNotDelegated, false)
	}
	// Schema validation runs BEFORE policy so a rule is evaluated against the
	// same typed values the tool will act on. Only for a known tool: an unknown
	// tool must keep falling through to the policy decision so that it stays a
	// DENIAL rather than becoming a validation failure.
	if tool, known := b.registry.Get(c.Tool); known {
		if err := ValidateArgs(tool, c.Args); err != nil {
			return b.finish(ctx, id, c, out, StatusFailed, err.Error(), false)
		}
		// A tool may bound its arguments beyond their type (a window of
		// minutes, a justification's length): refused here, before policy,
		// so a human is never asked to approve a call that cannot run.
		if ck, ok := tool.(ArgChecker); ok {
			if err := ck.CheckArgs(c.Args); err != nil {
				return b.finish(ctx, id, c, out, StatusFailed, err.Error(), false)
			}
		}
	}

	// What an external decision point says of the call is recorded under it
	// (Phase 68).
	ctx = withJudgedCall(ctx, out.CallID)
	// A plan is judged step by step and parked as one approval (Phase 58).
	if c.Tool == PlanTool && b.plans != nil {
		return b.processPlan(ctx, id, c, out)
	}
	// The engine is asked with what the broker knows beyond the call (Phase
	// 64): the record of earlier calls and whether the run is tainted. State
	// that cannot be read refuses the call.
	d, err := b.decide(ctx, id, c.SessionID, c.Tool, c.Args)
	if err != nil {
		b.log.Error("the call could not be judged; refusing tool call", "call", out.CallID, "err", err)
		return b.unjudged(ctx, id, c, out, err, "")
	}
	out.RuleID, out.Scope, out.Reason, out.external = d.RuleID, d.Scope, d.Reason, d.External
	// A monitor rule that matched is on record whatever the verdict.
	b.reportMonitored(ctx, id, c, out.CallID, d)
	switch d.Effect {
	case policy.EffectDeny:
		return b.finish(ctx, id, c, out, StatusDenied, d.Reason, false)
	case policy.EffectRequireApproval:
		// A step of an approved plan runs as that plan's approver decided it,
		// once; anything else waits for a human as always.
		if approver, step := b.spendPlanStep(ctx, id, c, d, argsHash, out.CallID); approver != "" {
			out.Plan = step
			return b.execute(WithApproved(ctx, approver), id, c, out)
		}
		return b.park(ctx, id, c, d, out)
	case policy.EffectAllow:
		// The rule's budget is spent before the call it lets through: counted
		// and bounded in one step, on every replica.
		refusal, err := b.spendBudget(ctx, id, c, out.CallID, d)
		if err != nil {
			b.log.Error("budget unreadable; refusing tool call", "call", out.CallID, "rule", d.RuleID, "err", err)
			return b.unjudged(ctx, id, c, out, err, "")
		}
		if refusal != "" {
			return b.finish(ctx, id, c, out, StatusDenied, refusal, false)
		}
		return b.execute(ctx, id, c, out)
	}
	return b.finish(ctx, id, c, out, StatusFailed, "policy returned no effect", false)
}

// execute runs an allowed call: capability backstop, chain, run, chain.
func (b *Broker) execute(ctx context.Context, id *agentid.Identity, c Call, out Outcome) Outcome {
	tool, ok := b.registry.Get(c.Tool)
	if !ok {
		return b.finish(ctx, id, c, out, StatusFailed, "unknown tool: "+c.Tool, false)
	}
	// The principal must hold the tool's capability, so authorization never
	// rests on the policy YAML alone.
	if !id.Principal().Can(tool.Capability()) {
		return b.finish(ctx, id, c, out, StatusDenied, "principal lacks the capability for this tool", false)
	}
	// A tool whose output nobody vouches for taints its run before it runs
	// (Phase 64): a taint that cannot be written is a call that is not made.
	if err := b.taint(ctx, id, c, out.CallID); err != nil {
		b.log.Error("run taint not recorded; refusing tool call", "call", out.CallID, "err", err)
		return b.unjudged(ctx, id, c, out, err, "")
	}
	// Intent goes to the tamper-evident chain BEFORE a side-effecting action, so
	// an executed action can never be missing from the authoritative log. If the
	// chain is unavailable, refuse rather than execute unauditably.
	if err := b.chainEvent(ctx, id, c, ActionToolCallRequested, out, ""); err != nil {
		b.log.Error("audit chain unavailable; refusing tool call", "call", out.CallID, "err", err)
		out.Status, out.Reason = StatusFailed, "audit log unavailable; call refused"
		b.remember(out)
		return out
	}
	// The call is committed. From here nothing rides the requester's connection
	// (gaps G17 and G50): once the chain says "requested", what is recorded must
	// be what the target did, and it must be recorded, whether or not the agent
	// or the approver is still there. The execution runs under its own ceiling
	// (the tools' own timeouts bound it, this is the belt); the rows that
	// follow it run under Settled.
	// base carries the caller, so what is written after the tool returns (a
	// redaction row, a recording) knows whose call it was and for which human
	// (Phase 47), on the approver's request as on the agent's.
	base := withCaller(withRule(context.WithoutCancel(ctx), out.RuleID), id, out.CallID)
	ectx, cancel := context.WithTimeout(base, b.execCeiling())
	defer cancel()
	// Whatever the vault opens during the call, and whatever the tool adds
	// (MarkOpened), is scrubbed from what comes back, together with anything
	// shaped like a secret (Phase 21). The holder is
	// emptied as soon as the tool returns, so the plaintext outlives the
	// execution by nothing; an error message gets the exact scrub too.
	octx, opened := vault.WithOpened(ectx)
	res, err := tool.Execute(octx, id.Principal(), c.Args)
	exact := opened.Take()
	rctx, done := Settled(base)
	defer done()
	if err != nil {
		msg, _ := redact.Exact(err.Error(), exact)
		// A stop an operator put on what the call needed (Phase 46): the agent
		// is told msg, the record says why.
		var stop *stopError
		if errors.As(err, &stop) {
			out.stopped, out.stopReason = true, stop.why
		}
		// A missing login PAMvMCP found itself (gap G76).
		var need *loginError
		if errors.As(err, &need) {
			out.needsLogin = need.target
		}
		return b.finish(rctx, id, c, out, StatusFailed, msg, false)
	}
	if res.Data != nil {
		v, n := b.redactSet().ScrubValue(res.Data, exact)
		res.Data, _ = v.(map[string]any)
		out.Redactions = n
	}
	if out.Redactions > 0 && b.onRedacted != nil {
		b.onRedacted(rctx, id.AgentName, c.Tool, out.CallID, out.Redactions)
	}
	res, cut := capResult(res, b.maxResultBytes)
	if cut {
		b.log.Info("result truncated for the agent", "call", out.CallID, "tool", c.Tool, "cap", b.maxResultBytes)
	}
	out.Result = res.Data
	return b.finish(rctx, id, c, out, StatusExecuted, "", res.Sensitive)
}

// finish records a terminal outcome in the cache and the chain.
func (b *Broker) finish(ctx context.Context, id *agentid.Identity, c Call, out Outcome, st Status, reason string, sensitive bool) Outcome {
	out.Status = st
	if reason != "" {
		out.Reason = reason
	}
	// The outcome cache holds status, never results (gap G8): nothing reads a
	// cached result, and a cache is one more place a secret-bearing or oversized
	// output would rest.
	stored := out
	stored.Result = nil
	if err := b.chainEvent(ctx, id, c, ActionOf(out), out, RecordReason(out)); err != nil {
		b.log.Error("audit chain append failed", "call", out.CallID, "err", err)
		// An executed call already has its fail-closed `requested` row and a
		// result that is true; nothing changes. A verdict that was never written
		// must not be handed out as if it had been: the agent is told the record
		// is unavailable rather than "denied" or a reason nobody can later verify.
		if st != StatusExecuted {
			out.Status, out.Reason, out.Result = StatusFailed, "audit log unavailable; verdict not recorded", nil
			stored = out
		}
	}
	// Session recording (Phase 32) sees what the agent sees, in the bytes the
	// chain digested; a result a tool marked Sensitive is never retained.
	if st == StatusExecuted && out.Result != nil && !sensitive && b.onExecuted != nil {
		raw, sum := resultBytes(out.Result)
		b.onExecuted(ctx, Executed{CallID: out.CallID, SessionID: c.SessionID, Agent: id.AgentName, Tool: c.Tool, Result: raw, SHA256: sum})
	}
	if st == StatusExecuted && b.onUsed != nil {
		b.onUsed(ctx, id, c, out.CallID)
	}
	b.remember(stored)
	return out
}

// Lookup returns a remembered outcome.
func (b *Broker) Lookup(callID string) (Outcome, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	o, ok := b.calls[callID]
	return o, ok
}

func (b *Broker) remember(out Outcome) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, exists := b.calls[out.CallID]; !exists {
		b.order = append(b.order, out.CallID)
	}
	b.calls[out.CallID] = out
	for len(b.order) > maxRemembered {
		delete(b.calls, b.order[0])
		b.order = b.order[1:]
	}
}

// callerOf projects the verified identity onto the policy engine's view of it.
// Nothing here comes from the call's arguments.
func callerOf(id *agentid.Identity) policy.Caller {
	if id == nil {
		return policy.Caller{}
	}
	return policy.Caller{Agent: id.AgentName, OnBehalfOf: id.OnBehalfOf, Kind: id.Kind, AgentKind: id.AgentKind, Environment: id.Environment,
		Delegator: id.Delegator, Chain: id.ActorChain, User: id.User, UserIssuer: id.UserIssuer, Purpose: id.Purpose, Proven: id.Proven, Proof: id.Proof()}
}

// ReasonNotDelegated is the denial a delegated identity gets for a tool
// outside its delegated subset (Phase 31).
const ReasonNotDelegated = "tool not delegated to this agent"

// canonicalArgs renders arguments as canonical JSON (json.Marshal sorts map keys
// at every depth) and returns it with its SHA-256 hex. A nil map is "{}".
func canonicalArgs(args Args) (json.RawMessage, string) {
	if args == nil {
		args = Args{}
	}
	raw, _ := json.Marshal(args)
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

// chainEvent writes one lifecycle event to the hash chain. Every row carries
// args_sha256 (the full digest of the canonical arguments, resolvable through
// CallArgsStore) beside the bounded args prefix, and an executed row carries the
// full result digest; an execution a human approved names the approver.
func (b *Broker) chainEvent(ctx context.Context, id *agentid.Identity, c Call, action string, out Outcome, reason string) error {
	_, argsHash := canonicalArgs(c.Args)
	summary := " args:" + argsSummary(c.Args)
	if c.Args == nil && c.argsHash != "" {
		// A row about a call whose arguments are not at hand (a collection):
		// the call's digest, which its other rows carry, and no summary.
		argsHash, summary = c.argsHash, ""
	}
	detail := fmt.Sprintf("call:%s tool:%s args_sha256:%s%s", out.CallID, Field(c.Tool, 64), argsHash, summary)
	if out.RuleID != "" {
		detail += " rule:" + Field(out.RuleID, 64)
	}
	if out.external != "" {
		// What the external decision point said of the call (Phase 68),
		// server-built: `pdp:permit` or `pdp:deny`, and the question's id.
		detail += " " + out.external
	}
	if approver := ApprovedBy(ctx); approver != "" && action == ActionToolCallRequested {
		detail += " approver:" + Field(approver, 64)
	}
	if out.Plan != "" {
		detail += " plan:" + Field(out.Plan, 64) // Phase 58: the step of an approved plan
	}
	if reason != "" {
		detail += " reason:" + Field(reason, 200)
	}
	if out.Result != nil && action == ActionToolCallExecuted {
		raw, sum := resultBytes(out.Result)
		detail += fmt.Sprintf(" result_sha256:%s result_bytes:%d", sum, len(raw))
	}
	if action == ActionToolCallExecuted {
		// Always present on an executed row, zero included, so a reviewer can
		// tell "nothing was removed" from "nobody counted".
		detail += fmt.Sprintf(" redactions:%d", out.Redactions)
	}
	if chain := id.Chain(); chain != "" {
		// Server-built from validated agent names (no space, no colon), so
		// the chain is written bare and HMAC-covered with the rest (Phase 31).
		detail += " actor_chain:" + chain
	}
	detail += userField(id)
	if c.SessionID != "" {
		detail += " session:" + Field(c.SessionID, 64)
	}
	if c.Client != "" {
		detail += " client:" + Field(c.Client, 64)
	}
	_, err := b.chain.Append(ctx, store.ChainEvent{Actor: id.AgentName, OnBehalfOf: id.OnBehalfOf, Action: action, Detail: detail, Scope: out.Scope, SessionID: c.SessionID, Client: c.Client})
	return err
}

// MaxUserRunes bounds the `user:` of a row. A verified user is at most 255
// bytes (jwtid.MaxUserLen), so nothing a token carried is ever cut here: the
// row holds the whole name, which is what policy matched and what a replay
// reads back.
const MaxUserRunes = 255

// MaxActorsRunes bounds the `actors:` of a row. A verified token's earlier
// actors render to at most 1024 bytes (jwtid.MaxActorsBytes), so the list is
// never cut here: a row holds it whole, as JSON a reader can parse back.
const MaxActorsRunes = 1024

// userField is the ` user:"…"` every row of a call made for a human carries
// (Phase 47), or "" for an agent acting on its own. The value came from a
// verified token, and is still quoted and bounded like any other string that
// reaches the record.
//
// Since Phase 62 it is followed by ` actors:"…"` when the token said the
// authority passed through other actors before the agent: the list as JSON,
// most recent first, quoted like every other value. Written here and nowhere
// else, so every row that names the user names them too.
func userField(id *agentid.Identity) string {
	if id == nil {
		return ""
	}
	out := ""
	if id.User != "" {
		out = " user:" + Field(id.User, MaxUserRunes)
	}
	if id.Actors != "" {
		out += " actors:" + Field(id.Actors, MaxActorsRunes)
	}
	// A call made with a proof of possession says so (Phase 65): the record
	// tells a credential that was held from one that was only presented, and
	// a replay judges the call as proven.
	if proof := id.Proof(); proof != "" {
		out += " proof:" + proof // dpop, or mtls (PAMv2's Phase 19)
	}
	return out
}

// UserField is userField for the api layer's trail rows.
func UserField(id *agentid.Identity) string { return userField(id) }

// resultBytes renders a result as the bytes the executed chain row digests and
// a retained recording stores (Phase 32). json.Marshal sorts map keys at every
// depth, so one result is always the same bytes and the same digest.
func resultBytes(res map[string]any) ([]byte, string) {
	raw, _ := json.Marshal(res)
	sum := sha256.Sum256(raw)
	return raw, hex.EncodeToString(sum[:])
}

// Field renders an untrusted value for a `key:value` audit detail: quoted,
// with quotes, backslashes and control characters escaped, truncated to max
// runes. Without this a value containing a space and a colon could forge a
// field in the record.
func Field(s string, max int) string {
	s = strings.ToValidUTF8(s, "�")
	if r := []rune(s); len(r) > max {
		s = string(r[:max]) + "…"
	}
	q, _ := json.Marshal(s)
	return string(q)
}

// maxSummaryPairs bounds how many arguments a chain row's `args:` summarises.
// Each key and value was always bounded; their number was not, so the row of a
// call refused for oversized arguments grew with the arguments it refused, up
// to the request body (gap G51). The first pairs in key order are shown and
// the rest counted; args_sha256 beside it is the digest of all of them.
const maxSummaryPairs = 32

// argsSummary renders the arguments as sorted, bounded key=value pairs, at
// most maxSummaryPairs of them, then `…+N` for the N it left out.
func argsSummary(args Args) string {
	if len(args) == 0 {
		return "{}"
	}
	keys := make([]string, 0, len(args))
	for k := range args {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, 0, min(len(keys), maxSummaryPairs+1))
	for i, k := range keys {
		if i == maxSummaryPairs {
			parts = append(parts, fmt.Sprintf("…+%d", len(keys)-i))
			break
		}
		v, _ := json.Marshal(args[k])
		parts = append(parts, Field(k, 32)+"="+Field(string(v), 160))
	}
	return "{" + strings.Join(parts, ",") + "}"
}

// capResult bounds a result's serialized size. Truncation, not refusal: by the
// time a result exists the action has already run, so failing the call would
// hide the output while keeping the side effect. A Sensitive result is never
// truncated — half a secret is not a smaller secret, it is a broken one.
//
// Strings are shortened first. If the result is still over the cap — rows,
// content arrays, nested objects — the non-scalar fields are DROPPED rather
// than returned oversized (gap G8), their names listed under `dropped` so the
// agent knows what it did not get; scalars (counts, flags, names) stay.
func capResult(res Result, max int) (Result, bool) {
	if max <= 0 || res.Sensitive || res.Data == nil {
		return res, false
	}
	raw, _ := json.Marshal(res.Data)
	if len(raw) <= max {
		return res, false
	}
	data := make(map[string]any, len(res.Data)+2)
	for k, v := range res.Data {
		data[k] = v
	}
	for len(raw) > max {
		var bigKey string
		bigLen := -1
		for k, v := range data {
			if s, ok := v.(string); ok && len(s) > bigLen {
				bigKey, bigLen = k, len(s)
			}
		}
		if bigLen <= 0 {
			break
		}
		over := len(raw) - max
		s := data[bigKey].(string)
		cut := len(s) - over
		if cut < 0 {
			cut = 0
		}
		data[bigKey] = s[:cut]
		raw, _ = json.Marshal(data)
	}
	if len(raw) > max {
		var dropped []string
		for k, v := range data {
			switch v.(type) {
			case []any, [][]any, map[string]any, []map[string]any:
				dropped = append(dropped, k)
			}
		}
		sort.Strings(dropped)
		for _, k := range dropped {
			delete(data, k)
		}
		data["dropped"] = dropped
	}
	data["truncated"] = true
	return Result{Data: data}, true
}

func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

func newCallID() string {
	b := make([]byte, 12)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}
