package api

import (
	"context"
	"fmt"
	"sort"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/policy"
)

// Phase 45 — approvals from a standard MCP client. A parked call is collected
// with broker/resume and cancelled with broker/withdraw, two JSON-RPC methods
// of PAMvMCP's own. A standard client (Claude Code, Claude Desktop, an IDE
// agent) hands its model the tools a server lists and cannot send another
// method, so from one a require_approval call was approved, ran, and its
// result could never be fetched. collect_result and withdraw_call are the
// same two operations as tools.
//
// They are answered here, by the dispatcher, and never enter the broker's
// loop. Their one argument is the resume token, a bearer: ProcessCall would
// write it to the chain's `args:` summary and to the argument store, where it
// would outlive the call it opens. And collecting or withdrawing what you
// parked needs no rule, as it never did through the methods: the token is
// bound to the subject that parked the call, and that binding is the whole
// authorization. So no policy is consulted, nothing is counted against the
// agent's rate or budget beyond what the collection itself always counted,
// and the rows written are the ones the methods write (`resumed`,
// `withdrawn`), through the same Broker.Resume and Broker.WithdrawByToken.
// The kill switch holds them as it holds the methods, inside those two calls,
// without spending the token.

// parkedTokenArg is the one argument both tools take.
const parkedTokenArg = "resume_token"

// pendingNext is the Next of every pending_approval outcome the front door
// hands out: it names the tools, because a model reads the result it was
// given and not this server's documentation.
const pendingNext = "a human approver has to decide: call " + policy.ToolCollectResult + " with the resume_token to fetch the outcome (it answers pending_approval until then); " +
	policy.ToolWithdrawCall + " with it cancels the call"

// parkedTools are the two tools as tools/list shows them, to every agent.
var parkedTools = []struct{ name, description string }{
	{policy.ToolCollectResult, "Fetch the outcome of a call of yours that answered pending_approval, with the resume_token it returned. " +
		"Until a human has decided it answers pending_approval again and the token stays valid, so call it again later. " +
		"Once decided it answers the call's own outcome (executed with its result, denied or failed) exactly once: the token is then spent."},
	{policy.ToolWithdrawCall, "Cancel a call of yours that is still awaiting approval, with the resume_token it returned. " +
		"Nothing runs and nobody can approve it any more; " + policy.ToolCollectResult + " then answers failed, withdrawn. " +
		"The resume_token of an approved " + broker.PlanTool + " ends that plan instead: no step of it not yet run will run."},
}

func parkedToolSchema() map[string]any {
	return map[string]any{
		"type":                 "object",
		"properties":           map[string]any{parkedTokenArg: map[string]any{"type": "string", "description": "the resume_token of the pending_approval outcome"}},
		"required":             []string{parkedTokenArg},
		"additionalProperties": false,
	}
}

// listedTools is tools/list: the tools policy could ever allow this identity,
// and the two over a parked call, which every agent has (a delegated one too:
// it collects what it parked, whatever subset it was handed). Sorted by name,
// as the registry's listing is.
//
// The tools of a disabled upstream leave the listing (Phase 46). The registry
// keeps them, so a call still reaches Execute and is refused there as the
// stop it is; the state is read from the store here, so the listing is right
// on every replica at its next request. The read is skipped when the caller
// could be listed no upstream tool, and a store that cannot answer fails the
// listing rather than offer what may be stopped.
func (s *Server) listedTools(ctx context.Context, id *agentid.Identity) ([]map[string]any, error) {
	tools := s.opts.Broker.ToolsFor(id)
	var disabled map[int64]bool
	for _, t := range tools {
		if _, ok := t.(*upstreamTool); ok {
			var err error
			if disabled, err = s.disabledTargets(ctx); err != nil {
				return nil, err
			}
			break
		}
	}
	out := make([]map[string]any, 0, len(tools)+len(parkedTools))
	for _, t := range tools {
		if up, ok := t.(*upstreamTool); ok && disabled[up.target.ID] {
			continue
		}
		out = append(out, map[string]any{"name": t.Name(), "description": t.Description(), "inputSchema": broker.JSONSchema(t)})
	}
	for _, t := range parkedTools {
		out = append(out, map[string]any{"name": t.name, "description": t.description, "inputSchema": parkedToolSchema()})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i]["name"].(string) < out[j]["name"].(string) })
	return out, nil
}

// answerParked answers a tools/call for one of the two reserved names. A
// refusal is a tool result with isError, not a JSON-RPC error: a standard
// client shows its model the former. Nothing here echoes the token.
func (s *Server) answerParked(ctx context.Context, id *agentid.Identity, name string, args map[string]any) map[string]any {
	token, err := parkedToken(name, args)
	if err != nil {
		return parkedRefusal(name, err.Error())
	}
	if name == policy.ToolWithdrawCall {
		out, ok := s.withdrawParked(ctx, id, token)
		if !ok {
			return parkedRefusal(name, "no parked call or open plan of yours matches that resume_token: it was decided, withdrawn, ended or expired, or it is not yours ("+
				policy.ToolCollectResult+" fetches the outcome of a decided call)")
		}
		res := toolResult(out)
		// The outcome is the withdrawn call's, and that call failed; the tool did
		// what it was asked. Only a kill-switch refusal, which changed nothing,
		// is an error of this call.
		res["isError"] = broker.IsKillSwitchRefusal(out)
		return res
	}
	out, ok := s.collectParked(ctx, id, token)
	if !ok {
		return parkedRefusal(name, "invalid, expired or already-used resume_token")
	}
	// The outcome is the parked call's own, so isError is what tools/call
	// would have said of it: true for denied and failed.
	return toolResult(out)
}

// parkedToken reads the one declared argument the way ValidateArgs would for
// a registered tool: nothing undeclared, the token present, a non-empty
// string. An argument's name is echoed bounded; a value never is.
func parkedToken(tool string, args map[string]any) (string, error) {
	names := make([]string, 0, len(args))
	for n := range args {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		if n != parkedTokenArg {
			return "", fmt.Errorf("argument %s is not declared by tool %s (it takes %s)", broker.Field(n, 32), tool, parkedTokenArg)
		}
	}
	v, ok := args[parkedTokenArg]
	if !ok {
		return "", fmt.Errorf("argument %q is required by tool %s", parkedTokenArg, tool)
	}
	token, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("argument %q must be a string", parkedTokenArg)
	}
	if token == "" {
		return "", fmt.Errorf("argument %q must not be empty", parkedTokenArg)
	}
	return token, nil
}

// parkedRefusal is a refusal of one of the two tools: no call was touched, so
// the outcome names the tool and carries no call id.
func parkedRefusal(tool, reason string) map[string]any {
	return toolResult(broker.Outcome{Tool: tool, Status: broker.StatusFailed, Reason: reason})
}

// collectParked spends a resume token for broker/resume and collect_result
// alike, and records the delivery in the primary trail. A call still pending
// and a kill-switch refusal delivered nothing, so they record nothing.
func (s *Server) collectParked(ctx context.Context, id *agentid.Identity, token string) (broker.Outcome, bool) {
	out, ok := s.opts.Broker.Resume(ctx, id, token)
	if !ok {
		return out, false
	}
	if out.Status != broker.StatusPendingApproval && !broker.IsKillSwitchRefusal(out) {
		s.audit(ctx, id.AgentName, broker.ActionToolCallResumed, callDetail(id, broker.Call{Tool: out.Tool, SessionID: out.SessionID}, out)+" via:mcp")
	}
	return out, true
}

// withdrawParked cancels the caller's own parked call by its resume token for
// broker/withdraw and withdraw_call alike (gap G23). You may always cancel
// what you asked for; it needs no approver. A refusal by the kill switch
// changed nothing (Phase 22): the call stays parked, so there is no
// withdrawal to record.
func (s *Server) withdrawParked(ctx context.Context, id *agentid.Identity, token string) (broker.Outcome, bool) {
	out, ok := s.opts.Broker.WithdrawByToken(ctx, id, token)
	if !ok {
		// An approved plan's token ends the plan (Phase 58): its window
		// closes now, before or after its result was collected.
		if out, ok = s.opts.Broker.EndPlanByToken(ctx, id, token); ok {
			s.audit(ctx, id.AgentName, broker.ActionPlanEnded, callDetail(id, broker.Call{Tool: out.Tool, SessionID: out.SessionID}, out)+" via:mcp")
		}
		return out, ok
	}
	if !broker.IsKillSwitchRefusal(out) {
		s.audit(ctx, id.AgentName, broker.ActionToolCallWithdrawn, callDetail(id, broker.Call{Tool: out.Tool, SessionID: out.SessionID}, out)+" via:mcp")
	}
	return out, true
}
