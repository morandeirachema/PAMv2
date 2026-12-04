package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// approvalRoutes are the human side of require_approval.
func (s *Server) approvalRoutes() {
	s.mux.Handle("GET /api/approvals", s.authz(auth.CapApprove, s.listApprovals))
	s.mux.Handle("POST /api/approvals/{id}/approve", s.authz(auth.CapApprove, s.decideApproval(true)))
	s.mux.Handle("POST /api/approvals/{id}/deny", s.authz(auth.CapApprove, s.decideApproval(false)))
}

func (s *Server) listApprovals(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	q, err := s.opts.Broker.PendingApprovalsFor(r.Context(), approverOf(p))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, s.withPurposes(r.Context(), q))
}

// withPurposes puts beside each parked call the purpose an administrator
// registered for its agent (Phase 58), so an approver reads what the agent is
// for next to what it says it is doing. Looked up once per agent; a purpose
// that cannot be read is shown as none and logged, as nothing is decided on
// it.
func (s *Server) withPurposes(ctx context.Context, q []broker.PendingApproval) []broker.PendingApproval {
	seen := map[string]string{}
	// And who is being asked on their authenticator (Phase 67); a list that
	// cannot be read shows nobody, and is logged.
	var questions []store.BackchannelRequest
	if s.opts.Issuers != nil && len(q) > 0 {
		var err error
		if questions, err = s.store.ListBackchannelRequests(ctx); err != nil {
			s.log.Error("approvals: the questions put to authenticators could not be read; shown without them", "err", err)
		}
	}
	for i := range q {
		q[i].Asked = questionsOf(questions, q[i].CallID)
		purpose, ok := seen[q[i].Agent]
		if !ok {
			purpose = s.agentPurpose(ctx, q[i].Agent)
			seen[q[i].Agent] = purpose
		}
		q[i].AgentPurpose = purpose
	}
	return q
}

// agentPurpose is the registered purpose of one agent, "" when it has none
// or it cannot be read (logged).
func (s *Server) agentPurpose(ctx context.Context, agent string) string {
	k, err := s.store.GetAgentKeyByName(ctx, agent)
	if err != nil {
		if !errors.Is(err, store.ErrNotFound) {
			s.log.Error("approvals: an agent's registered purpose could not be read; shown without it", "agent", agent, "err", err)
		}
		return ""
	}
	return k.Purpose
}

// decideApproval maps the broker's gates to HTTP: 404 unknown/expired, 403
// not an approver or four-eyes, 409 the agent is no longer valid. Every
// decision and every refusal is audited under the deciding human.
func (s *Server) decideApproval(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		callID := r.PathValue("id")
		var in struct {
			Reason string `json:"reason"`
		}
		if r.ContentLength != 0 {
			if err := decodeJSON(w, r, &in); err != nil {
				writeError(w, http.StatusBadRequest, err.Error())
				return
			}
		}
		p := principalFrom(r.Context())
		out, err := s.opts.Broker.Decide(r.Context(), callID, approverOf(p), approve, in.Reason)
		status, msg, decided := s.decisionAnswer(r.Context(), p.Name, callID, approve, out, err, "")
		if decided == nil {
			writeError(w, status, msg)
			return
		}
		writeJSON(w, http.StatusOK, decided)
	}
}

// decisionAnswer maps the broker's gates to an HTTP status and audits each
// decision and refusal under the deciding human, the same for the console's
// REST call and a decision link (Phase 38, `via` = " via:link …"). On a
// decision it returns the outcome without its result: results belong to the
// agent that asked, collected through its token. A call whose parked row was
// claimed has its remaining decision links dropped.
func (s *Server) decisionAnswer(ctx context.Context, name, callID string, approve bool, out broker.Outcome, err error, via string) (int, string, *broker.Outcome) {
	detail := fmt.Sprintf("call:%s approve:%t", broker.Field(callID, 64), approve)
	switch {
	case errors.Is(err, broker.ErrNoSuchApproval):
		return http.StatusNotFound, "no such pending approval", nil
	case errors.Is(err, broker.ErrNotApprover):
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:not-an-approver"+via)
		return http.StatusForbidden, "you are not in this rule's approver groups", nil
	case errors.Is(err, broker.ErrFourEyes):
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:four-eyes"+via)
		return http.StatusForbidden, "the agent's owner may not approve its own call, nor may the user it was made for", nil
	case errors.Is(err, broker.ErrApproverUnproven):
		// The call was made for a user of an issuer that requires its
		// approvers to have proven who they are there (Phase 52).
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:approver-unproven"+via)
		return http.StatusForbidden, "this call was made for a user of an issuer whose calls are decided only by a human who has proven who they are there: prove your sign-in from the console (Prove sign-in), then decide", nil
	case errors.Is(err, broker.ErrProofUnchecked):
		// Whether the approver has proven an account could not be read
		// (Phase 52; gap G67): the same refusal, its own cause.
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:four-eyes-unchecked"+via)
		return http.StatusServiceUnavailable, "whether you have proven an account at the issuer of the user this call was made for could not be read; nothing was decided and the call is still waiting, try again", nil
	case errors.Is(err, broker.ErrFourEyesUnchecked):
		// Who the call was made for could not be resolved (Phase 50): nothing
		// was decided and the call is still waiting.
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:four-eyes-unchecked"+via)
		return http.StatusServiceUnavailable, "the user this call was made for could not be resolved; nothing was decided and the call is still waiting, try again", nil
	case errors.Is(err, broker.ErrAgentInvalid):
		s.forgetLinks(ctx, callID)
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:agent-invalid"+via)
		return http.StatusConflict, "the requesting agent is no longer valid; the call was dropped", nil
	case errors.Is(err, broker.ErrKillSwitch):
		s.audit(ctx, name, broker.ActionApprovalRefused, detail+" reason:kill-switch"+via)
		return http.StatusConflict, "kill switch engaged; decisions are refused until it is released", nil
	case errors.Is(err, broker.ErrAuditUnavailable):
		s.forgetLinks(ctx, callID)
		return http.StatusServiceUnavailable, "audit chain unavailable; the decision was not recorded and the call was not run", nil
	case errors.Is(err, broker.ErrOutcomeUnstored):
		// The decision stands and is in the chain; an approved call ran. What
		// failed is the sealed copy the agent collects, and only the human who
		// decided can be told (gap G53): the trail says so and so does the answer.
		s.forgetLinks(ctx, callID)
		action := broker.ActionApprovalDenied
		if approve {
			action = broker.ActionApprovalGranted
		}
		row := detail + fmt.Sprintf(" tool:%s agent:%s status:%s outcome:unstored", broker.Field(out.Tool, 64), broker.Field(out.Agent, 64), out.Status)
		if out.User != "" {
			row += " user:" + broker.Field(out.User, broker.MaxUserRunes)
		}
		row += via
		s.audit(ctx, name, action, row)
		s.alert(ctx, action, name, fmt.Sprintf("call %s of agent %s was decided (%s) but its outcome could not be stored: the agent cannot collect it", callID, out.Agent, out.Status))
		return http.StatusServiceUnavailable, fmt.Sprintf("the decision was recorded and the call ended %s, but its outcome could not be stored: the agent cannot collect it. The audit chain has the record", out.Status), nil
	case err != nil:
		return http.StatusInternalServerError, "decision failed", nil
	}
	s.forgetLinks(ctx, callID)
	action := broker.ActionApprovalDenied
	if approve {
		action = broker.ActionApprovalGranted
	}
	row := detail + fmt.Sprintf(" tool:%s agent:%s status:%s", broker.Field(out.Tool, 64), broker.Field(out.Agent, 64), out.Status)
	// The decision's row names the human the call was made for (Phase 47).
	if out.User != "" {
		row += " user:" + broker.Field(out.User, broker.MaxUserRunes)
	}
	// An approved call a disabled target stopped (Phase 46): the human who
	// approved it reads why, in the answer and on the row. The agent's sealed
	// copy says what an agent without the target is told.
	if broker.IsOperatorStop(out) {
		out.Reason = broker.RecordReason(out)
		row += " reason:" + broker.Field(out.Reason, 160)
	}
	s.audit(ctx, name, action, row+via)
	out.Result = nil
	return http.StatusOK, "", &out
}

// revalidateAgent is the broker's decision-time hook: the parked key must still
// exist and be active (not disabled, not expired, not deleted). A delegated
// call is held to its bearer's rules instead (Phase 31): the delegation and
// every ancestor live, every agent in the chain active. A store error fails
// closed — a stop button that stops working when the database hiccups is not
// a stop button.
//
// It also refreshes, from the registry as it stands now, what policy reads of
// the agent (Phase 58), because policy is asked again before an approved call
// runs and must judge the agent as it is: its kind, environment and purpose,
// how it authenticates (`KindOf`, as the rehearsal reads it, gap G44), and a
// delegated bearer's tools. The parked row keeps none of them.
func (s *Server) revalidateAgent(ctx context.Context, id *agentid.Identity) bool {
	if id.Delegated() {
		cur, err := agentid.CheckDelegation(ctx, s.store, id.Delegation, time.Now())
		if err != nil {
			return false
		}
		id.AgentKind, id.Environment, id.Purpose, id.Tools = cur.AgentKind, cur.Environment, cur.Purpose, cur.Tools
		return true
	}
	k, err := s.store.GetAgentKey(ctx, id.KeyID)
	if err != nil || !k.Active(time.Now()) {
		return false
	}
	id.AgentKind, id.Environment, id.Purpose, id.Kind = k.Kind, k.Environment, k.Purpose, agentid.KindOf(k)
	return true
}
