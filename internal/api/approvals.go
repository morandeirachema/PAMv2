package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamvmcp/internal/agentid"
	"github.com/morandeirachema/pamvmcp/internal/auth"
	"github.com/morandeirachema/pamvmcp/internal/broker"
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
	writeJSON(w, http.StatusOK, q)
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
		detail := fmt.Sprintf("call:%s approve:%t", broker.Field(callID, 64), approve)
		switch {
		case errors.Is(err, broker.ErrNoSuchApproval):
			writeError(w, http.StatusNotFound, "no such pending approval")
		case errors.Is(err, broker.ErrNotApprover):
			s.audit(r.Context(), p.Name, broker.ActionApprovalRefused, detail+" reason:not-an-approver")
			writeError(w, http.StatusForbidden, "you are not in this rule's approver groups")
		case errors.Is(err, broker.ErrFourEyes):
			s.audit(r.Context(), p.Name, broker.ActionApprovalRefused, detail+" reason:four-eyes")
			writeError(w, http.StatusForbidden, "the agent's owner may not approve its own call")
		case errors.Is(err, broker.ErrAgentInvalid):
			s.audit(r.Context(), p.Name, broker.ActionApprovalRefused, detail+" reason:agent-invalid")
			writeError(w, http.StatusConflict, "the requesting agent is no longer valid; the call was dropped")
		case errors.Is(err, broker.ErrKillSwitch):
			s.audit(r.Context(), p.Name, broker.ActionApprovalRefused, detail+" reason:kill-switch")
			writeError(w, http.StatusConflict, "kill switch engaged; decisions are refused until it is released")
		case errors.Is(err, broker.ErrAuditUnavailable):
			writeError(w, http.StatusServiceUnavailable, "audit chain unavailable; the decision was not recorded and the call was not run")
		case err != nil:
			writeError(w, http.StatusInternalServerError, "decision failed")
		default:
			action := broker.ActionApprovalDenied
			if approve {
				action = broker.ActionApprovalGranted
			}
			s.audit(r.Context(), p.Name, action, detail+fmt.Sprintf(" tool:%s agent:%s status:%s", broker.Field(out.Tool, 64), broker.Field(out.Agent, 64), out.Status))
			// The approver sees the outcome's status, never a result: results
			// belong to the agent that asked, collected through its token.
			out.Result = nil
			writeJSON(w, http.StatusOK, out)
		}
	}
}

// revalidateAgent is the broker's decision-time hook: the parked key must still
// exist and be active (not disabled, not expired, not deleted). A delegated
// call is held to its bearer's rules instead (Phase 31): the delegation and
// every ancestor live, every agent in the chain active. A store error fails
// closed — a stop button that stops working when the database hiccups is not
// a stop button.
func (s *Server) revalidateAgent(ctx context.Context, id *agentid.Identity) bool {
	if id.Delegated() {
		_, err := agentid.CheckDelegation(ctx, s.store, id.Delegation, time.Now())
		return err == nil
	}
	k, err := s.store.GetAgentKey(ctx, id.KeyID)
	return err == nil && k.Active(time.Now())
}
