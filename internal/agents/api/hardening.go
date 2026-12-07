package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/alert"
	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/siem"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditchain"
)

// Phase 8 — containment and verification. Volume controls run BEFORE the broker
// sees a call: a per-agent rate limit bounds a burst, a per-agent daily budget
// bounds a total; both audit their refusal and alert. Verification endpoints let
// an auditor prove the chain was not edited or truncated, and the OCSF export
// hands the trail to a SIEM in a schema it already understands.

// Containment action names (the literals live in store/actions.go since Phase
// 24, where the risk score counts them; these are re-exports, never re-typed).
const (
	ActionRateLimited     = store.ActionRateLimited
	ActionBudgetExhausted = store.ActionBudgetExhausted
)

// budgetActions are the chain events that count as work done: executed is the
// call that ran, resumed is the collection of an approved one. Denials and
// failures deliberately do not consume budget, or a misconfigured agent would
// burn its own quota on refusals and then be refused a legitimate call for the
// wrong reason.
var budgetActions = []string{broker.ActionToolCallExecuted, broker.ActionToolCallResumed}

// rateActions are the rows one call writes at least one of: every call lands as
// requested (then executed/failed), denied, failed or pending, so counting them
// over the last minute counts calls, whatever their outcome.
var rateActions = []string{broker.ActionToolCallRequested, broker.ActionToolCallDenied, broker.ActionToolCallFailed, broker.ActionToolCallPending}

// volumeRefusal applies the rate limit and the daily budget. It returns a
// refusal outcome, or nil when the call may proceed. A budget count that cannot
// be read refuses the call: the count comes from the audit chain, so if it is
// unreadable the call could not have been recorded either.
func (s *Server) volumeRefusal(ctx context.Context, id *agentid.Identity, tool string) *broker.Outcome {
	// The burst limit is counted from the chain like the budget (gap G16), so
	// N replicas enforce one limit: every call writes at least one lifecycle row.
	if s.opts.RatePerMin > 0 {
		n, err := s.store.CountChainActions(ctx, id.AgentName, rateActions, time.Now().Add(-time.Minute))
		if err != nil {
			s.log.Error("rate count failed; refusing call", "agent", id.AgentName, "err", err)
			return &broker.Outcome{Tool: tool, Status: broker.StatusFailed, Reason: "audit log unavailable; call refused"}
		}
		if n >= s.opts.RatePerMin {
			out := &broker.Outcome{Tool: tool, Status: broker.StatusFailed, Reason: fmt.Sprintf("rate limit of %d calls per minute exceeded; slow down", s.opts.RatePerMin)}
			s.audit(ctx, id.AgentName, ActionRateLimited, fmt.Sprintf("tool:%s owner:%s rate:%d used:%d", broker.Field(tool, 64), broker.Field(id.OnBehalfOf, 64), s.opts.RatePerMin, n))
			s.alert(ctx, ActionRateLimited, id.AgentName, "tool "+broker.Field(tool, 64))
			return out
		}
	}
	if s.opts.BudgetPerDay > 0 {
		n, err := s.store.CountChainActions(ctx, id.AgentName, budgetActions, time.Now().Add(-24*time.Hour))
		if err != nil {
			s.log.Error("budget count failed; refusing call", "agent", id.AgentName, "err", err)
			return &broker.Outcome{Tool: tool, Status: broker.StatusFailed, Reason: "audit log unavailable; call refused"}
		}
		if n >= s.opts.BudgetPerDay {
			out := &broker.Outcome{Tool: tool, Status: broker.StatusFailed, Reason: fmt.Sprintf("daily budget of %d calls exhausted", s.opts.BudgetPerDay)}
			s.audit(ctx, id.AgentName, ActionBudgetExhausted, fmt.Sprintf("tool:%s owner:%s budget:%d used:%d", broker.Field(tool, 64), broker.Field(id.OnBehalfOf, 64), s.opts.BudgetPerDay, n))
			s.alert(ctx, ActionBudgetExhausted, id.AgentName, fmt.Sprintf("tool %s, %d of %d used", broker.Field(tool, 64), n, s.opts.BudgetPerDay))
			return out
		}
	}
	return nil
}

// alert sends a security event to the operator's notifier (Noop when unset).
func (s *Server) alert(ctx context.Context, typ, actor, detail string) {
	n := s.opts.Alerts
	if n == nil {
		return
	}
	n.Notify(ctx, alert.Event{Type: typ, Actor: actor, Detail: detail, Time: time.Now().UTC()})
}

// alertOutcome raises the alerts a tool-call outcome warrants.
func (s *Server) alertOutcome(ctx context.Context, id *agentid.Identity, out broker.Outcome) {
	switch out.Status {
	case broker.StatusPendingApproval:
		// The humans who can be asked on their authenticator are queued to
		// be (Phase 67), whether or not anything is alerted.
		s.queueQuestions(ctx, out.CallID)
		// The card and the decision links ride on this one event (Phase 38).
		if s.opts.Alerts != nil {
			s.opts.Alerts.Notify(ctx, s.pendingEvent(ctx, id, out))
		}
	case broker.StatusDenied:
		if broker.IsKillSwitchRefusal(out) {
			return // the operator was alerted when the switch was thrown (gap G41)
		}
		s.alert(ctx, broker.ActionToolCallDenied, id.AgentName, fmt.Sprintf("%s denied by rule %q: %s", out.Tool, out.RuleID, out.Reason))
	}
}

// auditRoutes are the verification and export endpoints.
func (s *Server) auditRoutes() {
	s.mux.Handle("GET /api/audit/verify", s.authz(auth.CapReadAudit, s.verifyChain))
	s.mux.Handle("GET /api/audit/head", s.authz(auth.CapReadAudit, s.chainHead))
	s.mux.Handle("GET /api/audit/ocsf", s.authz(auth.CapReadAudit, s.exportOCSF))
	s.mux.Handle("GET /api/audit/chain", s.authz(auth.CapReadAudit, s.listChain))
	// Agent runs (Phase 11): one MCP session, reassembled from the chain.
	s.mux.Handle("GET /api/runs", s.authz(auth.CapReadAudit, s.listRuns))
	s.mux.Handle("GET /api/runs/{session}", s.authz(auth.CapReadAudit, s.getRun))
	// The full arguments behind a chain row's args_sha256 (gap G1).
	s.mux.Handle("GET /api/runs/args/{hash}", s.authz(auth.CapReadAudit, s.getCallArgs))
	// A retained result, re-verified against the executed chain row (Phase 32).
	s.mux.Handle("GET /api/runs/{session}/results/{call}", s.authz(auth.CapReadAudit, s.getCallResult))
}

// getCallArgs resolves a chain row's args_sha256 to the complete arguments and
// re-verifies the digest on the way out, so a reviewer never has to trust the
// table over the chain.
func (s *Server) getCallArgs(w http.ResponseWriter, r *http.Request) {
	hash := r.PathValue("hash")
	if len(hash) != 64 {
		writeError(w, http.StatusBadRequest, "hash must be 64 hex characters")
		return
	}
	raw, err := s.store.GetCallArgs(r.Context(), hash)
	if err != nil {
		writeError(w, storeStatus(err), "no arguments stored under that digest")
		return
	}
	// Re-canonicalise (JSONB may have re-spaced it) and check the digest.
	var args map[string]any
	if json.Unmarshal(raw, &args) != nil {
		writeError(w, http.StatusInternalServerError, "stored arguments are not an object")
		return
	}
	canon, _ := json.Marshal(args)
	sum := sha256.Sum256(canon)
	if hex.EncodeToString(sum[:]) != hash {
		writeError(w, http.StatusConflict, "stored arguments do not match their digest")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"args_sha256": hash, "args": args})
}

func (s *Server) listRuns(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	runs, err := s.store.ListRuns(r.Context(), store.ClampAuditLimit(limit))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, runViews(runs, s.stoppedRuns(r.Context()))) // both eras (Phase 55), and stops (Phase 57)
}

// getRun returns one run's chain events oldest-first: what the agent asked,
// what policy said, what ran, what a human decided, what was collected.
func (s *Server) getRun(w http.ResponseWriter, r *http.Request) {
	sess := r.PathValue("session")
	evs, err := s.store.ListChainBySession(r.Context(), sess)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	if len(evs) == 0 {
		writeError(w, http.StatusNotFound, "no such run")
		return
	}
	run := map[string]any{"session_id": sess, "agent": evs[0].Actor, "owner": evs[0].OnBehalfOf, "events": evs}
	// A session is one agent's for one human (Phase 47): its rows say which,
	// and the run shows it beside the agent and the owner.
	for _, ev := range evs {
		if u := broker.ParseFields(ev.Detail)["user"]; u != "" {
			run["user"] = u
			break
		}
	}
	// A run that has read untrusted content says so, and what tainted it
	// (Phase 64).
	if t, err := s.store.GetRunTaint(r.Context(), sess); err == nil {
		run["tainted"] = t
	}
	writeJSON(w, http.StatusOK, run)
}

// verifyAnswer is the chain's verification and, once this program's trail has
// joined the server's one trail (PAMv2's Phase 6), the verification of the
// chain it kept until then.
type verifyAnswer struct {
	auditchain.VerifyResult
	Before *auditchain.VerifyResult `json:"before,omitempty"`
}

// verifyChain recomputes every HMAC. ?min_last_id=N (from an archived signed
// head) also reports tail truncation.
func (s *Server) verifyChain(w http.ResponseWriter, r *http.Request) {
	minLast, _ := strconv.ParseInt(r.URL.Query().Get("min_last_id"), 10, 64)
	res, err := s.opts.Broker.Chain().Verify(r.Context(), minLast)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chain unreadable")
		return
	}
	answer, ok := verifyAnswer{VerifyResult: res}, res.OK
	detail := fmt.Sprintf("ok:%t count:%d broke_at:%d truncated:%t", res.OK, res.Count, res.BrokeAtID, res.Truncated)
	if s.opts.ChainBefore != nil {
		before, err := s.opts.ChainBefore.Verify(r.Context(), 0)
		if err != nil {
			writeError(w, http.StatusInternalServerError, "chain unreadable")
			return
		}
		answer.Before, ok = &before, ok && before.OK
		detail += fmt.Sprintf(" before_ok:%t before_count:%d before_broke_at:%d", before.OK, before.Count, before.BrokeAtID)
	}
	p := principalFrom(r.Context())
	s.audit(r.Context(), p.Name, "audit.verify", detail)
	status := http.StatusOK
	if !ok {
		status = http.StatusConflict // the chain says history changed: make it loud
	}
	writeJSON(w, status, answer)
}

// chainHead returns the signed head for out-of-band archiving, with the signer's
// public key so a verifier needs nothing else.
func (s *Server) chainHead(w http.ResponseWriter, r *http.Request) {
	// The signer may have been rotated on another replica (Phase 29): follow
	// the lineage before signing, and hand the lineage to the verifier.
	lineage, err := s.signers.Sync(r.Context())
	if err != nil {
		writeError(w, http.StatusServiceUnavailable, "signer state unreadable")
		return
	}
	head, err := s.opts.Broker.Chain().Head(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "chain unreadable")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"head": head, "public_key": fmt.Sprintf("%x", s.opts.Broker.Chain().PublicKey()), "lineage": lineage})
}

func (s *Server) exportOCSF(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	evs, err := s.store.ListAudit(r.Context(), limit)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, siem.OCSF(evs, "pamvmcp "+s.opts.Version))
}

// listChain pages the chain: ?after=<id>&limit=<n>, oldest-first, limit clamped
// (gap G13). The last row's id is the next page's cursor.
func (s *Server) listChain(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	after, _ := strconv.ParseInt(r.URL.Query().Get("after"), 10, 64)
	evs, err := s.store.ListChainAfter(r.Context(), after, store.ClampAuditLimit(limit))
	if err != nil {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, evs)
}
