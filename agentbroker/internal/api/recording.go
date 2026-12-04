package api

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Session recording (Phase 32). With PAM_RESULT_RETENTION_DAYS > 0 every
// executed call's result — exactly what the agent received, after redaction
// and the result cap — is sealed by the vault under CallResultAAD(call, run)
// and kept for that many days, so an auditor can read what an agent was shown
// and check it against the executed chain row's result_sha256. A recording that
// fails cannot un-run the call: it is logged, written to the trail under
// `system` and alerted. Nothing is retained while the setting is 0.

// recordTimeout bounds one recording: the seal and the insert run detached
// from the request, so an agent hanging up does not lose the record.
const recordTimeout = 10 * time.Second

// recordResult is the broker's WithOnExecuted hook.
func (s *Server) recordResult(ctx context.Context, e broker.Executed) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), recordTimeout)
	defer cancel()
	reason := ""
	if e.SessionID == "" {
		reason = "no run: the call carried no session"
	} else if sealed, err := s.vault.Encrypt(ctx, string(e.Result), store.CallResultAAD(e.CallID, e.SessionID)); err != nil {
		reason = "sealing failed"
	} else if err := s.store.PutCallResult(ctx, &store.CallResult{CallID: e.CallID, SessionID: e.SessionID, Agent: e.Agent, Tool: e.Tool,
		SHA256: e.SHA256, Bytes: len(e.Result), Sealed: sealed, ExpiresAt: time.Now().UTC().Add(s.opts.ResultRetention)}); err != nil {
		reason = "store: " + err.Error()
	}
	if reason == "" {
		return
	}
	s.log.Error("result not recorded; the call has already run", "call", e.CallID, "agent", e.Agent, "reason", reason)
	s.audit(ctx, "system", store.ActionRunResultUnrecorded, fmt.Sprintf("call:%s session:%s agent:%s tool:%s reason:%s",
		e.CallID, broker.Field(e.SessionID, 64), broker.Field(e.Agent, 64), broker.Field(e.Tool, 64), broker.Field(reason, 160)))
	s.alert(ctx, store.ActionRunResultUnrecorded, e.Agent, fmt.Sprintf("the result of %s (call %s) could not be retained: %s", e.Tool, e.CallID, reason))
}

// errResultRead carries the HTTP status a refused read answers with.
type errResultRead struct {
	status int
	msg    string
}

func (e *errResultRead) Error() string { return e.msg }

// readCallResult opens one retained result for a human and records the read
// FAIL-CLOSED: recorded output is what an agent was shown, possibly with
// production data in it, so a read nobody can account for is not served. The
// REST endpoint and the administration MCP tool both call it.
func (s *Server) readCallResult(ctx context.Context, p *auth.Principal, sess, callID string) (map[string]any, error) {
	rec, err := s.store.GetCallResult(ctx, callID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, &errResultRead{http.StatusInternalServerError, "store error"}
	}
	// A row filed under another run is absent here: the call must belong to
	// the session it is asked under, and an expired row is gone whether or
	// not the sweep has reached it.
	if err != nil || rec.SessionID != sess || !rec.Live(time.Now()) {
		msg := "no recorded result for that call in that run (never recorded, or past its retention)"
		if s.opts.ResultRetention <= 0 {
			msg = "no recorded result for that call: session recording is off (PAM_RESULT_RETENTION_DAYS=0)"
		}
		return nil, &errResultRead{http.StatusNotFound, msg}
	}
	detail := fmt.Sprintf("call:%s session:%s agent:%s tool:%s", rec.CallID, broker.Field(sess, 64), broker.Field(rec.Agent, 64), broker.Field(rec.Tool, 64))
	raw, err := s.vault.Decrypt(ctx, rec.Sealed, store.CallResultAAD(rec.CallID, sess))
	if err != nil || !json.Valid([]byte(raw)) {
		// The envelope is bound to its call and run: a row that was altered,
		// or moved under another session, does not open, and is not served.
		if aerr := s.mustAudit(ctx, p.Name, store.ActionRunResultRead, detail+" served:false reason:unopenable"); aerr != nil {
			return nil, &errResultRead{http.StatusServiceUnavailable, "audit log unavailable; result not served"}
		}
		return nil, &errResultRead{http.StatusConflict, "the recorded result does not open under its call and run: it was altered or moved, and is not served"}
	}
	sum := sha256.Sum256([]byte(raw))
	got := hex.EncodeToString(sum[:])
	chainSum, chainID, err := s.executedDigest(ctx, sess, callID)
	if err != nil {
		return nil, &errResultRead{http.StatusInternalServerError, "store error"}
	}
	// Verified means the bytes served are the bytes the chain's executed row
	// digested; the stored digest column is a convenience, never the authority.
	verified := chainSum != "" && chainSum == got && rec.SHA256 == got
	if err := s.mustAudit(ctx, p.Name, store.ActionRunResultRead, fmt.Sprintf("%s served:true verified:%t", detail, verified)); err != nil {
		return nil, &errResultRead{http.StatusServiceUnavailable, "audit log unavailable; result not served"}
	}
	return map[string]any{
		"call": rec.CallID, "session": sess, "agent": rec.Agent, "tool": rec.Tool,
		"recorded_at": rec.CreatedAt, "expires_at": rec.ExpiresAt,
		"result": json.RawMessage(raw), "result_sha256": got, "result_bytes": len(raw),
		"chain_id": chainID, "chain_result_sha256": chainSum, "verified": verified,
	}, nil
}

// executedDigest finds the executed chain row of a call in its run and returns
// its result_sha256 and id ("" and 0 when the run has no such row).
func (s *Server) executedDigest(ctx context.Context, sess, callID string) (string, int64, error) {
	evs, err := s.store.ListChainBySession(ctx, sess)
	if err != nil {
		return "", 0, err
	}
	for _, ev := range evs {
		if ev.Action != broker.ActionToolCallExecuted {
			continue
		}
		if f := broker.ParseFields(ev.Detail); f["call"] == callID {
			return f["result_sha256"], ev.ID, nil
		}
	}
	return "", 0, nil
}

// getCallResult is GET /api/runs/{session}/results/{call} (read_audit).
func (s *Server) getCallResult(w http.ResponseWriter, r *http.Request) {
	body, err := s.readCallResult(r.Context(), principalFrom(r.Context()), r.PathValue("session"), r.PathValue("call"))
	if err != nil {
		var re *errResultRead
		if errors.As(err, &re) {
			writeError(w, re.status, re.msg)
			return
		}
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	writeJSON(w, http.StatusOK, body)
}

// SweepCallResults removes retained results past their retention; main's
// minute ticker calls it on every replica (the delete is the claim). One
// `run.results_expired` row under `system` records each sweep that removed
// something, with the count: a row per result would double the trail.
func SweepCallResults(ctx context.Context, st store.Store, now time.Time) (int, error) {
	n, err := st.SweepCallResults(ctx, now)
	if err != nil || n == 0 {
		return n, err
	}
	_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: store.ActionRunResultsExpired, Detail: fmt.Sprintf("count:%d before:%s", n, now.UTC().Format(time.RFC3339))})
	return n, nil
}
