package api

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// One search of what happened (PAMv2's Phase 17): GET /api/history finds
// people's sessions and agents' runs in the index the trail keeps, by who,
// target, protocol, window, outcome and whether a recording exists, newest
// first, in pages (?before=<id>). An auditor (read_audit) searches everyone's;
// anyone else finds only their own sessions. Every search is a row of the
// trail.
func (s *Server) searchHistory(w http.ResponseWriter, r *http.Request) {
	p := principalFrom(r.Context())
	qv := r.URL.Query()
	q := store.SessionQuery{Kind: qv.Get("kind"), Actor: strings.TrimSpace(qv.Get("actor")), Target: strings.TrimSpace(qv.Get("target")),
		Protocol: qv.Get("protocol"), Outcome: qv.Get("outcome")}
	switch q.Kind {
	case "", store.SessionKindPerson, store.SessionKindAgent:
	default:
		writeError(w, http.StatusBadRequest, `kind must be "person" or "agent"`)
		return
	}
	switch q.Outcome {
	case "", store.OutcomeOpen, store.OutcomeEnded, store.OutcomeRefused, store.OutcomeExecuted, store.OutcomeDenied, store.OutcomeFailed:
	default:
		writeError(w, http.StatusBadRequest, "outcome must be open, ended, refused, executed, denied or failed")
		return
	}
	if v := qv.Get("recorded"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "recorded must be true or false")
			return
		}
		q.Recorded = &b
	}
	for name, dst := range map[string]*time.Time{"from": &q.From, "to": &q.To} {
		if v := qv.Get(name); v != "" {
			t, err := time.Parse(time.RFC3339, v)
			if err != nil {
				writeError(w, http.StatusBadRequest, name+" must be an RFC 3339 time")
				return
			}
			*dst = t
		}
	}
	if v := qv.Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n <= 0 {
			writeError(w, http.StatusBadRequest, "before must be a record id")
			return
		}
		q.Before = n
	}
	if v := qv.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > store.MaxSessionPage {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be 1 to %d", store.MaxSessionPage))
			return
		}
		q.Limit = n
	}
	own := !p.Can(auth.CapReadAudit)
	if own {
		// A person without read_audit finds their own sessions, nobody's runs.
		if q.Kind == store.SessionKindAgent || (q.Actor != "" && auth.CanonicalName(q.Actor) != auth.CanonicalName(p.Name)) {
			s.audit(r.Context(), "history.search", fmt.Sprintf("refused:not-own kind:%s actor:%s", auditField(q.Kind, 16), auditField(q.Actor, 128)))
			writeError(w, http.StatusForbidden, "without read_audit you can search only your own sessions")
			return
		}
		q.Kind, q.Actor = store.SessionKindPerson, p.Name
	}
	records, err := s.store.SearchSessions(r.Context(), q)
	if err != nil {
		storeError(w, err)
		return
	}
	s.audit(r.Context(), "history.search", fmt.Sprintf("kind:%s actor:%s target:%s protocol:%s outcome:%s recorded:%s from:%s to:%s own:%t results:%d",
		auditField(q.Kind, 16), auditField(q.Actor, 128), auditField(q.Target, 128), auditField(q.Protocol, 32), auditField(q.Outcome, 16),
		auditField(qv.Get("recorded"), 8), auditField(qv.Get("from"), 40), auditField(qv.Get("to"), 40), own, len(records)))
	next := int64(0)
	if len(records) == store.SessionPageLimit(q.Limit) {
		next = records[len(records)-1].ID
	}
	writeJSON(w, http.StatusOK, map[string]any{"records": records, "next_before": next})
}
