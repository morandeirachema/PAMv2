package api

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 57 — a Shared Signals receiver. An identity provider that declares
// `signals:` in the issuers file pushes Security Event Tokens (RFC 8417, RFC
// 8935) to <PAM_PUBLIC_URL>/api/signals when something happens to one of its
// subjects. The SET is the credential: it is verified by the issuer's own
// keys, held to PAMvMCP's audience, recent, and spent once by its jti.
//
// What PAMvMCP does with one, for a person behind sessions (an issuer
// declared `delegation: user`) or an agent's workload subject:
//   - CAEP session-revoked and credential-change: the subject's tokens issued
//     before the event are refused from now on, so every run they were
//     carrying stops at its next request; their parked calls are withdrawn
//     and the delegations minted for them revoked. A token issued after the
//     event works.
//   - RISC account-disabled: the subject is refused, whatever its tokens,
//     until account-enabled; an agent is also suspended, which a human
//     undoes.
//   - RISC account-purged: refused for good; an agent is suspended.
//
// Anything else is recorded and not acted on.

// The event types acted on.
const (
	EventSessionRevoked   = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventCredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	EventAccountDisabled  = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
	EventAccountEnabled   = "https://schemas.openid.net/secevent/risc/event-type/account-enabled"
	EventAccountPurged    = "https://schemas.openid.net/secevent/risc/event-type/account-purged"
)

// maxSETBytes bounds a pushed SET.
const maxSETBytes = 64 << 10

// The actions of a signal.
const (
	ActionSignalReceived = store.ActionSignalReceived
	ActionSignalRefused  = store.ActionSignalRefused
)

func (s *Server) signalRoutes() {
	// No authz: the SET's signature is the credential, as a decision link's
	// token or a login's state is.
	s.mux.HandleFunc("POST /api/signals", s.receiveSignal)
}

// setError is an RFC 8935 §2.3 error answer.
func setError(w http.ResponseWriter, status int, code, description string) {
	writeJSON(w, status, map[string]string{"err": code, "description": description})
}

// receiveSignal is POST /api/signals.
func (s *Server) receiveSignal(w http.ResponseWriter, r *http.Request) {
	ip := s.clientIP(r)
	if s.opts.AuthFailures.Exceeded(ip) {
		writeError(w, http.StatusTooManyRequests, "too many failed attempts; slow down")
		return
	}
	refuse := func(code, reason string) {
		s.opts.AuthFailures.Allow(ip)
		if s.signalMemo.due(ip, time.Now()) {
			s.audit(r.Context(), "anonymous", ActionSignalRefused, fmt.Sprintf("ip:%s reason:%s", broker.Field(ip, 64), broker.Field(reason, 200)))
		}
		setError(w, http.StatusBadRequest, code, "the security event token was not accepted")
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); mt != "application/secevent+jwt" {
		refuse("invalid_request", "content type "+broker.Field(r.Header.Get("Content-Type"), 64))
		return
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, maxSETBytes+1))
	if err != nil || len(raw) > maxSETBytes {
		refuse("invalid_request", "the body is unreadable or too large")
		return
	}
	if s.opts.Issuers == nil {
		refuse("invalid_issuer", "no issuer declares signals")
		return
	}
	v := s.opts.Issuers()
	set, err := v.VerifySET(r.Context(), strings.TrimSpace(string(raw)), strings.TrimRight(s.opts.PublicURL, "/"))
	if err != nil {
		code := "invalid_key"
		switch {
		case strings.Contains(err.Error(), "not trusted"), strings.Contains(err.Error(), "declares no signals"):
			code = "invalid_issuer"
		case strings.Contains(err.Error(), "is not for"):
			code = "invalid_audience"
		}
		refuse(code, err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), time.Minute)
	defer cancel()
	if err := s.store.SpendSET(ctx, set.Issuer, set.JTI, time.Now().UTC()); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Acted on already: a transmitter's retry is accepted, and
			// changes nothing.
			w.WriteHeader(http.StatusAccepted)
			return
		}
		setError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the event could not be recorded; send it again")
		return
	}
	effects := s.actOnSignal(ctx, v, set)
	types := make([]string, 0, len(set.Events))
	for t := range set.Events {
		types = append(types, shortEvent(t))
	}
	sort.Strings(types)
	detail := fmt.Sprintf("issuer:%s jti:%s events:%s subject:%s format:%s effects:%s", broker.Field(set.Issuer, 256), broker.Field(set.JTI, 64),
		broker.Field(strings.Join(types, ","), 200), broker.Field(set.Subject, broker.MaxUserRunes), broker.Field(set.SubjectFormat, 16), broker.Field(effects, 300))
	if err := s.mustAudit(ctx, "system", ActionSignalReceived, detail); err != nil {
		// What was done stands. The jti is given back and the transmitter told
		// to send the SET again: the retry acts again, changing nothing that
		// is done already, and is recorded.
		s.log.Error("a shared signal was acted on but not recorded", "issuer", set.Issuer, "jti", set.JTI, "err", err)
		if ferr := s.store.ForgetSET(ctx, set.Issuer, set.JTI); ferr != nil {
			s.log.Error("a spent jti could not be given back; the retry will be accepted unrecorded", "jti", set.JTI, "err", ferr)
		}
		setError(w, http.StatusServiceUnavailable, "temporarily_unavailable", "the event could not be recorded; send it again")
		return
	}
	if effects != "none" {
		s.alert(ctx, ActionSignalReceived, "system", fmt.Sprintf("%s said of %s: %s; %s", set.Issuer, set.Subject, strings.Join(types, ","), effects))
	}
	w.WriteHeader(http.StatusAccepted)
}

// shortEvent names an event type by its last path segment, with its family.
func shortEvent(uri string) string {
	switch {
	case strings.Contains(uri, "/caep/"):
		return "caep:" + uri[strings.LastIndex(uri, "/")+1:]
	case strings.Contains(uri, "/risc/"):
		return "risc:" + uri[strings.LastIndex(uri, "/")+1:]
	}
	return "other"
}

// actOnSignal applies the SET's events to the subject it names: a person of
// a `delegation: user` issuer, and every agent that is that subject of the
// issuer's: the one bound to the issuer and subject, and each one another
// issuer's tokens name as that subject at this issuer (`act.iss`, Phase 62).
// It returns what was done, as the record says it.
func (s *Server) actOnSignal(ctx context.Context, v *jwtid.Verifier, set *jwtid.SET) string {
	if set.Subject == "" {
		return "none"
	}
	person := slices.Contains(v.UserIssuers(), set.Issuer)
	agents := s.agentsNamedAt(ctx, set.Issuer, set.Subject)
	if !person && len(agents) == 0 {
		return "none"
	}
	var done []string
	stopRuns := func(why string) {
		if person {
			parked := s.opts.Broker.WithdrawWhere(ctx, func(p *store.ParkedCall) bool {
				return p.SessionUser == set.Subject && p.SessionUserIssuer == set.Issuer
			}, why)
			revoked := s.revokeDelegationsOfUser(ctx, set.Issuer, set.Subject)
			done = append(done, fmt.Sprintf("user_parked_withdrawn:%d user_delegations_revoked:%d", parked, revoked))
		}
		for _, agent := range agents {
			parked := s.opts.Broker.WithdrawAllOf(ctx, agent.Name, why)
			revoked := s.revokeDelegationsOf(ctx, agent.Name, "system")
			done = append(done, fmt.Sprintf("agent:%s parked_withdrawn:%d delegations_revoked:%d", agent.Name, parked, revoked))
		}
	}
	suspend := func(why string) {
		for _, agent := range agents {
			if !agent.Active(time.Now()) {
				continue
			}
			if err := s.store.SetAgentKeyDisabled(ctx, agent.ID, true); err != nil {
				s.log.Error("a shared signal's suspension failed", "agent", agent.Name, "err", err)
				continue
			}
			_ = s.mustAudit(ctx, "system", ActionAgentSuspended, fmt.Sprintf("agent:%s id:%d owner:%s reason:signal issuer:%s event:%s", agent.Name, agent.ID, agent.Owner, broker.Field(set.Issuer, 256), why))
			done = append(done, "agent_suspended:"+agent.Name)
		}
	}
	for _, t := range []string{EventSessionRevoked, EventCredentialChange, EventAccountDisabled, EventAccountEnabled, EventAccountPurged} {
		if _, ok := set.Events[t]; !ok {
			continue
		}
		short := shortEvent(t)
		switch t {
		case EventSessionRevoked, EventCredentialChange:
			at := set.EventTime(t)
			if err := s.store.RevokeSubjectBefore(ctx, set.Issuer, set.Subject, at); err != nil {
				done = append(done, short+":not-recorded")
				continue
			}
			done = append(done, short+":tokens_before:"+at.Format(time.RFC3339))
			stopRuns("revoked by the identity provider: " + short)
		case EventAccountDisabled:
			if err := s.store.SetSubjectDisabled(ctx, set.Issuer, set.Subject, true); err != nil {
				done = append(done, short+":not-recorded")
				continue
			}
			done = append(done, short+":refused")
			stopRuns("account disabled at the identity provider")
			suspend(short)
		case EventAccountEnabled:
			if err := s.store.SetSubjectDisabled(ctx, set.Issuer, set.Subject, false); err != nil {
				done = append(done, short+":not-recorded")
				continue
			}
			done = append(done, short+":accepted-again")
		case EventAccountPurged:
			if err := s.store.PurgeSubject(ctx, set.Issuer, set.Subject); err != nil {
				done = append(done, short+":not-recorded")
				continue
			}
			done = append(done, short+":refused-for-good")
			stopRuns("account purged at the identity provider")
			suspend(short)
		}
	}
	if len(done) == 0 {
		return "none"
	}
	return strings.Join(done, " ")
}

// agentsNamedAt lists the live agents that are subject at issuer: the one
// bound to (issuer, subject) with no actor issuer, and every one bound under
// any token issuer with that actor issuer and subject (Phase 62). The
// verifier reads an agent's signals at the same place (agentid.JWTVerifier),
// so what a signal refuses and what it stops are the same agents. A listing
// that fails stops none of them and says so in the log; the tokens are
// refused all the same, by the signal the caller records.
func (s *Server) agentsNamedAt(ctx context.Context, issuer, subject string) []store.AgentKey {
	var out []store.AgentKey
	if k, err := s.store.GetAgentKeyByBinding(ctx, issuer, "", subject); err == nil {
		out = append(out, *k)
	}
	all, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		s.log.Error("a shared signal's agents by actor issuer could not be listed", "issuer", issuer, "err", err)
		return out
	}
	for _, k := range all {
		if k.RetiredAt == nil && k.ActorIssuer == issuer && k.Subject == subject {
			out = append(out, k)
		}
	}
	return out
}

// revokeDelegationsOfUser revokes every live delegation minted for the
// person, with everything below it (the delegations carry the session user
// of the root session, Phase 47 and 50).
func (s *Server) revokeDelegationsOfUser(ctx context.Context, issuer, user string) int {
	all, err := s.store.ListDelegations(ctx)
	if err != nil {
		s.log.Error("a signalled user's delegations not revoked", "err", err)
		return 0
	}
	now, n := time.Now().UTC(), 0
	var subjects []string
	for _, d := range all {
		if !d.Live(now) || d.SessionUser != user || d.SessionUserIssuer != issuer {
			continue
		}
		if s.store.RevokeDelegation(ctx, d.ID, "system", now) == nil {
			subjects = append(subjects, agentid.DelegationSubjectPrefix+fmt.Sprint(d.ID))
			n++
		}
	}
	if len(subjects) > 0 {
		s.opts.Broker.WithdrawSubjects(ctx, subjects, "delegation revoked: its user's session was revoked")
	}
	return n
}

// SweepSpentSETs forgets the jtis of SETs past the window one is accepted
// in; main's minute ticker calls it.
func SweepSpentSETs(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.SweepSpentSETs(ctx, now.Add(-jwtid.SETMaxAge-time.Hour))
}
