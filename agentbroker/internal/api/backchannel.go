package api

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/ciba"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 67 — approvals on the approver's phone. An issuer that declares
// `signin: {backchannel: …}` offers OpenID Client-Initiated Backchannel
// Authentication (CIBA) to PAMvMCP's sign-in client. A parked call is then
// also put to the humans who may decide it, each on their own authenticator:
// PAMvMCP asks the provider to have that one human authenticate, polls for
// the answer, and takes a completed authentication as their approval,
// through the broker's own Decide, exactly as the console and a decision
// link take it.
//
// Who is asked is who a decision link would go to: a human the rule names,
// who may approve, who owns no agent in the call and is not the human it was
// made for. Of those, only one who has proven a subject at the issuer by
// signing in (Phase 52): that subject is the hint the provider is given,
// never anything the session carried, and the ID token that answers must
// name that same subject or it decides nothing. Every gate is asked again at
// the moment of the answer.
//
// Only an answer decides, and only to approve. A human who refuses on their
// device, a question that lapses, a provider that fails: each ends that one
// question, on the record, and the call waits on for the console. A call
// that left the queue takes its questions with it, so an authentication
// completed out of time is never read. An approver's authenticator holds one
// question at a time, whatever an agent parks. A plan is never asked this
// way: its steps are read in the queue.

const (
	// maxQuestions bounds the humans asked about one call.
	maxQuestions = 5
	// backchannelLease is how long a claimed question is this replica's;
	// backchannelBatch how many one tick takes; backchannelRetry the wait
	// after a provider could not be reached to be asked.
	backchannelLease = time.Minute
	backchannelBatch = 16
	backchannelRetry = 15 * time.Second
	// providerTTL is how long a provider's discovery document is kept.
	providerTTL = 5 * time.Minute
	// viaBackchannel marks a decision's trail row with its channel, and
	// noteBackchannel its chain row, where the approver's own note goes.
	viaBackchannel  = " via:backchannel"
	noteBackchannel = "approved on the approver's authenticator"
)

// providerCache keeps each backchannel issuer's discovery document for a
// while: a question is polled every few seconds.
type providerCache struct {
	mu sync.Mutex
	at map[string]cachedProvider
}

type cachedProvider struct {
	p    *ciba.Provider
	read time.Time
}

func (s *Server) backchannelProvider(ctx context.Context, c jwtid.SignInClient) (*ciba.Provider, error) {
	s.bcProviders.mu.Lock()
	hit, ok := s.bcProviders.at[c.Issuer]
	s.bcProviders.mu.Unlock()
	if ok && time.Since(hit.read) < providerTTL {
		return hit.p, nil
	}
	p, err := ciba.Discover(ctx, c)
	if err != nil {
		return nil, err
	}
	s.bcProviders.mu.Lock()
	if s.bcProviders.at == nil {
		s.bcProviders.at = map[string]cachedProvider{}
	}
	s.bcProviders.at[c.Issuer] = cachedProvider{p: p, read: time.Now()}
	s.bcProviders.mu.Unlock()
	return p, nil
}

// backchannelClient is the sign-in client of an issuer that declares
// backchannel now, and whether it does.
func (s *Server) backchannelClient(issuer string) (jwtid.SignInClient, bool) {
	if s.opts.Issuers == nil {
		return jwtid.SignInClient{}, false
	}
	c, ok := s.opts.Issuers().SignIn(issuer)
	return c, ok && c.Backchannel
}

// provenSubject is the subject user has proven at one of issuers, the first
// in their order, and that issuer; "" when they have proven none.
func provenSubject(all []store.UserSubject, userID int64, issuers []string) (issuer, subject string) {
	for _, is := range issuers {
		for _, b := range all {
			if b.UserID == userID && b.Issuer == is && b.ProvenAt != nil {
				return is, b.Subject
			}
		}
	}
	return "", ""
}

// queueQuestions puts a call that has just been parked to the humans who may
// decide it and can be asked on their authenticator: one request each,
// due at once, at most maxQuestions. Nothing is asked here; a tick does. A
// failure queues nothing and is logged: the call waits in the queue as it
// would without the channel.
func (s *Server) queueQuestions(ctx context.Context, callID string) {
	if s.opts.Issuers == nil || s.opts.Broker == nil {
		return
	}
	issuers := s.opts.Issuers().BackchannelIssuers()
	if len(issuers) == 0 {
		return
	}
	p, err := s.store.GetParkedCall(ctx, callID)
	if err != nil || p.Tool == broker.PlanTool {
		return
	}
	names, err := s.eligibleNow(ctx, p)
	if err != nil {
		s.log.Error("backchannel: who may decide the call could not be read; nobody is asked on their authenticator", "call", callID, "err", err)
		return
	}
	if len(names) == 0 {
		return
	}
	users, err := s.store.ListUsers(ctx)
	if err == nil {
		var subjects []store.UserSubject
		if subjects, err = s.store.ListUserSubjects(ctx); err == nil {
			ids := map[string]int64{}
			for _, u := range users {
				ids[u.Username] = u.ID
			}
			now, asked := time.Now().UTC(), 0
			for _, n := range names {
				issuer, subject := provenSubject(subjects, ids[n], issuers)
				if subject == "" {
					continue
				}
				if asked++; asked > maxQuestions {
					break
				}
				r := &store.BackchannelRequest{CallID: callID, Approver: n, Issuer: issuer, Subject: subject,
					Interval: int(ciba.DefaultInterval / time.Second), NextAt: now, ExpiresAt: p.ExpiresAt}
				if cerr := s.store.CreateBackchannelRequest(ctx, r); cerr != nil && !errors.Is(cerr, store.ErrConflict) {
					err = cerr
					break
				}
			}
		}
	}
	if err != nil {
		s.log.Error("backchannel: the questions of a parked call could not be queued", "call", callID, "err", err)
	}
}

// forgetQuestions drops a call's questions once it left the queue; best
// effort, as a question for a call that is not parked is dropped by the tick
// that finds it.
func (s *Server) forgetQuestions(ctx context.Context, callID string) {
	if s.opts.Issuers == nil {
		return
	}
	if _, err := s.store.DeleteBackchannelRequests(ctx, callID); err != nil {
		s.log.Warn("backchannel: dropping a decided call's questions failed; the next tick drops them", "call", callID, "err", err)
	}
}

// SweepBackchannel deletes the questions past their expiry; main's minute
// ticker calls it beside the other sweeps.
func SweepBackchannel(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.SweepBackchannelRequests(ctx, now)
}

// BackchannelDeclared reports whether any issuer in force offers the
// channel: main ticks only then.
func (s *Server) BackchannelDeclared() bool {
	return s.opts.Issuers != nil && s.opts.Broker != nil && len(s.opts.Issuers().BackchannelIssuers()) > 0
}

// TickBackchannel takes the questions due at now, each held by this replica
// alone for the lease, and moves each one step: asks the provider, or polls
// it once. It returns how many it took.
func (s *Server) TickBackchannel(ctx context.Context, now time.Time) (int, error) {
	if s.opts.Broker == nil {
		return 0, nil
	}
	rows, err := s.store.ClaimBackchannelRequests(ctx, now.UTC(), backchannelLease, backchannelBatch)
	if err != nil {
		return 0, err
	}
	var wg sync.WaitGroup
	for i := range rows {
		wg.Add(1)
		go func(r *store.BackchannelRequest) {
			defer wg.Done()
			s.backchannelStep(ctx, r, now.UTC())
		}(&rows[i])
	}
	wg.Wait()
	return len(rows), nil
}

func questionDetail(r *store.BackchannelRequest) string {
	return fmt.Sprintf("call:%s approver:%s issuer:%s", broker.Field(r.CallID, 64), broker.Field(r.Approver, 64), broker.Field(r.Issuer, 256))
}

// endQuestion takes a question out, with its reason on the record under
// action. Whoever takes the row writes the row: of two that would end one
// question, one does.
func (s *Server) endQuestion(ctx context.Context, r *store.BackchannelRequest, action, reason string) bool {
	if _, err := s.store.TakeBackchannelRequest(ctx, r.ID); err != nil {
		return false
	}
	s.audit(ctx, "system", action, questionDetail(r)+" reason:"+broker.Field(reason, 200))
	return true
}

// mayBeAsked reports whether the approver of a question may still decide its
// call and is still who they proved to be: a live user who may approve, in
// one of the rule's groups, not excluded by four-eyes, not unproven where
// the proof is required, and still holding, as proven, the subject the
// question names. An error is the store's: nothing is concluded from it.
func (s *Server) mayBeAsked(ctx context.Context, p *store.ParkedCall, r *store.BackchannelRequest) (bool, string, error) {
	u, err := s.store.GetUserByName(ctx, r.Approver)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return false, "approver-gone", nil
	case err != nil:
		return false, "", err
	}
	account, err := s.opts.Broker.SessionAccount(ctx, p)
	if err != nil {
		return false, "", err
	}
	if len(eligibleApprovers([]store.User{*u}, p, account)) == 0 {
		return false, "approver-not-eligible", nil
	}
	switch unproven, err := s.opts.Broker.Unproven(ctx, p, u.Username); {
	case err != nil:
		return false, "", err
	case unproven:
		return false, "approver-unproven", nil
	}
	subjects, err := s.store.ListUserSubjects(ctx)
	if err != nil {
		return false, "", err
	}
	for _, b := range subjects {
		if b.UserID == u.ID && b.Issuer == r.Issuer && b.Subject == r.Subject && b.ProvenAt != nil {
			return true, "", nil
		}
	}
	return false, "binding-gone", nil
}

// backchannelStep moves one claimed question one step.
func (s *Server) backchannelStep(ctx context.Context, r *store.BackchannelRequest, now time.Time) {
	interval := max(time.Duration(r.Interval)*time.Second, time.Second)
	wait := func(d time.Duration) {
		r.NextAt = now.Add(d)
		if err := s.store.SaveBackchannelRequest(ctx, r); err != nil && !errors.Is(err, store.ErrNotFound) {
			s.log.Error("backchannel: a question could not be rescheduled; its lease decides when it is next read", "call", r.CallID, "approver", r.Approver, "err", err)
		}
	}
	// The call: one that left the queue takes its questions with it, and
	// whatever was authenticated for them is never read.
	p, err := s.store.GetParkedCall(ctx, r.CallID)
	switch {
	case errors.Is(err, store.ErrNotFound), err == nil && !now.Before(p.ExpiresAt):
		_, _ = s.store.DeleteBackchannelRequests(ctx, r.CallID)
		return
	case err != nil:
		wait(interval)
		return
	}
	// The stop holds the channel: nobody is asked and no answer is redeemed
	// while the switch is engaged, so an answer given meanwhile is read once
	// it is released.
	if on, _ := s.killSwitchEngaged(ctx); on {
		wait(interval)
		return
	}
	c, ok := s.backchannelClient(r.Issuer)
	if !ok {
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "issuer-gone")
		return
	}
	switch ok, why, err := s.mayBeAsked(ctx, p, r); {
	case err != nil:
		s.log.Error("backchannel: whether the approver may still be asked could not be read; nothing was asked or redeemed", "call", r.CallID, "approver", r.Approver, "err", err)
		wait(interval)
		return
	case !ok:
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, why)
		return
	}
	prov, err := s.backchannelProvider(ctx, c)
	if err != nil {
		s.log.Warn("backchannel: the provider's discovery could not be used", "issuer", r.Issuer, "err", err)
		wait(backchannelRetry)
		return
	}
	if r.AuthReqEnc == "" {
		s.ask(ctx, p, r, c, prov, now, wait)
		return
	}
	authReqID, err := s.vault.Decrypt(ctx, r.AuthReqEnc, store.BackchannelAAD(r.CallID, r.Approver))
	if err != nil {
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "request-unreadable")
		return
	}
	ans, err := ciba.Poll(ctx, c, prov, authReqID)
	if err != nil {
		s.log.Warn("backchannel: a poll failed; the question stands", "call", r.CallID, "approver", r.Approver, "err", err)
		wait(interval)
		return
	}
	switch ans.Status {
	case ciba.Pending:
		wait(interval)
	case ciba.SlowDown:
		// At least five seconds more, for this and every later poll (§11).
		interval = ciba.Bound(max(ans.Interval, interval+ciba.SlowDownStep))
		r.Interval = int(interval / time.Second)
		wait(interval)
	case ciba.Declined:
		// The provider says the human refused, or that it lapsed: providers
		// do not tell the two apart. The question ends; the call waits on.
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "declined")
	case ciba.Over:
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "provider:"+ans.Code)
	case ciba.Answered:
		s.answered(ctx, r, c, authReqID, ans.IDToken)
	}
}

// ask puts one question to the provider. The approver's authenticator must
// hold no other; the question never outlives the call; and one the trail
// cannot account for is taken out again, so its answer is never read.
func (s *Server) ask(ctx context.Context, p *store.ParkedCall, r *store.BackchannelRequest, c jwtid.SignInClient, prov *ciba.Provider, now time.Time, wait func(time.Duration)) {
	switch err := s.store.BeginBackchannelAsk(ctx, r.ID); {
	case errors.Is(err, store.ErrConflict):
		wait(max(time.Duration(r.Interval)*time.Second, time.Second)) // their authenticator holds another question
		return
	case err != nil:
		return
	}
	expiry := min(c.BackchannelExpiry, p.ExpiresAt.Sub(now)).Truncate(time.Second)
	if expiry < time.Second {
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "no-time-left")
		return
	}
	id := p.CallID
	if len(id) > 8 {
		id = id[:8]
	}
	// The moment before the question: the answer's token is issued after it.
	asking := time.Now().UTC().Add(-time.Second)
	asked, err := ciba.Ask(ctx, c, prov, r.Subject, ciba.BindingMessage("PAMvMCP", id, p.Agent, p.Tool), expiry)
	var refused *ciba.Refused
	switch {
	case errors.As(err, &refused):
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "provider:"+refused.Code)
		return
	case err != nil:
		s.log.Warn("backchannel: the provider could not be asked; trying again", "call", r.CallID, "approver", r.Approver, "err", err)
		wait(backchannelRetry)
		return
	}
	sealed, err := s.vault.Encrypt(ctx, asked.AuthReqID, store.BackchannelAAD(r.CallID, r.Approver))
	if err != nil {
		s.endQuestion(ctx, r, store.ActionBackchannelEnded, "request-unsealed")
		return
	}
	r.AuthReqEnc, r.Interval, r.AskedAt, r.NextAt = sealed, int(asked.Interval/time.Second), &asking, now.Add(asked.Interval)
	if until := now.Add(asked.ExpiresIn); until.Before(r.ExpiresAt) {
		r.ExpiresAt = until
	}
	if err := s.store.SaveBackchannelRequest(ctx, r); err != nil {
		// Nothing holds the request's id: its answer cannot be read.
		s.log.Error("backchannel: an acknowledged question could not be kept; its answer will not be read", "call", r.CallID, "approver", r.Approver, "err", err)
		_, _ = s.store.TakeBackchannelRequest(ctx, r.ID)
		return
	}
	if err := s.mustAudit(ctx, "system", store.ActionBackchannelAsked, questionDetail(r)+" expires_at:"+r.ExpiresAt.UTC().Format(time.RFC3339)); err != nil {
		s.log.Error("backchannel: trail unavailable; the question was withdrawn and its answer will not be read", "call", r.CallID, "approver", r.Approver, "err", err)
		_, _ = s.store.TakeBackchannelRequest(ctx, r.ID)
	}
}

// answered reads the provider's answer to a question. The ID token must be
// the provider's, for this client and this request, and name the subject the
// approver proved: then the question is taken, once across replicas, and the
// approver's decision goes through the broker as the console's does. An
// answer that is not theirs is refused, recorded and alerted, and decides
// nothing.
func (s *Server) answered(ctx context.Context, r *store.BackchannelRequest, c jwtid.SignInClient, authReqID, idToken string) {
	refuse := func(reason string) {
		if s.endQuestion(ctx, r, store.ActionBackchannelRefused, reason) {
			s.alert(ctx, store.ActionBackchannelRefused, "system", fmt.Sprintf("an answer to the question put to %s about call %s was not taken as theirs: %s", r.Approver, r.CallID, reason))
		}
	}
	if r.AskedAt == nil {
		refuse("never-asked")
		return
	}
	sub, err := s.opts.Issuers().VerifyBackchannelIDToken(ctx, idToken, r.Issuer, c.ClientID, authReqID, *r.AskedAt)
	if err != nil {
		refuse("id-token: " + err.Error())
		return
	}
	if sub != r.Subject {
		refuse("answered-by-another-subject")
		return
	}
	// The claim: whoever takes the row decides, and nobody else can.
	if _, err := s.store.TakeBackchannelRequest(ctx, r.ID); err != nil {
		return
	}
	via := viaBackchannel + " issuer:" + broker.Field(r.Issuer, 256)
	detail := fmt.Sprintf("call:%s approve:true", broker.Field(r.CallID, 64))
	pr, err := s.linkPrincipal(ctx, r.Approver)
	if err != nil {
		s.audit(ctx, r.Approver, broker.ActionApprovalRefused, detail+" reason:approver-invalid"+via)
		return
	}
	ctx = context.WithoutCancel(ctx)
	out, err := s.opts.Broker.Decide(ctx, r.CallID, approverOf(pr), true, noteBackchannel)
	s.decisionAnswer(ctx, pr.Name, r.CallID, true, out, err, via)
}

// questionsOf lists the approvers a call's questions were queued for, sorted:
// what a human reading the queue is told.
func questionsOf(rows []store.BackchannelRequest, callID string) []string {
	var out []string
	for _, r := range rows {
		if r.CallID == callID {
			out = append(out, r.Approver)
		}
	}
	sort.Strings(out)
	return out
}
