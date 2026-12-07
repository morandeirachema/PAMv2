package api

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Approval channels (Phase 38). With PAM_APPROVAL_LINKS on, a parked call's
// alert carries one signed, single-use decision link per human the rule names
// (never an owner of the call), so an approver decides from Slack, Teams or a
// relay's direct message instead of the console:
//
//	<PAM_PUBLIC_URL>/api/approvals/<call>/decide?t=pal1.<nonce>.<mac>
//
// The token is the credential. Its MAC (HMAC-SHA256 under a key derived from
// the chain key under custody, with its own label) binds it to the call in
// the path; its SHA-256 is the store row that binds it to one human and the
// call's window and that one conditional UPDATE spends. A GET only shows the
// call and a form — a chat client's link preview can never decide — and the
// POST decides through the broker's own Decide, so every gate the console
// applies (the approver still a live user who may approve and is in one of the
// rule's groups, four-eyes over every owner, the agent revalidated, the kill
// switch) applies at the moment of the click. A forged, unknown, spent or
// expired link, or one for a call no longer waiting, is the same 404; it counts
// against the client address like a failed authentication and is recorded as
// approval.link_refused, at most once a minute per address.

const (
	linkPrefix = "pal1"
	// linkLabel separates the link MAC from every other use of the derived key.
	linkLabel = "pamvmcp-approval-link"
	// maxLinkReason bounds the reason an approver types.
	maxLinkReason = 500
	// linkArgsSummary bounds the arguments a card and the page show.
	linkArgsSummary = 300
	// planStepSummary bounds each step of a plan a card and the page show
	// (Phase 58); the queue shows every step whole.
	planStepSummary = 200
	linkInvalidMsg  = "this decision link is not valid: it was used, it expired, or the call is no longer waiting; decide in the console"
)

// approvalLinkRoutes registers the link endpoints on the administration mux.
// They carry no authz: the token in the query is the credential.
func (s *Server) approvalLinkRoutes() {
	if !s.opts.ApprovalLinks {
		return
	}
	s.mux.HandleFunc("GET /api/approvals/{id}/decide", s.linkPage)
	s.mux.HandleFunc("POST /api/approvals/{id}/decide", s.linkDecide)
}

func (s *Server) linkMAC(callID, nonce string) []byte {
	m := hmac.New(sha256.New, s.opts.ApprovalLinkKey)
	m.Write([]byte(linkLabel + "\x00" + callID + "\x00" + nonce))
	return m.Sum(nil)
}

// newLinkToken mints a token for one call: 32 random bytes and their MAC.
func (s *Server) newLinkToken(callID string) string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	nonce := base64.RawURLEncoding.EncodeToString(b)
	return linkPrefix + "." + nonce + "." + base64.RawURLEncoding.EncodeToString(s.linkMAC(callID, nonce))
}

// linkSigned checks a presented token's MAC against the call in the path, in
// constant time; a token for another call, or one PAMvMCP never minted, fails
// here before the store is asked anything.
func (s *Server) linkSigned(callID, token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || parts[0] != linkPrefix || len(parts[1]) != 43 || len(parts[2]) != 43 {
		return false
	}
	mac, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	return hmac.Equal(mac, s.linkMAC(callID, parts[1]))
}

func (s *Server) linkURL(callID, token string) string {
	return strings.TrimRight(s.opts.PublicURL, "/") + "/api/approvals/" + url.PathEscape(callID) + "/decide?t=" + url.QueryEscape(token)
}

// eligibleApprovers names the humans a parked call's rule admits by name,
// role or group, who hold the approve capability and own no agent in the
// call: the people a link is minted for. An administrator outside the rule's
// groups may still decide, in the console; a link goes only where the rule
// points. Sorted, so replicas and retries agree.
func eligibleApprovers(users []store.User, p *store.ParkedCall, account string) []string {
	var out []string
	for _, u := range users {
		role, err := auth.ParseRole(u.Role)
		if err != nil {
			continue
		}
		pr := &auth.Principal{Name: u.Username, Role: role, Groups: u.Groups}
		if !pr.Can(auth.CapApprove) {
			continue
		}
		// Nor to the human the call was made for (Phase 47), by the name in
		// the token or by the binding of who they are (account, Phase 50):
		// Decide refuses them as it refuses an owner, through the same
		// broker.Excluded, so a link would be one that cannot decide.
		if broker.Excluded(p, account, u.Username) {
			continue
		}
		if !slices.ContainsFunc(auth.ApproverNames(pr), func(g string) bool { return slices.Contains(p.Approvers, g) }) {
			continue
		}
		out = append(out, u.Username)
	}
	sort.Strings(out)
	return out
}

// eligibleNow names the humans a parked call may be put to, by a decision
// link (Phase 38) or on their authenticator (Phase 67): eligibleApprovers as
// the store stands now. Who the call was made for decides who is left out
// (Phase 50), and an issuer that requires proven approvers leaves out whoever
// has proven no subject at it (Phase 52), through the Unproven that Decide
// asks. A lookup that fails names nobody and is an error: the call is still
// decided from the queue, through a Decide that checks again.
func (s *Server) eligibleNow(ctx context.Context, p *store.ParkedCall) ([]string, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, fmt.Errorf("listing users: %w", err)
	}
	account, err := s.opts.Broker.SessionAccount(ctx, p)
	if err != nil {
		return nil, fmt.Errorf("the session user's binding: %w", err)
	}
	names := eligibleApprovers(users, p, account)
	kept := names[:0]
	for _, n := range names {
		unproven, err := s.opts.Broker.Unproven(ctx, p, n)
		if err != nil {
			return nil, fmt.Errorf("whether an approver has proven a subject: %w", err)
		}
		if !unproven {
			kept = append(kept, n)
		}
	}
	return kept, nil
}

// argsSummary is a parked call's arguments as a card and the page show them:
// compact JSON, scrubbed by the redaction set in force, bounded.
func (s *Server) argsSummary(raw json.RawMessage) string {
	return s.argsSummaryN(raw, linkArgsSummary)
}

// argsSummaryN is argsSummary bounded to n runes.
func (s *Server) argsSummaryN(raw json.RawMessage, n int) string {
	var v any
	text := string(raw)
	if json.Unmarshal(raw, &v) == nil {
		if b, err := json.Marshal(v); err == nil {
			text = string(b)
		}
	}
	if s.opts.Broker != nil {
		text, _ = s.opts.Broker.RedactSet().ScrubString(text, nil)
	}
	return clipRunes(text, n)
}

// planCard is a parked plan as a card and the link's page show it (Phase
// 58): its purpose in the agent's words, its window, and every step, each
// scrubbed and bounded. nil for any other call, and for a plan that cannot
// be read (logged; the arguments, which hold every step, are shown instead).
func (s *Server) planCard(ctx context.Context, p *store.ParkedCall) *alert.Plan {
	if p.Tool != broker.PlanTool {
		return nil
	}
	v, err := s.opts.Broker.PlanOf(ctx, p.CallID)
	if err != nil {
		s.log.Error("approvals: a parked plan could not be read; shown as its arguments", "call", p.CallID, "err", err)
		return nil
	}
	purpose, _ := s.opts.Broker.RedactSet().ScrubString(v.Purpose, nil)
	c := &alert.Plan{Purpose: clipRunes(purpose, 500), Minutes: v.Minutes, Steps: make([]alert.PlanStep, 0, len(v.Steps))}
	for _, st := range v.Steps {
		raw, _ := json.Marshal(st.Args)
		c.Steps = append(c.Steps, alert.PlanStep{Tool: st.Tool, Args: s.argsSummaryN(raw, planStepSummary), NeedsApproval: st.NeedsApproval})
	}
	return c
}

func clipRunes(s string, n int) string {
	s = strings.ToValidUTF8(s, "�")
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n-1]) + "…"
}

// pendingEvent is the alert for a parked call: the line it has always been
// and, when the deployment renders cards or mints links, the call itself and
// one link per eligible human.
func (s *Server) pendingEvent(ctx context.Context, id *agentid.Identity, out broker.Outcome) alert.Event {
	ev := alert.Event{Type: "broker.approval.pending", Actor: id.AgentName, Time: time.Now().UTC(),
		Detail: fmt.Sprintf("agent %s (owner %s) requests %s, call %s", id.AgentName, id.OnBehalfOf, out.Tool, out.CallID)}
	if !s.opts.ApprovalLinks && !s.opts.AlertCards {
		return ev
	}
	p, err := s.store.GetParkedCall(ctx, out.CallID)
	if err != nil {
		return ev
	}
	ev.Approval = &alert.Approval{
		CallID: p.CallID, Agent: p.Agent, Owner: p.Owner, ForUser: p.SessionUser, ForUserAccount: s.sessionAccount(ctx, p), ActorChain: p.ActorChain, Tool: p.Tool,
		Args: s.argsSummary(p.Args), Rule: p.RuleID, Reason: p.Reason, ExpiresAt: p.ExpiresAt,
		AgentPurpose: s.agentPurpose(ctx, p.Agent), Plan: s.planCard(ctx, p),
	}
	if s.opts.ApprovalLinks {
		ev.Approval.Approvers, ev.Approval.More = s.mintLinks(ctx, p)
	}
	return ev
}

// mintLinks stores one link per eligible human (at most alert.MaxLinks) and
// records the issue FAIL-CLOSED: links the trail cannot account for are
// deleted again and the card goes out without them, so every decision link in
// existence has an approval.links_issued row naming who holds it.
func (s *Server) mintLinks(ctx context.Context, p *store.ParkedCall) ([]alert.ApproverLink, int) {
	names, err := s.eligibleNow(ctx, p)
	if err != nil {
		s.log.Error("approval links: who may decide the call could not be read; card sent without links", "call", p.CallID, "err", err)
		return nil, 0
	}
	more := 0
	if len(names) > alert.MaxLinks {
		more, names = len(names)-alert.MaxLinks, names[:alert.MaxLinks]
	}
	if len(names) == 0 {
		return nil, more
	}
	links := make([]alert.ApproverLink, 0, len(names))
	for _, n := range names {
		tok := s.newLinkToken(p.CallID)
		if err := s.store.CreateApprovalLink(ctx, &store.ApprovalLink{JTI: auth.TokenHash(tok), CallID: p.CallID, Approver: n, ExpiresAt: p.ExpiresAt}); err != nil {
			s.log.Error("approval links: storing a link failed; card sent without links", "call", p.CallID, "err", err)
			_, _ = s.store.DeleteApprovalLinks(ctx, p.CallID)
			return nil, 0
		}
		links = append(links, alert.ApproverLink{User: n, URL: s.linkURL(p.CallID, tok)})
	}
	detail := fmt.Sprintf("call:%s approvers:%s more:%d expires_at:%s", broker.Field(p.CallID, 64),
		broker.Field(strings.Join(names, ","), 1024), more, p.ExpiresAt.UTC().Format(time.RFC3339))
	if err := s.mustAudit(ctx, "system", store.ActionApprovalLinksIssued, detail); err != nil {
		s.log.Error("approval links: trail unavailable; links withdrawn, card sent without them", "call", p.CallID, "err", err)
		_, _ = s.store.DeleteApprovalLinks(ctx, p.CallID)
		return nil, 0
	}
	return links, more
}

// forgetLinks drops a call's remaining links once it left the queue; best
// effort, as a link for a call that is not parked is refused anyway.
func (s *Server) forgetLinks(ctx context.Context, callID string) {
	// And the questions put to approvers' authenticators (Phase 67).
	s.forgetQuestions(ctx, callID)
	if !s.opts.ApprovalLinks {
		return
	}
	if _, err := s.store.DeleteApprovalLinks(ctx, callID); err != nil {
		s.log.Warn("approval links: dropping a decided call's links failed; they expire with it", "call", callID, "err", err)
	}
}

// SweepApprovalLinks deletes links past their expiry; main's minute ticker
// calls it beside the other sweeps. Nothing is audited: the parked call's own
// expiry is, and an expired link was already refused before any sweep.
func SweepApprovalLinks(ctx context.Context, st store.Store, now time.Time) (int, error) {
	return st.SweepApprovalLinks(ctx, now)
}

// --- the endpoints ---

// linkRefusalMemo throttles approval.link_refused rows per client address.
type linkRefusalMemo struct {
	mu   sync.Mutex
	last map[string]time.Time
}

func (m *linkRefusalMemo) due(ip string, now time.Time) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.last == nil {
		m.last = map[string]time.Time{}
	}
	if t, ok := m.last[ip]; ok && now.Sub(t) < time.Minute {
		return false
	}
	if len(m.last) >= 4096 {
		for k, t := range m.last {
			if now.Sub(t) >= time.Minute {
				delete(m.last, k)
			}
		}
	}
	m.last[ip] = now
	return true
}

// openedLink is a link that verified, is spendable, and names a call still
// waiting.
type openedLink struct {
	link   *store.ApprovalLink
	parked *store.ParkedCall
	token  string
}

// openLink applies every check a link must pass before anything is shown or
// decided. Each failure is the same 404 (the reason goes to the trail only).
func (s *Server) openLink(w http.ResponseWriter, r *http.Request) (*openedLink, bool) {
	ctx, now, ip := r.Context(), time.Now().UTC(), s.clientIP(r)
	if s.opts.AuthFailures.Exceeded(ip) {
		s.linkError(w, r, http.StatusTooManyRequests, "too many failed attempts; slow down")
		return nil, false
	}
	callID, tok := r.PathValue("id"), r.URL.Query().Get("t")
	reason := "bad-signature"
	if len(callID) <= 64 && s.linkSigned(callID, tok) {
		reason = "unknown-expired-or-spent"
		if l, err := s.store.PeekApprovalLink(ctx, auth.TokenHash(tok), now); err == nil && l.CallID == callID {
			reason = "call-not-pending"
			if p, err := s.store.GetParkedCall(ctx, callID); err == nil && now.Before(p.ExpiresAt) {
				return &openedLink{link: l, parked: p, token: tok}, true
			}
			s.forgetLinks(ctx, callID)
		}
	}
	s.opts.AuthFailures.Allow(ip) // counts the failure, as authz does
	s.linkRefused(ctx, ip, callID, reason)
	s.linkError(w, r, http.StatusNotFound, linkInvalidMsg)
	return nil, false
}

func (s *Server) linkRefused(ctx context.Context, ip, callID, reason string) {
	if !s.linkMemo.due(ip, time.Now()) {
		return
	}
	s.audit(ctx, "anonymous", store.ActionApprovalLinkRefused, fmt.Sprintf("call:%s ip:%s reason:%s", broker.Field(callID, 64), broker.Field(ip, 64), reason))
}

// linkView is what the page (or a JSON client) is shown of the call.
type linkView struct {
	CallID   string `json:"call_id"`
	Approver string `json:"approver"`
	Agent    string `json:"agent"`
	Owner    string `json:"owner"`
	// User is the human behind the session that parked the call (Phase 47):
	// whoever decides from the link reads for whom, as in the queue and on
	// the card (gap G58).
	User string `json:"user,omitempty"`
	// UserAccount is the PAMvMCP human bound to that user, when there is one
	// (Phase 50): who an opaque `sub` is.
	UserAccount string    `json:"user_account,omitempty"`
	ActorChain  string    `json:"actor_chain,omitempty"`
	Tool        string    `json:"tool"`
	Args        string    `json:"args"`
	Rule        string    `json:"rule,omitempty"`
	Reason      string    `json:"reason,omitempty"`
	ExpiresAt   time.Time `json:"expires_at"`
	// AgentPurpose and Plan are what the card shows of them (Phase 58).
	AgentPurpose string      `json:"agent_purpose,omitempty"`
	Plan         *alert.Plan `json:"plan,omitempty"`
}

// sessionAccount is broker.SessionAccount for something a human reads (a
// card, the link's page): a resolution that fails shows no account and is
// logged. Nothing is decided on it; Decide resolves again and fails closed.
func (s *Server) sessionAccount(ctx context.Context, p *store.ParkedCall) string {
	account, err := s.opts.Broker.SessionAccount(ctx, p)
	if err != nil {
		s.log.Error("approvals: the session user's binding could not be read; shown without the account", "call", p.CallID, "err", err)
	}
	return account
}

func (s *Server) viewOf(ctx context.Context, o *openedLink) linkView {
	p := o.parked
	return linkView{CallID: p.CallID, Approver: o.link.Approver, Agent: p.Agent, Owner: p.Owner, User: p.SessionUser, ActorChain: p.ActorChain,
		UserAccount: s.sessionAccount(ctx, p),
		Tool:        p.Tool, Args: s.argsSummary(p.Args), Rule: p.RuleID, Reason: p.Reason, ExpiresAt: p.ExpiresAt,
		AgentPurpose: s.agentPurpose(ctx, p.Agent), Plan: s.planCard(ctx, p)}
}

// linkPage is the GET: the call and a form, nothing decided.
func (s *Server) linkPage(w http.ResponseWriter, r *http.Request) {
	o, ok := s.openLink(w, r)
	if !ok {
		return
	}
	v := s.viewOf(r.Context(), o)
	if wantsJSON(r) {
		noStore(w)
		writeJSON(w, http.StatusOK, map[string]any{"call": v, "decide": "POST this URL with {\"decision\": \"approve\"|\"deny\", \"reason\": \"…\"}; a denial needs a reason"})
		return
	}
	s.renderLinkPage(w, http.StatusOK, linkPageData{View: &v, Action: "decide?t=" + url.QueryEscape(o.token)})
}

type linkDecision struct {
	Decision string `json:"decision"`
	Reason   string `json:"reason"`
}

func readLinkDecision(w http.ResponseWriter, r *http.Request) (linkDecision, error) {
	var in linkDecision
	if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json") {
		if err := decodeJSON(w, r, &in); err != nil {
			return in, err
		}
	} else {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			return in, errors.New("invalid form body")
		}
		in.Decision, in.Reason = r.PostForm.Get("decision"), r.PostForm.Get("reason")
	}
	in.Reason = strings.TrimSpace(in.Reason)
	switch {
	case in.Decision != "approve" && in.Decision != "deny":
		return in, errors.New(`decision must be "approve" or "deny"`)
	case in.Decision == "deny" && in.Reason == "":
		return in, errors.New("a denial needs a reason: it is what the agent reads")
	case utf8.RuneCountInString(in.Reason) > maxLinkReason:
		return in, fmt.Errorf("the reason must be at most %d characters", maxLinkReason)
	}
	return in, nil
}

// linkDecide is the POST: the decision, taken through the broker exactly as
// the console takes it, under the human the link was minted for.
func (s *Server) linkDecide(w http.ResponseWriter, r *http.Request) {
	o, ok := s.openLink(w, r)
	if !ok {
		return
	}
	in, err := readLinkDecision(w, r)
	if err != nil {
		s.linkError(w, r, http.StatusBadRequest, err.Error())
		return
	}
	ctx, callID, approver := r.Context(), o.parked.CallID, o.link.Approver
	approve := in.Decision == "approve"
	via := " via:link"
	if in.Reason != "" {
		via += " reason:" + broker.Field(in.Reason, 160)
	}
	detail := fmt.Sprintf("call:%s approve:%t", broker.Field(callID, 64), approve)
	// The stop holds the link: nothing is spent while the switch is engaged,
	// so the human can click again once it is released (inside the window).
	if on, _ := s.killSwitchEngaged(ctx); on {
		s.audit(ctx, approver, broker.ActionApprovalRefused, detail+" reason:kill-switch"+via)
		s.linkError(w, r, http.StatusConflict, "kill switch engaged; decisions are refused until it is released")
		return
	}
	// So does a store that cannot say who the call was made for (Phase 50):
	// Decide would refuse and leave the call waiting, so the link is not
	// spent on a refusal the human can retry (gap G60).
	unread := "the user this call was made for could not be resolved"
	_, err = s.opts.Broker.SessionAccount(ctx, o.parked)
	if err == nil {
		// And whether the human may decide it unproven (Phase 52), said as
		// such when that is what could not be read (gap G67).
		if _, err = s.opts.Broker.Unproven(ctx, o.parked, approver); err != nil {
			unread = "whether you have proven an account at the issuer of the user this call was made for could not be read"
		}
	}
	if err != nil {
		s.log.Error("approval links: the session user's binding, or the approver's proof, could not be read; the link was not spent", "call", callID, "err", err)
		s.audit(ctx, approver, broker.ActionApprovalRefused, detail+" reason:four-eyes-unchecked"+via)
		s.linkError(w, r, http.StatusServiceUnavailable, unread+"; nothing was decided and the call is still waiting. This link still works: try it again in a moment")
		return
	}
	if _, err := s.store.ConsumeApprovalLink(ctx, o.link.JTI, time.Now().UTC()); err != nil {
		s.linkRefused(ctx, s.clientIP(r), callID, "spent-concurrently")
		s.linkError(w, r, http.StatusNotFound, linkInvalidMsg)
		return
	}
	p, err := s.linkPrincipal(ctx, approver)
	if err != nil {
		s.audit(ctx, approver, broker.ActionApprovalRefused, detail+" reason:approver-invalid"+via)
		s.linkError(w, r, http.StatusForbidden, "the human this link was issued to may no longer decide; use the console")
		return
	}
	out, err := s.opts.Broker.Decide(ctx, callID, approverOf(p), approve, in.Reason)
	status, msg, decided := s.decisionAnswer(ctx, p.Name, callID, approve, out, err, via)
	if decided == nil {
		if errors.Is(err, broker.ErrFourEyesUnchecked) {
			// The store failed between the check above and Decide's: the link
			// is spent and cannot be given back (gap G60).
			unread := "the user this call was made for could not be resolved"
			if errors.Is(err, broker.ErrProofUnchecked) {
				unread = "whether you have proven an account at the issuer of the user this call was made for could not be read"
			}
			msg = unread + "; nothing was decided and the call is still waiting. This link is spent: decide in the console"
		}
		s.linkError(w, r, status, msg)
		return
	}
	if wantsJSON(r) {
		noStore(w)
		writeJSON(w, http.StatusOK, decided)
		return
	}
	word := "APPROVED"
	if !approve {
		word = "DENIED"
	}
	s.renderLinkPage(w, http.StatusOK, linkPageData{Done: fmt.Sprintf("%s by %s. Call %s: %s.", word, p.Name, callID, decided.Status)})
}

// linkPrincipal is the human a link was minted for, as they are now: a live
// user whose role may approve. The groups are re-read too; Decide applies them.
func (s *Server) linkPrincipal(ctx context.Context, name string) (*auth.Principal, error) {
	u, err := s.store.GetUserByName(ctx, name)
	if err != nil {
		return nil, err
	}
	role, err := auth.ParseRole(u.Role)
	if err != nil {
		return nil, err
	}
	p := &auth.Principal{Name: u.Username, Role: role, Groups: u.Groups}
	if !p.Can(auth.CapApprove) {
		return nil, errors.New("may not approve")
	}
	return p, nil
}

// --- rendering ---

func wantsJSON(r *http.Request) bool {
	if r.Method == http.MethodPost {
		return strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "application/json")
	}
	a := strings.ToLower(r.Header.Get("Accept"))
	return strings.Contains(a, "application/json") && !strings.Contains(a, "text/html")
}

func noStore(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("X-Content-Type-Options", "nosniff")
}

func (s *Server) linkError(w http.ResponseWriter, r *http.Request, status int, msg string) {
	if wantsJSON(r) {
		noStore(w)
		writeError(w, status, msg)
		return
	}
	s.renderLinkPage(w, status, linkPageData{Error: msg})
}

type linkPageData struct {
	Nonce  string
	View   *linkView
	Action string
	Done   string
	Error  string
}

// renderLinkPage writes the one standalone page the links use: no script, no
// external resource, a style allowed by nonce, the form posting to itself.
func (s *Server) renderLinkPage(w http.ResponseWriter, status int, d linkPageData) {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	d.Nonce = base64.RawStdEncoding.EncodeToString(b)
	noStore(w)
	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Security-Policy", "default-src 'none'; style-src 'nonce-"+d.Nonce+"'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'")
	h.Set("X-Frame-Options", "DENY")
	w.WriteHeader(status)
	if err := linkPageTmpl.Execute(w, d); err != nil {
		s.log.Error("approval link page", "err", err)
	}
}

var linkPageTmpl = template.Must(template.New("link").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="referrer" content="no-referrer"><title>PAMv2 agent broker - Decide a parked call</title>
<style nonce="{{.Nonce}}">
body{background:#000;color:#3f3;font:15px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:0;padding:16px}
main{max-width:780px}h1{font-size:15px;color:#fff;margin:0 0 4px}.sub{color:#7fdbff;margin:0 0 14px}
dl{display:grid;grid-template-columns:10em 1fr;gap:2px 10px;margin:0 0 14px}dt{color:#7fdbff}dd{margin:0;word-break:break-all}
pre{white-space:pre-wrap;word-break:break-all;border:1px solid #1a6b2f;padding:8px;margin:0 0 14px}
ol{margin:0 0 14px;padding-left:2.2em;word-break:break-all}.dim{color:#1a9b3f}
label{display:block;color:#7fdbff}textarea{width:100%;box-sizing:border-box;background:#000;color:#3f3;border:1px solid #3f3;font:inherit;min-height:4em}
button{background:#000;color:#fff;border:1px solid #3f3;font:inherit;padding:4px 14px;margin:10px 10px 0 0;cursor:pointer}
.warn{color:#fd0}.err{color:#f55}.done{color:#fff}
</style></head><body><main>
<h1>PAMV2 BROKER  DECIDE PARKED CALL</h1>
{{if .Error}}<p class="err">{{.Error}}</p>
{{else if .Done}}<p class="done">{{.Done}}</p><p class="sub">This link is spent. The agent collects the outcome with its resume token.</p>
{{else}}{{with .View}}<p class="sub">You are deciding as <b>{{.Approver}}</b>. This link works once.</p>
<dl><dt>Agent</dt><dd>{{.Agent}}</dd><dt>Owner</dt><dd>{{.Owner}}</dd>{{if .User}}<dt>For user</dt><dd>{{.User}}{{if .UserAccount}} (PAMv2 user {{.UserAccount}}){{end}}</dd>{{end}}{{if .ActorChain}}<dt>Actor chain</dt><dd>{{.ActorChain}}</dd>{{end}}
<dt>Tool</dt><dd>{{.Tool}}</dd>{{if .AgentPurpose}}<dt>Registered purpose</dt><dd>"{{.AgentPurpose}}"</dd>{{end}}{{if .Rule}}<dt>Rule</dt><dd>{{.Rule}}</dd>{{end}}{{if .Reason}}<dt>Rule reason</dt><dd>{{.Reason}}</dd>{{end}}
<dt>Call</dt><dd>{{.CallID}}</dd><dt>Expires</dt><dd>{{.ExpiresAt.UTC.Format "2006-01-02 15:04:05 MST"}}</dd></dl>
{{with .Plan}}<p>Plan, in the agent's own words: "{{.Purpose}}"</p><p class="sub">For {{.Minutes}} minute(s) once approved. Each step this approval covers runs once, when the agent calls it exactly as written here, under your name.</p>
<ol>{{range .Steps}}<li>{{.Tool}} {{.Args}} <span class="dim">({{if .NeedsApproval}}this approval covers it, once{{else}}policy allows it as it is{{end}})</span></li>{{end}}</ol>{{else}}<pre>{{.Args}}</pre>{{end}}{{end}}
<form method="post" action="{{.Action}}">
<label for="reason">Reason (required to deny; the agent reads it)</label>
<textarea id="reason" name="reason" maxlength="500"></textarea>
<button type="submit" name="decision" value="approve">F6=Approve</button><button type="submit" name="decision" value="deny">F9=Deny</button>
</form><p class="warn">{{if and .View .View.Plan}}Approving opens the plan now: each step it covers runs once, with the vaulted credential, under your name, when the agent calls it.{{else}}Approving runs the call now, with the vaulted credential, under your name.{{end}}</p>{{end}}
</main></body></html>
`))
