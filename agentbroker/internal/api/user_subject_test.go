package api_test

import (
	"context"
	"errors"
	"fmt"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// Phase 50. The identity provider of these tests names people by ids that
// are nobody's username, as most do.
const (
	danaSub = "00u7f3a9-dana"
	erinSub = "auth0|6a1f 'erin'"
)

// userID reads a human's id from the listing.
func (r *userRig) userID(name string) int {
	r.t.Helper()
	for _, u := range r.users() {
		if u["username"] == name {
			return int(u["id"].(float64))
		}
	}
	r.t.Fatalf("no user %s", name)
	return 0
}

func (r *userRig) users() []map[string]any {
	r.t.Helper()
	var us []map[string]any
	r.want(r.do("GET", "/api/users", adminKey, nil, &us), 200)
	return us
}

// bind binds user to sub at the rig's identity provider and returns the
// binding's id.
func (r *userRig) bind(user, sub string) int {
	r.t.Helper()
	var b map[string]any
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", r.userID(user)), adminKey, map[string]any{"issuer": r.idp.URL, "subject": sub}, &b), 201)
	if b["issuer"] != r.idp.URL || b["subject"] != sub || b["created_by"] != "admin" || int(b["user_id"].(float64)) != r.userID(user) {
		r.t.Fatalf("the binding: %v", b)
	}
	return int(b["id"].(float64))
}

// card waits for the approval card of a parked call.
func (r *userRig) card(callID string) *alert.Approval {
	r.t.Helper()
	for {
		select {
		case ev := <-r.rec.Events:
			if ev.Approval != nil && ev.Approval.CallID == callID {
				return ev.Approval
			}
		case <-time.After(3 * time.Second):
			r.t.Fatalf("no card for call %s", callID)
		}
	}
}

// linkOf is the path of the decision link a card carries for one human, ""
// when it carries none for them.
func linkOf(card *alert.Approval, user string) string {
	for _, l := range card.Approvers {
		if l.User == user {
			u, _ := url.Parse(l.URL)
			return u.RequestURI()
		}
	}
	return ""
}

func linkedTo(card *alert.Approval) string {
	var names []string
	for _, l := range card.Approvers {
		names = append(names, l.User)
	}
	return strings.Join(names, ",")
}

// TestThePersonBehindASessionByWhoTheyAre: an identity provider names dana by
// an id that is not her PAMvMCP username. Until she is bound to it she is a
// stranger to the calls she asks for and can approve one herself; once an
// administrator binds her to that (issuer, subject), the same token and the
// same request meet four-eyes: no decision link is minted for her, the queue,
// the card and the link's page say who the id is, and her approval is
// refused. A binding made while a call waits counts, on a link already in her
// hands too; a delegation carries the issuer down with the user; and policy
// and the record keep the `sub`, as they did before.
func TestThePersonBehindASessionByWhoTheyAre(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	var made struct {
		Token string `json:"token"`
	}
	r.want(r.do("POST", "/api/users", adminKey, map[string]any{"username": "erin", "role": "approver", "groups": []string{"sre-oncall"}}, &made), 201)
	erinKey := made.Token
	dana, erin := r.as(danaSub), r.as(erinSub)
	uptime := map[string]any{"target": "web", "command": "uptime"}
	restart := map[string]any{"target": "web", "command": "systemctl restart nginx"}
	tool := func(bearer, sid, name string, args map[string]any) map[string]any {
		t.Helper()
		return callResult(t, mustRPC(r.mcpHarness, bearer, sid, "tools/call", map[string]any{"name": name, "arguments": args}))
	}
	park := func(bearer, sid string, args map[string]any) string {
		t.Helper()
		res := tool(bearer, sid, "ssh_exec", args)
		if res["status"] != "pending_approval" || res["rule_id"] != "a-user-changes-with-a-second-human" {
			t.Fatalf("the call did not park: %v", res)
		}
		return res["call_id"].(string)
	}
	queued := func(key, callID string) map[string]any {
		t.Helper()
		var queue []map[string]any
		r.want(r.do("GET", "/api/approvals", key, nil, &queue), 200)
		for _, q := range queue {
			if q["call_id"] == callID {
				return q
			}
		}
		t.Fatalf("call %s is not in the queue", callID)
		return nil
	}
	danaSID := r.initialize(dana)

	// Nobody is bound. The `sub` is no username, so dana is offered a link to
	// her own call and her approval stands: what Phase 47 could not see.
	before := park(dana, danaSID, restart)
	card := r.card(before)
	if card.ForUser != danaSub || card.ForUserAccount != "" || linkedTo(card) != "bob,dana,erin" {
		t.Fatalf("before a binding: for %q (%q), links for %s", card.ForUser, card.ForUserAccount, linkedTo(card))
	}
	if q := queued(r.bob, before); q["user"] != danaSub || q["user_account"] != nil {
		t.Fatalf("the queue before a binding: %v", q)
	}
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+before+"/approve", r.dana, nil, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("dana, unbound, approving her own call: %v", decided)
	}
	ran := len(r.ssh.Commands())

	// An administrator says who that id is.
	mark := r.trailMark()
	binding := r.bind("dana", danaSub)
	for _, u := range r.users() {
		subjects, _ := u["subjects"].([]any)
		switch u["username"] {
		case "dana":
			if len(subjects) != 1 || subjects[0].(map[string]any)["subject"] != danaSub || subjects[0].(map[string]any)["issuer"] != r.idp.URL {
				t.Fatalf("dana in the listing: %v", u)
			}
		default:
			if _, has := u["subjects"]; has {
				t.Fatalf("%v is listed with subjects", u)
			}
		}
	}
	bound := r.trailAfter(mark, "admin")
	wantRow := fmt.Sprintf(`user:dana id:%d binding:%d issuer:"%s" subject:"%s"`, r.userID("dana"), binding, r.idp.URL, danaSub)
	if len(bound) != 1 || bound[0].Action != store.ActionUserSubjectBound || bound[0].Detail != wantRow {
		t.Fatalf("the trail of the binding: %+v\nwant %s", bound, wantRow)
	}

	// The same person, the same token, the same request.
	callID := park(dana, danaSID, restart)
	card = r.card(callID)
	if card.ForUser != danaSub || card.ForUserAccount != "dana" || linkedTo(card) != "bob,erin" {
		t.Fatalf("after the binding: for %q (%q), links for %s", card.ForUser, card.ForUserAccount, linkedTo(card))
	}
	if q := queued(r.bob, callID); q["user"] != danaSub || q["user_account"] != "dana" || q["owner"] != "olivia" {
		t.Fatalf("the queue: %v", q)
	}
	bobLink := linkOf(card, "bob")
	if code, page := hit(t, r.srv.URL, "GET", bobLink, nil, nil, ""); code != 200 || !strings.Contains(page, "<dt>For user</dt><dd>"+danaSub+" (PAMvMCP user dana)</dd>") {
		t.Fatalf("the link's page: %d %s", code, page)
	}
	if code, body := hit(t, r.srv.URL, "GET", bobLink, nil, nil, "application/json"); code != 200 || !strings.Contains(body, `"user":"`+danaSub+`"`) || !strings.Contains(body, `"user_account":"dana"`) {
		t.Fatalf("the link's page as JSON: %d %s", code, body)
	}
	var refusal map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.dana, nil, &refusal), 403)
	if !strings.Contains(fmt.Sprint(refusal["error"]), "nor may the user it was made for") {
		t.Fatalf("dana was told: %v", refusal)
	}
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.olivia, nil, nil), 403) // the owner, as ever
	if n := countTrail(t, r.st, "dana", broker.ActionApprovalRefused, "reason:four-eyes"); n != 1 {
		t.Fatalf("%d four-eyes refusals under dana, want 1", n)
	}
	if n := len(r.ssh.Commands()); n != ran {
		t.Fatalf("the host ran %d commands while only dana and the owner had tried", n-ran)
	}
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, map[string]any{"reason": "change window"}, &decided), 200)
	if decided["status"] != "executed" || decided["user"] != danaSub {
		t.Fatalf("bob's decision: %v", decided)
	}
	// The record keeps the `sub`: every row of the call is for that id, and
	// none carries the issuer or an account (dana appears once, as the
	// decider who was refused).
	rows := chainOf(t, r.mcpHarness, callID)
	want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalRefused, broker.ActionApprovalRefused, broker.ActionApprovalGranted,
		broker.ActionToolCallRequested, broker.ActionToolCallExecuted}, " ")
	if got := actionsOf(rows); got != want {
		t.Fatalf("rows of the call:\n got %s\nwant %s", got, want)
	}
	for _, ev := range rows {
		f := broker.ParseFields(ev.Detail)
		if _, has := f["user_account"]; has || f["user"] != danaSub || strings.Contains(ev.Detail, r.idp.URL) || strings.Contains(ev.Detail, `user:"dana"`) {
			t.Fatalf("a row of the call: %+v", ev)
		}
	}
	if f := broker.ParseFields(rows[1].Detail); f["decider"] != "dana" || f["reason"] != "four-eyes" {
		t.Fatalf("the refusal's row: %+v", rows[1])
	}
	// And policy reads the `sub`: the rule that names dana still does not
	// match the id she signs in with.
	if res := tool(dana, danaSID, "ssh_exec", uptime); res["status"] != "pending_approval" || res["rule_id"] != "a-user-changes-with-a-second-human" {
		t.Fatalf("policy after the binding: %v", res)
	}

	// A binding made while a call waits counts, on a link already issued too.
	erinSID := r.initialize(erin)
	waiting := park(erin, erinSID, restart)
	card = r.card(waiting)
	erinLink := linkOf(card, "erin")
	if card.ForUserAccount != "" || erinLink == "" {
		t.Fatalf("erin, unbound, got no link: %+v", card)
	}
	erinBinding := r.bind("erin", erinSub)
	if q := queued(r.bob, waiting); q["user_account"] != "erin" {
		t.Fatalf("the queue after a binding made meanwhile: %v", q)
	}
	if code, body := hit(t, r.srv.URL, "POST", erinLink, url.Values{"decision": {"approve"}}, nil, ""); code != 403 || !strings.Contains(body, "nor may the user it was made for") {
		t.Fatalf("erin's link after her binding: %d %s", code, body)
	}
	r.want(r.do("POST", "/api/approvals/"+waiting+"/approve", erinKey, nil, nil), 403)
	if n := len(r.ssh.Commands()); n != ran+1 {
		t.Fatalf("the host ran %d commands, want the one bob approved", n-ran)
	}
	// Taking the binding away makes her a stranger to that id again, and the
	// trail says who did it and whose binding it was.
	mark = r.trailMark()
	var gone map[string]any
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", r.userID("erin"), erinBinding), adminKey, nil, &gone), 200)
	if gone["user"] != "erin" || gone["unbound"].(map[string]any)["subject"] != erinSub {
		t.Fatalf("the unbinding answered: %v", gone)
	}
	unbound := r.trailAfter(mark, "admin")
	if len(unbound) != 1 || unbound[0].Action != store.ActionUserSubjectUnbound || broker.ParseFields(unbound[0].Detail)["subject"] != erinSub ||
		!strings.HasSuffix(unbound[0].Detail, `bound_by:"admin"`) || !strings.HasPrefix(unbound[0].Detail, "user:erin ") {
		t.Fatalf("the trail of the unbinding: %+v", unbound)
	}
	r.want(r.do("POST", "/api/approvals/"+waiting+"/approve", erinKey, nil, &decided), 200)
	if decided["status"] != "executed" {
		t.Fatalf("erin, unbound again: %v", decided)
	}

	// A delegation carries the issuer with the user: the child's call is
	// dana's, and she may not approve it either.
	del := tool(dana, danaSID, "delegate", map[string]any{"agent": "worker", "minutes": 4, "tools": []string{"ssh_exec"}})
	if del["status"] != "executed" {
		t.Fatalf("delegate: %v", del)
	}
	child := del["result"].(map[string]any)["token"].(string)
	childCall := call(r.mcpHarness, child, "ssh_exec", restart)
	if childCall["status"] != "pending_approval" {
		t.Fatalf("the child's change: %v", childCall)
	}
	childID := childCall["call_id"].(string)
	if c := r.card(childID); c.ForUser != danaSub || c.ForUserAccount != "dana" || linkedTo(c) != "bob,erin" || c.ActorChain != "copilot>worker" {
		t.Fatalf("the child's card: %+v", c)
	}
	r.want(r.do("POST", "/api/approvals/"+childID+"/approve", r.dana, nil, nil), 403)
	r.want(r.do("POST", "/api/approvals/"+childID+"/approve", r.bob, nil, nil), 200)
	var dels []map[string]any
	r.want(r.do("GET", "/api/delegations", adminKey, nil, &dels), 200)
	if len(dels) != 1 || dels[0]["session_user"] != danaSub || dels[0]["session_user_issuer"] != r.idp.URL {
		t.Fatalf("delegations: %v", dels)
	}

	// A deleted human's bindings go with them, on the record: the id is
	// nobody's again.
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d", r.userID("dana")), adminKey, nil, nil), 200)
	if n := countTrail(t, r.st, "admin", "user.delete", "user:dana role:approver") + countTrail(t, r.st, "admin", "user.delete", "subjects_unbound:1"); n != 2 {
		t.Fatalf("the deletion's row does not say a binding ended with it")
	}
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d", r.userID("erin")), adminKey, nil, nil), 200) // bound to nothing by now
	if n := countTrail(t, r.st, "admin", "user.delete", "subjects_unbound"); n != 1 {
		t.Fatalf("%d deletions name bindings, want dana's alone", n)
	}
	last := park(dana, danaSID, restart)
	if c := r.card(last); c.ForUser != danaSub || c.ForUserAccount != "" {
		t.Fatalf("after dana was deleted: for %q (%q)", c.ForUser, c.ForUserAccount)
	}
	for _, u := range r.users() {
		if _, has := u["subjects"]; has {
			t.Fatalf("a binding outlived its human: %v", u)
		}
	}
}

// TestWhatABindingMayBe: only an administrator binds; the issuer must be one
// this server takes users' tokens from; the subject is held to what a token's
// `sub` is held to and taken byte for byte; one (issuer, subject) names one
// human; and a binding is removed only as its own user's.
func TestWhatABindingMayBe(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	dana, bob := r.userID("dana"), r.userID("bob")
	path := func(user int) string { return fmt.Sprintf("/api/users/%d/subjects", user) }
	post := func(key string, user int, body any) (int, string) {
		t.Helper()
		var e map[string]any
		resp := r.do("POST", path(user), key, body, &e)
		return resp.StatusCode, fmt.Sprint(e["error"])
	}
	for name, c := range map[string]struct {
		body any
		code int
		says string
	}{
		"nothing":                 {map[string]any{}, 400, "required"},
		"no subject":              {map[string]any{"issuer": r.idp.URL}, 400, "required"},
		"no issuer":               {map[string]any{"subject": danaSub}, 400, "required"},
		"a control character":     {map[string]any{"issuer": r.idp.URL, "subject": "dana\nrole:admin"}, 400, "control character"},
		"a pasted space":          {map[string]any{"issuer": r.idp.URL, "subject": danaSub + " "}, 400, "matched exactly"},
		"too long":                {map[string]any{"issuer": r.idp.URL, "subject": strings.Repeat("s", jwtid.MaxUserLen+1)}, 400, "at most 255"},
		"an oversized issuer":     {map[string]any{"issuer": "https://" + strings.Repeat("i", 2100), "subject": danaSub}, 400, "too long"},
		"a workload issuer":       {map[string]any{"issuer": r.sa.URL, "subject": danaSub}, 409, "delegation: user"},
		"an issuer nobody trusts": {map[string]any{"issuer": "https://elsewhere.example", "subject": danaSub}, 409, "delegation: user"},
		"the issuer, nearly":      {map[string]any{"issuer": r.idp.URL + "/", "subject": danaSub}, 409, "delegation: user"},
		"an unknown field":        {map[string]any{"issuer": r.idp.URL, "subject": danaSub, "user": "bob"}, 400, ""},
	} {
		if code, msg := post(adminKey, dana, c.body); code != c.code || !strings.Contains(msg, c.says) {
			t.Fatalf("%s: %d %s", name, code, msg)
		}
	}
	if code, _ := post(adminKey, 987654, map[string]any{"issuer": r.idp.URL, "subject": danaSub}); code != 404 {
		t.Fatalf("a user that does not exist: %d", code)
	}
	// Managing humans is an administrator's: an approver binds nobody, least
	// of all themself away from four-eyes.
	if code, _ := post(r.bob, bob, map[string]any{"issuer": r.idp.URL, "subject": "someone-else"}); code != 403 {
		t.Fatalf("an approver bound a subject: %d", code)
	}
	if subjects, _ := r.st.ListUserSubjects(t.Context()); len(subjects) != 0 {
		t.Fatalf("a refused binding was stored: %+v", subjects)
	}

	// A human may hold several subjects; one subject names one human.
	first, second := r.bind("dana", danaSub), r.bind("dana", "dana@example.com")
	if code, msg := post(adminKey, bob, map[string]any{"issuer": r.idp.URL, "subject": danaSub}); code != 409 || !strings.Contains(msg, "already bound to user dana") {
		t.Fatalf("a subject bound twice: %d %s", code, msg)
	}
	if code, msg := post(adminKey, dana, map[string]any{"issuer": r.idp.URL, "subject": danaSub}); code != 409 || !strings.Contains(msg, "already bound to user dana") {
		t.Fatalf("a subject bound to the same human twice: %d %s", code, msg)
	}
	// Byte for byte: another case is another subject, and bob may have it.
	other := r.bind("bob", strings.ToUpper(danaSub))

	// Removed only as its own user's.
	del := func(key string, user int, sid any) int {
		t.Helper()
		return r.do("DELETE", fmt.Sprintf("%s/%v", path(user), sid), key, nil, nil).StatusCode
	}
	for name, got := range map[string]int{
		"another user's binding":   del(adminKey, bob, first),
		"a binding that is not":    del(adminKey, dana, 987654),
		"a user that is not":       del(adminKey, 987654, first),
		"an id that is not one":    del(adminKey, dana, "x"),
		"an approver":              del(r.bob, dana, first),
		"an approver, their own":   del(r.bob, bob, other),
		"a negative binding":       del(adminKey, dana, -1),
		"no credentials whatever":  del("", dana, first),
		"an auditor would be, too": del(r.olivia, dana, second),
	} {
		want := map[string]int{"an id that is not one": 400, "a negative binding": 400, "an approver": 403, "an approver, their own": 403, "no credentials whatever": 401, "an auditor would be, too": 403}[name]
		if want == 0 {
			want = 404
		}
		if got != want {
			t.Fatalf("deleting %s: %d, want %d", name, got, want)
		}
	}
	if subjects, _ := r.st.ListUserSubjects(t.Context()); len(subjects) != 3 {
		t.Fatalf("a refused unbinding removed something: %+v", subjects)
	}
	if got := del(adminKey, dana, first); got != 200 {
		t.Fatalf("the unbinding: %d", got)
	}
	if got := del(adminKey, dana, first); got != 404 {
		t.Fatalf("the unbinding, again: %d", got)
	}
	// The subject is free: bob may be bound to it now.
	r.bind("bob", danaSub)
}

// subjectTrailDown refuses the two rows a binding writes, as a trail that is
// down would.
type subjectTrailDown struct{ *memstore.Memstore }

func (d subjectTrailDown) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionUserSubjectBound || e.Action == store.ActionUserSubjectUnbound {
		return fmt.Errorf("trail down")
	}
	return d.Memstore.AppendAudit(ctx, e)
}

// TestBindingIsRecordedOrItIsNot: a binding the trail cannot record does not
// stand, and one it cannot record the end of is kept. Both change who may
// approve, so neither happens off the record.
func TestBindingIsRecordedOrItIsNot(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	jv, err := jwtid.New([]jwtid.Issuer{{Issuer: r.idp.URL, JWKSURL: r.idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser}})
	if err != nil {
		t.Fatal(err)
	}
	s, err := api.New(subjectTrailDown{r.st}, r.vault, r.resolver, api.Options{Version: "test", Agents: r.verifier, Broker: newBrokerOver(t, r.st, userPolicy),
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SSH: sshexec.Config{Timeout: 5 * time.Second}, Issuers: func() *jwtid.Verifier { return jv }})
	if err != nil {
		t.Fatal(err)
	}
	hs := httptest.NewServer(s.Handler())
	t.Cleanup(hs.Close)
	down := &mcpHarness{harness: &harness{t: t, srv: hs, st: r.st}}
	dana := r.userID("dana")

	var e map[string]any
	down.want(down.do("POST", fmt.Sprintf("/api/users/%d/subjects", dana), adminKey, map[string]any{"issuer": r.idp.URL, "subject": danaSub}, &e), 503)
	if !strings.Contains(fmt.Sprint(e["error"]), "nothing was bound") {
		t.Fatalf("the administrator was told: %v", e)
	}
	if _, err := r.st.UserBySubject(t.Context(), r.idp.URL, danaSub); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an unrecorded binding stands: %v", err)
	}

	id := r.bind("dana", danaSub)
	down.want(down.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", dana, id), adminKey, nil, &e), 503)
	if !strings.Contains(fmt.Sprint(e["error"]), "the binding was kept") {
		t.Fatalf("the administrator was told: %v", e)
	}
	u, err := r.st.UserBySubject(t.Context(), r.idp.URL, danaSub)
	if err != nil || u.Username != "dana" {
		t.Fatalf("a binding whose end went unrecorded is gone: %+v %v", u, err)
	}
	if subjects, _ := r.st.ListUserSubjects(t.Context()); len(subjects) != 1 || subjects[0].CreatedBy != "admin" {
		t.Fatalf("the binding that was kept: %+v", subjects)
	}
}

// whoIsDown is an approval store that, while down, cannot say who a
// session's user is. Everything else it does.
type whoIsDown struct {
	*memstore.Memstore
	down *atomic.Bool
}

func (w whoIsDown) UserBySubject(ctx context.Context, issuer, subject string) (*store.User, error) {
	if w.down.Load() {
		return nil, errors.New("store unreachable")
	}
	return w.Memstore.UserBySubject(ctx, issuer, subject)
}

// TestNobodyIsWavedThroughUnresolved: while the store cannot say who a
// session's user is, no decision link is minted, the queue is not shown as if
// it were whole, and a decision is refused and takes nothing: the call is
// still waiting when the store answers again, and four-eyes then holds.
func TestNobodyIsWavedThroughUnresolved(t *testing.T) {
	r := newUserRig(t)
	r.inventory()
	down := &atomic.Bool{}
	r.broker.WithApproval(whoIsDown{r.st, down}, r.vault, time.Hour)
	r.bind("dana", danaSub)
	dana := r.as(danaSub)
	restart := map[string]any{"target": "web", "command": "systemctl restart nginx"}

	down.Store(true)
	parked := call(r.mcpHarness, dana, "ssh_exec", restart)
	if parked["status"] != "pending_approval" {
		t.Fatalf("the call did not park: %v", parked)
	}
	callID := parked["call_id"].(string)
	if card := r.card(callID); card.ForUser != danaSub || card.ForUserAccount != "" || len(card.Approvers) != 0 {
		t.Fatalf("a card minted links without knowing whose call it is: %+v", card)
	}
	if n := countTrail(t, r.st, "system", store.ActionApprovalLinksIssued, callID); n != 0 {
		t.Fatalf("%d issues of links recorded", n)
	}
	if n, err := r.st.DeleteApprovalLinks(t.Context(), callID); err != nil || n != 0 {
		t.Fatalf("%d links were stored (%v)", n, err)
	}
	r.want(r.do("GET", "/api/approvals", r.bob, nil, nil), 500)
	var e map[string]any
	for _, key := range []string{r.dana, r.bob} {
		r.want(r.do("POST", "/api/approvals/"+callID+"/approve", key, nil, &e), 503)
		if !strings.Contains(fmt.Sprint(e["error"]), "nothing was decided and the call is still waiting") {
			t.Fatalf("the approver was told: %v", e)
		}
	}
	if n := len(r.ssh.Commands()); n != 0 {
		t.Fatalf("the host ran %d commands", n)
	}
	if _, err := r.st.GetParkedCall(t.Context(), callID); err != nil {
		t.Fatalf("the call is no longer waiting: %v", err)
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalRefused, "reason:four-eyes-unchecked"); n != 1 {
		t.Fatalf("%d refusals recorded for bob, want 1", n)
	}

	down.Store(false)
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.dana, nil, nil), 403)
	var decided map[string]any
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.bob, nil, &decided), 200)
	if decided["status"] != "executed" || len(r.ssh.Commands()) != 1 {
		t.Fatalf("once the store answered: %v", decided)
	}
	rows := actionsOf(chainOf(t, r.mcpHarness, callID))
	if want := strings.Join([]string{broker.ActionToolCallPending, broker.ActionApprovalRefused, broker.ActionApprovalRefused, broker.ActionApprovalRefused,
		broker.ActionApprovalGranted, broker.ActionToolCallRequested, broker.ActionToolCallExecuted}, " "); rows != want {
		t.Fatalf("rows of the call:\n got %s\nwant %s", rows, want)
	}
}
