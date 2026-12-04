package api_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 67 — approvals on the approver's phone.

const (
	phonePolicy = userPolicy + `  - id: plans
    tool: request_plan
    effect: allow
`
	bobSub = "00u-bob"
)

// phoneRig is signinRig's world with an identity provider that also offers
// backchannel authentication: olivia owns copilot, dana is the person the
// calls are made for, and bob, who has proven who he is, can be asked on his
// authenticator.
type phoneRig struct {
	*signinRig
	t0 time.Time
}

func newPhoneRig(t *testing.T, bc *jwtid.Backchannel) *phoneRig {
	t.Helper()
	r := &phoneRig{signinRig: newSigninRigOf(t, phonePolicy, &jwtid.SignIn{Backchannel: bc}, nil)}
	r.idp.Backchannel()
	r.prove(r.keys["bob"], bobSub)
	r.prove(r.keys["olivia"], "00u-olivia")
	r.prove(r.keys["dana"], danaSub)
	// The rig's clock starts a little ahead of the wall's, so a question
	// queued by a call the test has just parked is due at its first tick.
	r.t0 = time.Now().UTC().Add(3 * time.Second).Truncate(time.Millisecond)
	return r
}

// ask parks a call for dana: its id and the agent's resume token.
func (r *phoneRig) ask() (string, string) {
	r.t.Helper()
	res := call(r.mcpHarness, r.session(danaSub), "ssh_exec", map[string]any{"target": "web", "command": "systemctl restart nginx"})
	if res["status"] != "pending_approval" {
		r.t.Fatalf("the call did not park: %v", res)
	}
	return res["call_id"].(string), res["resume_token"].(string)
}

// tick moves the questions due after d of the rig's clock one step.
func (r *phoneRig) tick(d time.Duration) int {
	r.t.Helper()
	n, err := r.server.TickBackchannel(context.Background(), r.t0.Add(d))
	if err != nil {
		r.t.Fatal(err)
	}
	return n
}

func (r *phoneRig) rows() []store.BackchannelRequest {
	r.t.Helper()
	rows, err := r.st.ListBackchannelRequests(context.Background())
	if err != nil {
		r.t.Fatal(err)
	}
	return rows
}

// asked parks a call and has the provider asked about it: the call, the
// agent's token and the provider's question.
func (r *phoneRig) asked(at time.Duration) (string, string, jwtidtest.Question) {
	r.t.Helper()
	before := len(r.idp.Questions())
	callID, token := r.ask()
	r.tick(at)
	qs := r.idp.Questions()
	if len(qs) != before+1 {
		r.t.Fatalf("the provider holds %d questions, %d before the call", len(qs), before)
	}
	return callID, token, qs[len(qs)-1]
}

func (r *phoneRig) polls(id string) int {
	for _, q := range r.idp.Questions() {
		if q.ID == id {
			return q.Polls
		}
	}
	return -1
}

func (r *phoneRig) collect(token string) map[string]any {
	r.t.Helper()
	return call(r.mcpHarness, r.session(danaSub), "collect_result", map[string]any{"resume_token": token})
}

func (r *phoneRig) trail(action, contains string) int {
	r.t.Helper()
	return countTrail(r.t, r.st, "system", action, contains)
}

// TestApprovalOnThePhone: a parked call is put to the human who may decide
// it and has proven who they are, on their authenticator, by the subject
// they proved; never to the owner, to the person the call is for, or to
// somebody an administrator only stated. The provider is polled no oftener
// than it allows, and the human's authentication is their approval, taken
// through the broker and recorded as theirs.
func TestApprovalOnThePhone(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	// erin is stated by an administrator, not proven: she is not asked.
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", userIDOf(t, r.mcpHarness, "erin")), adminKey, map[string]any{"issuer": r.idp.URL, "subject": "00u-erin"}, nil), 201)
	callID, token := r.ask()
	rows := r.rows()
	if len(rows) != 1 || rows[0].CallID != callID || rows[0].Approver != "bob" || rows[0].Issuer != r.idp.URL || rows[0].Subject != bobSub || rows[0].AuthReqEnc != "" || rows[0].Asking {
		t.Fatalf("the questions queued: %+v", rows)
	}
	// Parking asks nobody: a tick does.
	if n := len(r.idp.Questions()); n != 0 {
		t.Fatalf("the provider was asked %d questions by the request that parked the call", n)
	}
	if n := r.tick(0); n != 1 {
		t.Fatalf("the first tick took %d questions", n)
	}
	qs := r.idp.Questions()
	if len(qs) != 1 || qs[0].Hint != bobSub || qs[0].Binding != "PAMvMCP:"+callID[:8]+":copilot:ssh_exec" || qs[0].RequestedExpiry != 300 {
		t.Fatalf("the question as the provider read it: %+v", qs)
	}
	row := r.rows()[0]
	if row.AuthReqEnc == "" || strings.Contains(row.AuthReqEnc, qs[0].ID) || !row.Asking || row.AskedAt == nil || row.Interval != 5 ||
		!row.NextAt.Equal(r.t0.Add(5*time.Second)) || !row.ExpiresAt.Equal(r.t0.Add(120*time.Second)) {
		t.Fatalf("the question once acknowledged (the provider keeps it 120s): %+v", row)
	}
	if n := r.trail(store.ActionBackchannelAsked, fmt.Sprintf(`call:"%s" approver:"bob" issuer:"%s" expires_at:`, callID, r.idp.URL)); n != 1 {
		t.Fatalf("%d rows for the question", n)
	}
	// Whoever reads the queue reads who is being asked.
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.keys["erin"], nil, &queue), 200)
	if len(queue) != 1 || fmt.Sprint(queue[0]["asked"]) != "[bob]" {
		t.Fatalf("the queue: %v", queue)
	}
	// The provider asked for five seconds between polls: before that, none.
	if n := r.tick(4 * time.Second); n != 0 || r.polls(qs[0].ID) != 0 {
		t.Fatalf("polled inside the interval: %d taken, %d polls", n, r.polls(qs[0].ID))
	}
	if n := r.tick(5 * time.Second); n != 1 || r.polls(qs[0].ID) != 1 || len(r.ssh.Commands()) != 0 {
		t.Fatalf("a poll while bob has not answered: %d taken, %d polls, %d commands", n, r.polls(qs[0].ID), len(r.ssh.Commands()))
	}
	// Nor again until five more have passed.
	if n := r.tick(9 * time.Second); n != 0 || r.polls(qs[0].ID) != 1 {
		t.Fatalf("polled again inside the interval: %d taken, %d polls", n, r.polls(qs[0].ID))
	}
	// A provider that says slow down is polled five seconds later than before.
	r.idp.SlowDown(1, 0)
	r.tick(10 * time.Second)
	if row := r.rows()[0]; row.Interval != 10 || !row.NextAt.Equal(r.t0.Add(20*time.Second)) {
		t.Fatalf("after slow_down: %+v", row)
	}
	if res := r.collect(token); res["status"] != "pending_approval" {
		t.Fatalf("before bob answered: %v", res)
	}

	// bob authenticates on his device: the call runs, under his name.
	r.idp.Answer(t, qs[0].ID)
	if n := r.tick(19 * time.Second); n != 0 {
		t.Fatal("polled inside the slowed interval")
	}
	r.tick(20 * time.Second)
	if cmds := r.ssh.Commands(); len(cmds) != 1 || cmds[0] != "systemctl restart nginx" {
		t.Fatalf("the host ran: %v", cmds)
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalGranted, fmt.Sprintf(`call:"%s" approve:true`, callID)); n != 1 ||
		countTrail(t, r.st, "bob", broker.ActionApprovalGranted, fmt.Sprintf(`user:"%s" via:backchannel issuer:"%s"`, danaSub, r.idp.URL)) != 1 {
		t.Fatalf("%d rows for bob's decision", n)
	}
	granted := false
	for _, e := range chainOf(t, r.mcpHarness, callID) {
		granted = granted || e.Action == broker.ActionApprovalGranted && strings.Contains(e.Detail, `decider:"bob" note:"approved on the approver's authenticator"`)
	}
	if !granted {
		t.Fatalf("the chain does not say bob approved: %+v", chainOf(t, r.mcpHarness, callID))
	}
	if rows := r.rows(); len(rows) != 0 {
		t.Fatalf("questions left after the decision: %+v", rows)
	}
	if res := r.collect(token); res["status"] != "executed" {
		t.Fatalf("the agent collects: %v", res)
	}
	// Nothing is left to poll, and nothing more is redeemed.
	polls := r.polls(qs[0].ID)
	if n := r.tick(time.Minute); n != 0 || r.polls(qs[0].ID) != polls || len(r.ssh.Commands()) != 1 {
		t.Fatalf("after the decision: %d taken, %d polls", n, r.polls(qs[0].ID))
	}
}

// TestAPhoneAnswerThatIsNotTheirs: the provider's answer decides only when
// its ID token is the provider's for this request and names the subject the
// approver proved. One that names another account (the person the call is
// for, say) or that the provider's key did not sign is refused, recorded and
// alerted; the call still waits.
func TestAPhoneAnswerThatIsNotTheirs(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	other := jwtidtest.New(t, "pamvmcp")
	at := time.Duration(0)
	for name, forge := range map[string]func(q jwtidtest.Question){
		"answered by the person the call is for": func(q jwtidtest.Question) { r.idp.AnswerAs(t, q.ID, danaSub) },
		"answered by a stranger":                 func(q jwtidtest.Question) { r.idp.AnswerAs(t, q.ID, "00u-mallory") },
		"signed by another issuer's key": func(q jwtidtest.Question) {
			r.idp.SignIDTokensWith(other)
			r.idp.Answer(t, q.ID)
		},
		"for another client": func(q jwtidtest.Question) {
			r.idp.TamperIDToken(func(c map[string]any) { c["aud"] = "another-client" })
			r.idp.Answer(t, q.ID)
		},
		"for another request": func(q jwtidtest.Question) {
			r.idp.TamperIDToken(func(c map[string]any) { c[jwtid.AuthReqIDClaim] = "another-request" })
			r.idp.Answer(t, q.ID)
		},
		"issued before the question": func(q jwtidtest.Question) {
			r.idp.TamperIDToken(func(c map[string]any) { c["iat"] = time.Now().Add(-time.Hour).Unix() })
			r.idp.Answer(t, q.ID)
		},
	} {
		refused := r.trail(store.ActionBackchannelRefused, "")
		callID, token, q := r.asked(at)
		forge(q)
		r.tick(at + 5*time.Second)
		r.idp.SignIDTokensWith(nil)
		r.idp.TamperIDToken(nil)
		if n := len(r.ssh.Commands()); n != 0 {
			t.Fatalf("%s: the host ran %d commands", name, n)
		}
		if n := r.trail(store.ActionBackchannelRefused, fmt.Sprintf(`call:"%s" approver:"bob"`, callID)); n != 1 || r.trail(store.ActionBackchannelRefused, "") != refused+1 {
			t.Fatalf("%s: %d refusals on record", name, n)
		}
		if n := countTrail(t, r.st, "bob", broker.ActionApprovalGranted, ""); n != 0 {
			t.Fatalf("%s: a decision is on record under bob", name)
		}
		if res := r.collect(token); res["status"] != "pending_approval" || len(r.rows()) != 0 {
			t.Fatalf("%s: the call after the refusal: %v, %d questions", name, res, len(r.rows()))
		}
		at += time.Minute
	}
	if n := r.trail(store.ActionBackchannelRefused, `reason:"answered-by-another-subject"`); n != 2 {
		t.Fatalf("%d answers by another subject on record", n)
	}
	alerted := 0
	for len(r.rec.Events) > 0 {
		if ev := <-r.rec.Events; ev.Type == store.ActionBackchannelRefused {
			alerted++
		}
	}
	if alerted != 6 {
		t.Fatalf("%d alerts for 6 refused answers", alerted)
	}
	// The call is still the queue's: bob decides the last one in the console.
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.keys["bob"], nil, &queue), 200)
	if len(queue) != 6 {
		t.Fatalf("%d calls wait after 6 refused answers", len(queue))
	}
	r.want(r.do("POST", "/api/approvals/"+queue[0]["call_id"].(string)+"/approve", r.keys["bob"], nil, nil), 200)
}

// TestAPhoneQuestionEndsWithoutDeciding: only an answer decides. A human who
// refuses on their device, a question that lapses, a provider that will not
// ask, an approver who may no longer decide the call or is no longer who
// they proved to be: each ends that one question, on the record, without
// redeeming an answer, and the call waits on.
func TestAPhoneQuestionEndsWithoutDeciding(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	ended := func(name, callID, reason string) {
		t.Helper()
		if n := r.trail(store.ActionBackchannelEnded, fmt.Sprintf(`call:"%s" approver:"bob" issuer:"%s" reason:"%s"`, callID, r.idp.URL, reason)); n != 1 {
			t.Fatalf("%s: %d rows saying the question ended for %s", name, n, reason)
		}
		if n := len(r.ssh.Commands()); n != 0 || len(r.rows()) != 0 {
			t.Fatalf("%s: %d commands ran, %d questions left", name, n, len(r.rows()))
		}
	}
	// Refused on the device: not a denial of the call.
	callID, token, q := r.asked(0)
	r.idp.Decline(t, q.ID)
	r.tick(5 * time.Second)
	ended("declined", callID, "declined")
	if res := r.collect(token); res["status"] != "pending_approval" {
		t.Fatalf("a call whose question was declined: %v", res)
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalDenied, ""); n != 0 {
		t.Fatal("a refusal on the device was recorded as bob's denial")
	}
	// Lapsed at the provider.
	callID, _, q = r.asked(time.Minute)
	r.idp.Lapse(t, q.ID)
	r.tick(time.Minute + 5*time.Second)
	ended("lapsed", callID, "provider:expired_token")
	// A provider that does not know the human, or will not show the message.
	for _, code := range []string{"unknown_user_id", "invalid_binding_message", "access_denied"} {
		r.idp.RefuseNextQuestion(code)
		callID, _ = r.ask()
		r.tick(2 * time.Minute)
		ended(code, callID, "provider:"+code)
	}
	if n := len(r.idp.Questions()); n != 2 {
		t.Fatalf("the provider acknowledged %d questions", n)
	}

	// Four-eyes at the moment of the answer: while bob's question waits he
	// becomes the person the call is for. His answer is not redeemed.
	callID, _, q = r.asked(3 * time.Minute)
	dana, bob := userIDOf(t, r.mcpHarness, "dana"), userIDOf(t, r.mcpHarness, "bob")
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", dana, subjectID(t, r.signinRig, danaSub)), adminKey, nil, nil), 200)
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", bob), adminKey, map[string]any{"issuer": r.idp.URL, "subject": danaSub}, nil), 201)
	r.idp.Answer(t, q.ID)
	r.tick(3*time.Minute + 5*time.Second)
	ended("the approver became the person the call is for", callID, "approver-not-eligible")
	if r.polls(q.ID) != 0 {
		t.Fatal("the answer of a human who may not decide was redeemed")
	}
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", bob, subjectID(t, r.signinRig, danaSub)), adminKey, nil, nil), 200)

	// The binding he proved is taken away, and an administrator states the
	// same subject for him again: a statement is not the proof, and the
	// subject no longer speaks for him.
	callID, _, q = r.asked(4 * time.Minute)
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", bob, subjectID(t, r.signinRig, bobSub)), adminKey, nil, nil), 200)
	r.want(r.do("POST", fmt.Sprintf("/api/users/%d/subjects", bob), adminKey, map[string]any{"issuer": r.idp.URL, "subject": bobSub}, nil), 201)
	r.idp.Answer(t, q.ID)
	r.tick(4*time.Minute + 5*time.Second)
	ended("the binding is no longer proven", callID, "binding-gone")
	if r.polls(q.ID) != 0 {
		t.Fatal("the answer for a binding that is no longer proven was redeemed")
	}
	if _, _ = r.ask(); len(r.rows()) != 0 {
		t.Fatalf("a stated binding was queued: %+v", r.rows())
	}
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d/subjects/%d", bob, subjectID(t, r.signinRig, bobSub)), adminKey, nil, nil), 200)

	// He is no longer a user at all.
	r.prove(r.keys["bob"], bobSub)
	callID, _, q = r.asked(5 * time.Minute)
	r.want(r.do("DELETE", fmt.Sprintf("/api/users/%d", bob), adminKey, nil, nil), 200)
	r.idp.Answer(t, q.ID)
	r.tick(5*time.Minute + 5*time.Second)
	ended("the approver is gone", callID, "approver-gone")
	if r.polls(q.ID) != 0 {
		t.Fatal("the answer of a deleted user was redeemed")
	}
}

// TestAPhoneAnswerOutOfTime: an authentication completed after the call was
// decided, withdrawn or expired, or after the provider's own lifetime for
// the question, is never read and decides nothing.
func TestAPhoneAnswerOutOfTime(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	// Decided in the console first, by somebody else.
	callID, _, q := r.asked(0)
	r.want(r.do("POST", "/api/approvals/"+callID+"/approve", r.keys["erin"], nil, nil), 200)
	if rows := r.rows(); len(rows) != 0 {
		t.Fatalf("a decided call keeps its questions: %+v", rows)
	}
	r.idp.Answer(t, q.ID)
	if n := r.tick(5 * time.Second); n != 0 || r.polls(q.ID) != 0 || len(r.ssh.Commands()) != 1 {
		t.Fatalf("an answer after the console decided: %d taken, %d polls, %d commands", n, r.polls(q.ID), len(r.ssh.Commands()))
	}
	// Withdrawn by the agent.
	_, token, q := r.asked(time.Minute)
	if res := call(r.mcpHarness, r.session(danaSub), "withdraw_call", map[string]any{"resume_token": token}); res["reason"] != broker.ReasonWithdrawn {
		t.Fatalf("the withdrawal: %v", res)
	}
	r.idp.Answer(t, q.ID)
	r.tick(time.Minute + 5*time.Second)
	if r.polls(q.ID) != 0 || len(r.rows()) != 0 || len(r.ssh.Commands()) != 1 {
		t.Fatalf("an answer after the withdrawal: %d polls, %d questions, %d commands", r.polls(q.ID), len(r.rows()), len(r.ssh.Commands()))
	}
	// The provider keeps a question two minutes: an answer it would still
	// take after that is not asked for.
	_, _, q = r.asked(2 * time.Minute)
	r.idp.Answer(t, q.ID)
	if n := r.tick(2*time.Minute + 120*time.Second); n != 0 || r.polls(q.ID) != 0 {
		t.Fatalf("polled past the question's lifetime: %d taken, %d polls", n, r.polls(q.ID))
	}
	if n, err := api.SweepBackchannel(context.Background(), r.st, r.t0.Add(5*time.Minute)); err != nil || n != 1 {
		t.Fatalf("the sweep: %d %v", n, err)
	}
	// A question never outlives its call: with two minutes of the call's
	// hour left, that is what the provider is asked for.
	r.idp.SetLifetime(7200)
	_, _, q = r.asked(58 * time.Minute)
	if q.RequestedExpiry < 60 || q.RequestedExpiry > 120 {
		t.Fatalf("asked to keep a question %ds for a call with two minutes left", q.RequestedExpiry)
	}
	if n, _ := api.SweepBackchannel(context.Background(), r.st, r.t0.Add(90*time.Minute)); n != 1 {
		t.Fatalf("swept %d", n)
	}
	// The call's own window passes with the question unasked.
	r.ask()
	if n := r.tick(2 * time.Hour); n != 0 || len(r.idp.Questions()) != 4 {
		t.Fatalf("asked about a call past its window: %d taken, %d questions", n, len(r.idp.Questions()))
	}
	if len(r.ssh.Commands()) != 1 {
		t.Fatalf("the host ran %d commands", len(r.ssh.Commands()))
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalGranted, ""); n != 0 {
		t.Fatalf("%d decisions on record under bob, who was never read", n)
	}
}

// TestOneQuestionAtATime: whatever an agent parks, an approver's
// authenticator holds one question; the next is asked when that one is over.
func TestOneQuestionAtATime(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	for range 4 {
		r.ask()
	}
	if n := len(r.rows()); n != 4 {
		t.Fatalf("%d questions queued", n)
	}
	// Each call's entry in the queue names who is asked about that call.
	var queue []map[string]any
	r.want(r.do("GET", "/api/approvals", r.keys["erin"], nil, &queue), 200)
	for _, q := range queue {
		if len(queue) != 4 || fmt.Sprint(q["asked"]) != "[bob]" {
			t.Fatalf("the queue: %v", queue)
		}
	}
	at := time.Duration(0)
	for round := 1; round <= 4; round++ {
		// However many ticks pass, the provider holds one question more.
		for range 3 {
			r.tick(at)
			at += 5 * time.Second
		}
		qs := r.idp.Questions()
		if len(qs) != round {
			t.Fatalf("round %d: the provider was asked %d questions", round, len(qs))
		}
		r.idp.Answer(t, qs[round-1].ID)
		r.tick(at)
		at += 5 * time.Second
		if n := len(r.ssh.Commands()); n != round {
			t.Fatalf("round %d: the host ran %d commands", round, n)
		}
	}
}

// TestTheStopHoldsThePhone: while the kill switch is engaged nobody is asked
// and no answer is redeemed; an answer given meanwhile is read on release.
func TestTheStopHoldsThePhone(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	sw := func(on bool) {
		t.Helper()
		r.want(r.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": on, "reason": "incident"}, nil), 200)
	}
	callID, _, q := r.asked(0)
	r.idp.Answer(t, q.ID)
	// A second call, parked before the switch, whose question is still to
	// be asked.
	second, _ := r.ask()
	sw(true)
	for i := 1; i <= 3; i++ {
		r.tick(time.Duration(i) * 5 * time.Second)
	}
	if r.polls(q.ID) != 0 || len(r.ssh.Commands()) != 0 || len(r.idp.Questions()) != 1 || len(r.rows()) != 2 {
		t.Fatalf("under the switch: %d polls, %d commands, %d questions asked, %d kept", r.polls(q.ID), len(r.ssh.Commands()), len(r.idp.Questions()), len(r.rows()))
	}
	sw(false)
	r.tick(20 * time.Second)
	if len(r.ssh.Commands()) != 1 || countTrail(t, r.st, "bob", broker.ActionApprovalGranted, callID) != 1 {
		t.Fatalf("after the release: %d commands", len(r.ssh.Commands()))
	}
	// And the second is asked in its turn.
	r.tick(25 * time.Second)
	r.tick(30 * time.Second)
	if qs := r.idp.Questions(); len(qs) != 2 || !strings.Contains(qs[1].Binding, second[:8]) {
		t.Fatalf("the second question after the release: %+v", qs)
	}
}

// askedDown is a store whose trail cannot record that a question was put.
type askedDown struct{ store.Store }

func (d askedDown) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if e.Action == store.ActionBackchannelAsked {
		return errors.New("trail down")
	}
	return d.Store.AppendAudit(ctx, e)
}

// replica is a second server over the rig's store, as another replica is.
func (r *phoneRig) replica(st store.Store) *api.Server {
	r.t.Helper()
	return r.replicaUnder(st, r.jv)
}

// replicaUnder is replica with the issuers in force its own.
func (r *phoneRig) replicaUnder(st store.Store, jv *jwtid.Verifier) *api.Server {
	r.t.Helper()
	bb := newBrokerOver(r.t, r.st, phonePolicy)
	bb.WithApproval(r.st, r.vault, time.Hour)
	s, err := api.New(st, r.vault, r.resolver, api.Options{Version: "b", Agents: r.verifier, Broker: bb,
		SessionKey: []byte("0123456789abcdef0123456789abcdef"), SSH: sshexec.Config{Timeout: 5 * time.Second},
		Issuers: func() *jwtid.Verifier { return jv }, PublicURL: signinPublicURL, OAuthStateKey: loginStateKey})
	if err != nil {
		r.t.Fatal(err)
	}
	return s
}

// TestAnIssuerThatNoLongerOffersIt: a question queued, or asked, under a
// declaration that has since been taken out of the issuers file ends there;
// its answer is not redeemed.
func TestAnIssuerThatNoLongerOffersIt(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	f := t.TempDir() + "/secret"
	if err := os.WriteFile(f, []byte(signinSecret), 0o600); err != nil {
		t.Fatal(err)
	}
	without, err := jwtid.New([]jwtid.Issuer{{Issuer: r.idp.URL, JWKSURL: r.idp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser,
		SignIn: &jwtid.SignIn{ClientID: signinClient, ClientSecretFile: f}}})
	if err != nil {
		t.Fatal(err)
	}
	reloaded := r.replicaUnder(r.st, without)
	callID, _, q := r.asked(0)
	r.idp.Answer(t, q.ID)
	if n, err := reloaded.TickBackchannel(context.Background(), r.t0.Add(5*time.Second)); n != 1 || err != nil {
		t.Fatalf("the tick: %d %v", n, err)
	}
	if r.polls(q.ID) != 0 || len(r.ssh.Commands()) != 0 || len(r.rows()) != 0 ||
		r.trail(store.ActionBackchannelEnded, fmt.Sprintf(`call:"%s" approver:"bob" issuer:"%s" reason:"issuer-gone"`, callID, r.idp.URL)) != 1 {
		t.Fatalf("a question at an issuer that no longer offers it: %d polls, %d commands, %d kept", r.polls(q.ID), len(r.ssh.Commands()), len(r.rows()))
	}
}

// TestAQuestionTheTrailCannotRecord: a question whose row cannot be written
// is taken out again, so the answer to it is never read.
func TestAQuestionTheTrailCannotRecord(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	down := r.replica(askedDown{r.st})
	r.ask()
	if n, err := down.TickBackchannel(context.Background(), r.t0); n != 1 || err != nil {
		t.Fatalf("the tick: %d %v", n, err)
	}
	qs := r.idp.Questions()
	if len(qs) != 1 || len(r.rows()) != 0 || r.trail(store.ActionBackchannelAsked, "") != 0 {
		t.Fatalf("an unrecorded question: %d at the provider, %d kept, %d on record", len(qs), len(r.rows()), r.trail(store.ActionBackchannelAsked, ""))
	}
	r.idp.Answer(t, qs[0].ID)
	r.tick(5 * time.Second)
	r.tick(time.Minute)
	if r.polls(qs[0].ID) != 0 || len(r.ssh.Commands()) != 0 {
		t.Fatalf("its answer was read: %d polls, %d commands", r.polls(qs[0].ID), len(r.ssh.Commands()))
	}
}

// TestPhoneAcrossReplicas: two replicas tick over one store. A question is
// asked once and its answer decides once.
func TestPhoneAcrossReplicas(t *testing.T) {
	r := newPhoneRig(t, &jwtid.Backchannel{})
	b := r.replica(r.st)
	both := func(at time.Duration) {
		var wg sync.WaitGroup
		for _, s := range []*api.Server{r.server, b, r.server, b} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if _, err := s.TickBackchannel(context.Background(), r.t0.Add(at)); err != nil {
					t.Error(err)
				}
			}()
		}
		wg.Wait()
	}
	for round := 1; round <= 5; round++ {
		at := time.Duration(round) * time.Minute
		r.ask()
		both(at)
		qs := r.idp.Questions()
		if len(qs) != round {
			t.Fatalf("round %d: the provider was asked %d questions", round, len(qs))
		}
		r.idp.Answer(t, qs[round-1].ID)
		both(at + 5*time.Second)
		if n := len(r.ssh.Commands()); n != round {
			t.Fatalf("round %d: the host ran %d commands", round, n)
		}
	}
	if n := countTrail(t, r.st, "bob", broker.ActionApprovalGranted, "via:backchannel"); n != 5 {
		t.Fatalf("%d decisions on record for 5 calls", n)
	}
	if n := r.trail(store.ActionBackchannelAsked, ""); n != 5 {
		t.Fatalf("%d questions on record for 5 calls", n)
	}
}

// TestWhoIsNeverAsked: without the declaration nobody is; with it, never
// about a plan, and never more humans than the bound.
func TestWhoIsNeverAsked(t *testing.T) {
	off := &phoneRig{signinRig: newSigninRig(t, "", nil), t0: time.Now().UTC()}
	off.prove(off.keys["bob"], bobSub)
	off.ask()
	if n := len(off.rows()); n != 0 || off.server.BackchannelDeclared() {
		t.Fatalf("%d questions queued at an issuer that declares no backchannel", n)
	}

	r := newPhoneRig(t, &jwtid.Backchannel{Hint: jwtid.HintIssSub, ExpirySeconds: 60})
	if !r.server.BackchannelDeclared() {
		t.Fatal("the declaration is not seen")
	}
	// A plan is read in the queue, step by step: never on a phone.
	plan := planOf("restart the web tier", 10, planStep("ssh_exec", map[string]any{"target": "web", "command": "systemctl restart nginx"}))
	if res := call(r.mcpHarness, r.session(danaSub), "request_plan", plan); res["status"] != "pending_approval" {
		t.Fatalf("the plan did not park: %v", res)
	}
	if n := len(r.rows()); n != 0 {
		t.Fatalf("%d questions queued for a plan", n)
	}
	// Seven more humans prove who they are; five are asked, by name order,
	// in the form and for the time the issuer declares.
	for i := range 7 {
		name := fmt.Sprintf("zed%d", i)
		var u struct {
			Token string `json:"token"`
		}
		r.want(r.do("POST", "/api/users", adminKey, map[string]any{"username": name, "role": "approver", "groups": []string{"sre-oncall"}}, &u), 201)
		r.prove(u.Token, "00u-"+name)
	}
	callID, _ := r.ask()
	rows := r.rows()
	if len(rows) != 5 || rows[0].Approver != "bob" || rows[1].Approver != "zed0" || rows[4].Approver != "zed3" {
		t.Fatalf("who was queued: %+v", rows)
	}
	r.tick(0)
	qs := r.idp.Questions()
	if len(qs) != 5 {
		t.Fatalf("%d questions at the provider", len(qs))
	}
	for _, q := range qs {
		if !strings.Contains(q.Hint, `"format":"iss_sub"`) || !strings.HasPrefix(q.Subject, "00u-") || q.RequestedExpiry != 60 {
			t.Fatalf("a question in the declared form: %+v", q)
		}
	}
	// One answers: the call is decided once and the others' questions go.
	r.idp.Answer(t, qs[2].ID)
	r.idp.Answer(t, qs[3].ID)
	r.tick(5 * time.Second)
	if n := len(r.ssh.Commands()); n != 1 || len(r.rows()) != 0 {
		t.Fatalf("%d commands, %d questions left", n, len(r.rows()))
	}
	if n := countRows(t, r.mcpHarness, broker.ActionApprovalGranted, callID); n != 1 {
		t.Fatalf("%d decisions in the chain", n)
	}
}
