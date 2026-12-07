package broker

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store/memstore"
)

// unresolving is an approval store that cannot say who a user is.
type unresolving struct {
	*memstore.Memstore
	asked int
}

func (u *unresolving) UserBySubject(context.Context, string, string) (*store.User, error) {
	u.asked++
	return nil, errors.New("store unreachable")
}

// TestExcluded (Phase 50): who may not be the second pair of eyes on a call.
func TestExcluded(t *testing.T) {
	p := &store.ParkedCall{Owner: "olivia", Owners: []string{"olivia", "wendy"}, SessionUser: "00u1"}
	for name, want := range map[string]bool{
		"olivia": true, "OLIVIA": true, "wendy": true, "00u1": true, "00U1": true, "dana": true, "Dana": true,
		"bob": false, "": false, "dan": false, "danaa": false,
	} {
		if got := Excluded(p, "dana", name); got != want {
			t.Errorf("%q excluded: %t, want %t", name, got, want)
		}
	}
	// Nobody bound: only the owners and a username equal to the `sub`.
	if Excluded(p, "", "dana") || !Excluded(p, "", "00u1") || !Excluded(p, "", "wendy") {
		t.Error("with nobody bound")
	}
	// An agent acting on its own, with no chain: the owner alone, and never
	// the empty name.
	alone := &store.ParkedCall{Owner: "olivia"}
	if !Excluded(alone, "", "olivia") || Excluded(alone, "", "dana") || Excluded(alone, "", "") {
		t.Error("an agent on its own")
	}
}

// TestFourEyesByWhoTheUserIs (Phase 50): the human bound to the session
// user's (issuer, subject) is refused the decision, resolved when it is
// taken; a row that carries no issuer is judged by the name alone and the
// store is not asked; the same `sub` under another issuer is another person;
// and a store that cannot answer refuses everyone and claims nothing.
func TestFourEyesByWhoTheUserIs(t *testing.T) {
	ctx := context.Background()
	b, tool, ms := newApprovalBroker(t)
	const idp = "https://idp.example"
	bobUser := &store.User{Username: "bob", Role: "approver", TokenHash: "tb"}
	if err := ms.CreateUser(ctx, bobUser); err != nil {
		t.Fatal(err)
	}
	park := func(issuer string) string {
		t.Helper()
		id := &agentid.Identity{AgentName: "bot", OnBehalfOf: "alice", KeyID: 1, User: "00u-bob", UserIssuer: issuer}
		out := b.ProcessCall(ctx, id, Call{Tool: "echo", Args: Args{"target": "db"}, SessionID: "run-" + issuer})
		if out.Status != StatusPendingApproval {
			t.Fatalf("%+v", out)
		}
		return out.CallID
	}
	dave := Approver{Name: "dave", Groups: []string{"dave", "approver", "sre"}}

	// Nobody is bound: bob is a stranger to the id and may decide.
	free := park(idp)
	if account, err := b.SessionAccount(ctx, mustParked(t, ms, free)); err != nil || account != "" {
		t.Fatalf("with nobody bound: %q %v", account, err)
	}
	if out, err := b.Decide(ctx, free, bob, false, "not now"); err != nil || out.Status != StatusDenied {
		t.Fatalf("bob, unbound: %+v %v", out, err)
	}

	// A call parks, and then bob is bound to the id: the binding is read when
	// the decision is taken.
	callID := park(idp)
	if err := ms.BindUserSubject(ctx, &store.UserSubject{UserID: bobUser.ID, Issuer: idp, Subject: "00u-bob", CreatedBy: "root"}); err != nil {
		t.Fatal(err)
	}
	if account, err := b.SessionAccount(ctx, mustParked(t, ms, callID)); err != nil || account != "bob" {
		t.Fatalf("the account: %q %v", account, err)
	}
	q, err := b.PendingApprovals(ctx)
	if err != nil || len(q) != 1 || q[0].User != "00u-bob" || q[0].UserAccount != "bob" {
		t.Fatalf("the queue: %+v %v", q, err)
	}
	if _, err := b.Decide(ctx, callID, bob, true, ""); !errors.Is(err, ErrFourEyes) {
		t.Fatalf("bob approving the call made for him: %v", err)
	}
	if _, err := b.Decide(ctx, callID, Approver{Name: "BOB", Groups: bob.Groups}, true, ""); !errors.Is(err, ErrFourEyes) {
		t.Fatalf("bob, in capitals: %v", err)
	}
	if _, err := b.Decide(ctx, callID, alice, true, ""); !errors.Is(err, ErrFourEyes) { // the owner, as before
		t.Fatalf("the owner: %v", err)
	}
	if tool.ran != 0 {
		t.Fatal("the call ran")
	}

	// The same `sub` named by another issuer is another person; and a row
	// with no issuer (one that predates it) is judged by the name alone.
	for _, issuer := range []string{"https://other.example", ""} {
		id := park(issuer)
		if account, err := b.SessionAccount(ctx, mustParked(t, ms, id)); err != nil || account != "" {
			t.Fatalf("issuer %q: %q %v", issuer, account, err)
		}
		if out, err := b.Decide(ctx, id, bob, false, "no"); err != nil || out.Status != StatusDenied {
			t.Fatalf("bob on a call from issuer %q: %+v %v", issuer, out, err)
		}
	}

	// The store cannot say who the user is: nobody decides, bob or not, and
	// the call is still there for when it can.
	down := &unresolving{Memstore: ms}
	b.WithApproval(down, testSealer(t), time.Hour)
	for _, a := range []Approver{bob, dave, root} {
		if _, err := b.Decide(ctx, callID, a, true, ""); !errors.Is(err, ErrFourEyesUnchecked) {
			t.Fatalf("%s while the binding cannot be read: %v", a.Name, err)
		}
	}
	if _, err := b.PendingApprovals(ctx); err == nil {
		t.Fatal("the queue was listed as if it were whole")
	}
	if _, err := ms.GetParkedCall(ctx, callID); err != nil || tool.ran != 0 {
		t.Fatalf("the call was claimed or ran: %v, ran %d", err, tool.ran)
	}
	// A call with no issuer needs no answer from the store and gets none asked.
	asked := down.asked
	legacy := park("")
	if out, err := b.Decide(ctx, legacy, dave, false, "no"); err != nil || out.Status != StatusDenied || down.asked != asked {
		t.Fatalf("a call with no issuer: %+v %v (the store was asked %d times)", out, err, down.asked-asked)
	}

	// The store answers again: bob is still refused, dave decides.
	b.WithApproval(ms, testSealer(t), time.Hour)
	if _, err := b.Decide(ctx, callID, bob, true, ""); !errors.Is(err, ErrFourEyes) {
		t.Fatalf("bob, once the store answered: %v", err)
	}
	if out, err := b.Decide(ctx, callID, dave, true, ""); err != nil || out.Status != StatusExecuted || tool.ran != 1 || out.User != "00u-bob" {
		t.Fatalf("dave: %+v %v", out, err)
	}
	// The chain says what was refused and why, under the name of who tried.
	reasons := map[string]int{}
	evs, _ := ms.ListChain(ctx, 0)
	for _, ev := range evs {
		f := ParseFields(ev.Detail)
		if ev.Action == ActionApprovalRefused && f["call"] == callID {
			reasons[f["decider"]+" "+f["reason"]]++
			if f["user"] != "00u-bob" {
				t.Fatalf("a refusal's row lost the user: %+v", ev)
			}
		}
	}
	for row, n := range map[string]int{"bob four-eyes": 2, "BOB four-eyes": 1, "alice four-eyes": 1, "bob four-eyes-unchecked": 1, "dave four-eyes-unchecked": 1, "root four-eyes-unchecked": 1} {
		if reasons[row] != n {
			t.Fatalf("%d rows %q, want %d (all: %v)", reasons[row], row, n, reasons)
		}
	}
}

func mustParked(t *testing.T, ms *memstore.Memstore, callID string) *store.ParkedCall {
	t.Helper()
	p, err := ms.GetParkedCall(context.Background(), callID)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestParkedIdentityKeepsTheIssuer (Phase 50): the identity an approved call
// executes under is rebuilt from its row, and it carries the issuer with the
// user. An approved `delegate` mints its child from that identity: without
// the issuer the child's calls would be nobody's that a binding could name.
func TestParkedIdentityKeepsTheIssuer(t *testing.T) {
	p := &store.ParkedCall{Agent: "bot", Owner: "alice", KeyID: 1, Subject: "agent-key:1;user=00u1", SessionUser: "00u1", SessionUserIssuer: "https://idp.example"}
	if id := identityOf(p); id.User != "00u1" || id.UserIssuer != "https://idp.example" || id.Subject() != p.Subject {
		t.Fatalf("the identity of a parked call: %+v", id)
	}
	if id := identityOf(&store.ParkedCall{Agent: "bot", Owner: "alice", KeyID: 1, Subject: "agent-key:1"}); id.User != "" || id.UserIssuer != "" {
		t.Fatalf("an agent on its own: %+v", id)
	}
}

// signedIn is an approval store that also holds the server's record of single
// sign-on subjects: who signed in to the server with which (issuer, subject).
type signedIn struct {
	*memstore.Memstore
	who map[[2]string]string
}

func (s *signedIn) SignedInAs(_ context.Context, issuer, subject string) (string, error) {
	if n, ok := s.who[[2]string{issuer, subject}]; ok {
		return n, nil
	}
	return "", store.ErrNotFound
}

// TestTheServersSignInsNameWhoIsBehindASession (PAMv2's Phase 4): when nobody
// is bound here to a session's (issuer, subject), the person who signed in to
// the server with it is the one behind the call, a person of a directory
// included, who has no row to bind, and four-eyes refuses them the decision.
// A binding here still comes first, and another issuer's subject is another
// person's.
func TestTheServersSignInsNameWhoIsBehindASession(t *testing.T) {
	ctx := context.Background()
	b, tool, ms := newApprovalBroker(t)
	const idp = "https://idp.example"
	st := &signedIn{Memstore: ms, who: map[[2]string]string{{idp, "00u-dana"}: "dana"}}
	b.WithApproval(st, testSealer(t), time.Hour)
	park := func(issuer, sub string) string {
		t.Helper()
		id := &agentid.Identity{AgentName: "bot", OnBehalfOf: "alice", KeyID: 1, User: sub, UserIssuer: issuer}
		out := b.ProcessCall(ctx, id, Call{Tool: "echo", Args: Args{"target": "db"}, SessionID: "run-" + sub + issuer})
		if out.Status != StatusPendingApproval {
			t.Fatalf("%+v", out)
		}
		return out.CallID
	}
	dana := Approver{Name: "dana", Groups: []string{"approver", "sre"}}

	callID := park(idp, "00u-dana")
	if account, err := b.SessionAccount(ctx, mustParked(t, st.Memstore, callID)); err != nil || account != "dana" {
		t.Fatalf("the person who signed in with the subject: %q %v", account, err)
	}
	if _, err := b.Decide(ctx, callID, dana, true, ""); !errors.Is(err, ErrFourEyes) {
		t.Fatalf("dana approving the call made for her: %v", err)
	}
	if tool.ran != 0 {
		t.Fatal("the call ran")
	}

	// The same subject from another issuer is another person's.
	other := park("https://other.example", "00u-dana")
	if account, err := b.SessionAccount(ctx, mustParked(t, st.Memstore, other)); err != nil || account != "" {
		t.Fatalf("another issuer's subject: %q %v", account, err)
	}

	// A binding here comes first.
	eve := &store.User{Username: "eve", Role: "approver", TokenHash: "te"}
	if err := ms.CreateUser(ctx, eve); err != nil {
		t.Fatal(err)
	}
	if err := ms.BindUserSubject(ctx, &store.UserSubject{UserID: eve.ID, Issuer: idp, Subject: "00u-dana", CreatedBy: "root"}); err != nil {
		t.Fatal(err)
	}
	if account, err := b.SessionAccount(ctx, mustParked(t, st.Memstore, callID)); err != nil || account != "eve" {
		t.Fatalf("a binding here: %q %v", account, err)
	}
}
