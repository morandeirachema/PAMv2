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

// unproving is an approval store that cannot say who has proven what.
type unproving struct{ *memstore.Memstore }

func (unproving) ProvenAt(context.Context, string, string) (time.Time, error) {
	return time.Time{}, errors.New("store unreachable")
}

// TestApproversMustBeProven (Phase 52): an issuer that requires proven
// approvers has its users' calls decided only by a human who has proven a
// subject at it. A statement is not a proof, an administrator is not
// excepted, a proof at another issuer does not count, another issuer's calls
// are untouched, the requirement is read when the decision is taken, and a
// store that cannot answer decides nothing.
func TestApproversMustBeProven(t *testing.T) {
	ctx := context.Background()
	b, tool, ms := newApprovalBroker(t)
	const strict, lax = "https://strict.example", "https://lax.example"
	required := map[string]bool{strict: true}
	b.WithProvenApprovers(func(issuer string) bool { return required[issuer] })
	dave := Approver{Name: "dave", Groups: []string{"dave", "approver", "sre"}}
	daveUser := &store.User{Username: "dave", Role: "approver", TokenHash: "tdv"}
	if err := ms.CreateUser(ctx, daveUser); err != nil {
		t.Fatal(err)
	}
	park := func(issuer string) string {
		t.Helper()
		id := &agentid.Identity{AgentName: "bot", OnBehalfOf: "alice", KeyID: 1, User: "00u-erin", UserIssuer: issuer}
		out := b.ProcessCall(ctx, id, Call{Tool: "echo", Args: Args{"target": "db"}, SessionID: "run-" + issuer + time.Now().String()})
		if out.Status != StatusPendingApproval {
			t.Fatalf("%+v", out)
		}
		return out.CallID
	}
	callID := park(strict)
	p := mustParked(t, ms, callID)
	if u, err := b.Unproven(ctx, p, "dave"); err != nil || !u {
		t.Fatalf("dave, who proved nothing: %t %v", u, err)
	}
	for _, a := range []Approver{dave, root} {
		if _, err := b.Decide(ctx, callID, a, true, ""); !errors.Is(err, ErrApproverUnproven) {
			t.Fatalf("%s, unproven: %v", a.Name, err)
		}
	}
	// An administrator's statement is not a proof, nor is a proof elsewhere.
	if err := ms.BindUserSubject(ctx, &store.UserSubject{UserID: daveUser.ID, Issuer: strict, Subject: "00u-dave", CreatedBy: "root"}); err != nil {
		t.Fatal(err)
	}
	if _, err := ms.ProveUserSubject(ctx, daveUser.ID, lax, "00u-dave", "dave", time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Decide(ctx, callID, dave, true, ""); !errors.Is(err, ErrApproverUnproven) {
		t.Fatalf("dave, stated at the issuer and proven elsewhere: %v", err)
	}
	// Another issuer's calls do not ask.
	other := park(lax)
	if u, err := b.Unproven(ctx, mustParked(t, ms, other), "root"); err != nil || u {
		t.Fatalf("a call for the other issuer: %t %v", u, err)
	}
	if out, err := b.Decide(ctx, other, root, false, "no"); err != nil || out.Status != StatusDenied {
		t.Fatalf("root on the other issuer's call: %+v %v", out, err)
	}
	// A store that cannot say: nobody decides, and the call stays.
	b.WithApproval(unproving{ms}, testSealer(t), time.Hour)
	if _, err := b.Decide(ctx, callID, dave, true, ""); !errors.Is(err, ErrFourEyesUnchecked) {
		t.Fatalf("while proofs cannot be read: %v", err)
	}
	b.WithApproval(ms, testSealer(t), time.Hour)
	// Dave proves who he is at the issuer: he decides.
	if _, err := ms.ProveUserSubject(ctx, daveUser.ID, strict, "00u-dave", "dave", time.Now()); err != nil {
		t.Fatal(err)
	}
	if u, err := b.Unproven(ctx, p, "dave"); err != nil || u {
		t.Fatalf("dave, proven: %t %v", u, err)
	}
	if out, err := b.Decide(ctx, callID, dave, true, ""); err != nil || out.Status != StatusExecuted || tool.ran != 1 {
		t.Fatalf("dave, proven: %+v %v", out, err)
	}
	// The requirement is read at decision time: lifted, an unproven human
	// decides again.
	lifted := park(strict)
	required[strict] = false
	if out, err := b.Decide(ctx, lifted, root, false, "no"); err != nil || out.Status != StatusDenied {
		t.Fatalf("root once the requirement was lifted: %+v %v", out, err)
	}
	// A call with no user, or no issuer, is not asked about.
	required[strict] = true
	for _, q := range []*store.ParkedCall{{SessionUserIssuer: strict}, {SessionUser: "00u-erin"}} {
		if u, err := b.Unproven(ctx, q, "root"); err != nil || u {
			t.Fatalf("%+v: %t %v", q, u, err)
		}
	}
	reasons := map[string]int{}
	evs, _ := ms.ListChain(ctx, 0)
	for _, ev := range evs {
		if f := ParseFields(ev.Detail); ev.Action == ActionApprovalRefused && f["call"] == callID {
			reasons[f["decider"]+" "+f["reason"]]++
		}
	}
	for row, n := range map[string]int{"dave approver-unproven": 2, "root approver-unproven": 1, "dave four-eyes-unchecked": 1} {
		if reasons[row] != n {
			t.Fatalf("%d rows %q, want %d (all: %v)", reasons[row], row, n, reasons)
		}
	}
}
