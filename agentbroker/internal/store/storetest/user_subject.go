package storetest

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testUserSubject (Phase 50): a human is bound to the subjects they sign in
// with. One (issuer, subject) names one human, whoever asks for it a second
// time; the same subject under another issuer is another person's to bind;
// the pair is matched exactly, as a token's claims are; a binding is removed
// only as its own user's; a deleted user's bindings go with them, and a
// username created again inherits none. The issuer of a session's user rides
// with the user on a parked call and on a delegation, and a row without one
// reads back without one.
func testUserSubject(t *testing.T, st store.Store) {
	ctx := context.Background()
	dana := &store.User{Username: "dana", Role: "approver", Groups: []string{"sre"}, TokenHash: "td"}
	erin := &store.User{Username: "erin", Role: "approver", TokenHash: "te"}
	must(t, st.CreateUser(ctx, dana))
	must(t, st.CreateUser(ctx, erin))
	const idp, other = "https://idp.example", "https://other.example"
	subjects := []string{
		"00u1abcd",
		"dana@example.com",
		"auth0|6a1f 'quoted' \"twice\" ; -- x",
		"Ünïcödé 用户",
		strings.Repeat("s", 255),
	}
	var bound []store.UserSubject
	for _, sub := range subjects {
		b := &store.UserSubject{UserID: dana.ID, Issuer: idp, Subject: sub, CreatedBy: "root"}
		must(t, st.BindUserSubject(ctx, b))
		if b.ID == 0 || b.CreatedAt.IsZero() {
			t.Fatalf("a binding was not given its id and time: %+v", b)
		}
		bound = append(bound, *b)
	}
	// One human per (issuer, subject): not this one again, not another.
	wantErr(t, st.BindUserSubject(ctx, &store.UserSubject{UserID: dana.ID, Issuer: idp, Subject: subjects[0]}), store.ErrConflict)
	wantErr(t, st.BindUserSubject(ctx, &store.UserSubject{UserID: erin.ID, Issuer: idp, Subject: subjects[0]}), store.ErrConflict)
	// The same subject at another issuer is another identity.
	elsewhere := &store.UserSubject{UserID: erin.ID, Issuer: other, Subject: subjects[0], CreatedBy: "root"}
	must(t, st.BindUserSubject(ctx, elsewhere))
	// A user that does not exist is bound to nothing.
	wantErr(t, st.BindUserSubject(ctx, &store.UserSubject{UserID: 987654, Issuer: idp, Subject: "nobody"}), store.ErrNotFound)

	for _, sub := range subjects {
		u, err := st.UserBySubject(ctx, idp, sub)
		must(t, err)
		if u.ID != dana.ID || u.Username != "dana" || u.Role != "approver" || len(u.Groups) != 1 {
			t.Fatalf("subject %q resolved to %+v, want dana", sub, u)
		}
	}
	if u, err := st.UserBySubject(ctx, other, subjects[0]); err != nil || u.Username != "erin" {
		t.Fatalf("the same subject at another issuer resolved to %+v (%v), want erin", u, err)
	}
	// Exact, both halves: no case folding, no trimming, no prefix.
	for _, miss := range [][2]string{
		{idp, "00U1ABCD"}, {idp, "00u1abc"}, {idp, " 00u1abcd"}, {idp + "/", "00u1abcd"},
		{"https://IDP.example", "00u1abcd"}, {"", "00u1abcd"}, {idp, ""}, {other, subjects[1]},
	} {
		if _, err := st.UserBySubject(ctx, miss[0], miss[1]); err != store.ErrNotFound {
			t.Fatalf("(%q, %q) resolved: %v", miss[0], miss[1], err)
		}
	}

	list, err := st.ListUserSubjects(ctx)
	must(t, err)
	if len(list) != len(subjects)+1 {
		t.Fatalf("%d bindings listed, want %d", len(list), len(subjects)+1)
	}
	for i := range list {
		if i > 0 && list[i].ID <= list[i-1].ID {
			t.Fatal("bindings are not listed by id")
		}
		if list[i].CreatedBy != "root" || list[i].CreatedAt.IsZero() {
			t.Fatalf("a listed binding lost who made it: %+v", list[i])
		}
	}
	if list[0].UserID != dana.ID || list[0].Issuer != idp || list[0].Subject != subjects[0] || list[len(list)-1].UserID != erin.ID {
		t.Fatalf("the listing: %+v", list)
	}

	// A binding goes only as its own user's.
	wantErr(t, st.UnbindUserSubject(ctx, erin.ID, bound[1].ID), store.ErrNotFound)
	wantErr(t, st.UnbindUserSubject(ctx, dana.ID, 987654), store.ErrNotFound)
	must(t, st.UnbindUserSubject(ctx, dana.ID, bound[1].ID))
	wantErr(t, st.UnbindUserSubject(ctx, dana.ID, bound[1].ID), store.ErrNotFound)
	if _, err := st.UserBySubject(ctx, idp, subjects[1]); err != store.ErrNotFound {
		t.Fatalf("an unbound subject still resolves: %v", err)
	}
	// And is then free for someone else.
	must(t, st.BindUserSubject(ctx, &store.UserSubject{UserID: erin.ID, Issuer: idp, Subject: subjects[1], CreatedBy: "root"}))
	if u, _ := st.UserBySubject(ctx, idp, subjects[1]); u == nil || u.Username != "erin" {
		t.Fatalf("a subject bound again resolved to %+v", u)
	}

	// A deleted user's bindings go with them; nobody else's do.
	must(t, st.DeleteUser(ctx, dana.ID))
	for _, sub := range []string{subjects[0], subjects[2], subjects[4]} {
		if _, err := st.UserBySubject(ctx, idp, sub); err != store.ErrNotFound {
			t.Fatalf("a deleted user's subject %q still resolves: %v", sub, err)
		}
	}
	list, err = st.ListUserSubjects(ctx)
	must(t, err)
	if len(list) != 2 || list[0].UserID != erin.ID || list[1].UserID != erin.ID {
		t.Fatalf("after the deletion: %+v", list)
	}
	// The name created again is a new person and inherits nothing.
	again := &store.User{Username: "dana", Role: "auditor", TokenHash: "td2"}
	must(t, st.CreateUser(ctx, again))
	if _, err := st.UserBySubject(ctx, idp, subjects[0]); err != store.ErrNotFound {
		t.Fatalf("a recreated username inherited a binding: %v", err)
	}
	must(t, st.BindUserSubject(ctx, &store.UserSubject{UserID: again.ID, Issuer: idp, Subject: subjects[0], CreatedBy: "root"}))

	// The issuer rides with the session's user on a parked call and on a
	// delegation; a row without one has none.
	now := time.Now().UTC().Truncate(time.Microsecond)
	for i, iss := range []string{idp, ""} {
		id := string(rune('a' + i))
		p := &store.ParkedCall{CallID: "s-" + id, Agent: "bot", Owner: "olivia", KeyID: 7, Subject: "agent-key:7;user=00u1abcd", Tool: "ssh_exec",
			Args: []byte(`{}`), Approvers: []string{"sre"}, JTI: "sj-" + id, RequestedAt: now.Add(time.Duration(i) * time.Millisecond), ExpiresAt: now.Add(time.Minute),
			SessionUser: "00u1abcd", SessionUserIssuer: iss}
		must(t, st.CreateParkedCall(ctx, p))
		got, err := st.GetParkedCall(ctx, p.CallID)
		must(t, err)
		if got.SessionUserIssuer != iss || got.SessionUser != "00u1abcd" {
			t.Fatalf("parked call read back with issuer %q, want %q", got.SessionUserIssuer, iss)
		}
	}
	listed, err := st.ListParkedCalls(ctx, now)
	must(t, err)
	if len(listed) != 2 || listed[0].SessionUserIssuer != idp || listed[1].SessionUserIssuer != "" {
		t.Fatalf("listed parked calls: %+v", listed)
	}
	root := &store.Delegation{TokenHash: "sh-root", Parent: "orch", Child: "worker", Tools: []string{"ssh_exec"}, ActorChain: "orch>worker",
		RootOwner: "olivia", ExpiresAt: now.Add(time.Hour), SessionUser: "00u1abcd", SessionUserIssuer: idp}
	must(t, st.CreateDelegation(ctx, root))
	plain := &store.Delegation{TokenHash: "sh-plain", Parent: "orch", Child: "helper", Tools: []string{"ssh_exec"}, ActorChain: "orch>helper",
		RootOwner: "olivia", ExpiresAt: now.Add(time.Hour)}
	must(t, st.CreateDelegation(ctx, plain))
	byID, err := st.GetDelegation(ctx, root.ID)
	must(t, err)
	byHash, err := st.GetDelegationByTokenHash(ctx, "sh-root")
	must(t, err)
	if byID.SessionUserIssuer != idp || byHash.SessionUserIssuer != idp || byID.SessionUser != "00u1abcd" {
		t.Fatalf("delegations read back: %+v and %+v", byID, byHash)
	}
	if got, _ := st.GetDelegation(ctx, plain.ID); got == nil || got.SessionUserIssuer != "" || got.SessionUser != "" {
		t.Fatalf("a delegation without a user: %+v", got)
	}
	// Nobody signed in to the server with a subject nobody holds (PAMv2's
	// Phase 4); the store tests of the server's own record are its own.
	if name, err := st.SignedInAs(ctx, "https://nobody.example", "00u-nobody"); err != store.ErrNotFound || name != "" {
		t.Fatalf("a subject nobody signed in with: %q %v", name, err)
	}
}
