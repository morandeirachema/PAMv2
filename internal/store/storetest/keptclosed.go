package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// keptClosedContract holds both stores to finding FZ: whatever deletes what
// closed a target, without being an act on that target, leaves it requiring a
// grant, and nothing but SetTargetRequireGrant opens it. It leaves nothing
// behind.
func keptClosedContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	now := time.Now()
	past := now.Add(-time.Minute)
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	target := func(name, labels string) *store.Target {
		t.Helper()
		tg := &store.Target{Name: "fz-" + name, Host: "h", Port: 22, OSType: "linux", Protocol: "ssh", Labels: labels}
		must(st.CreateTarget(ctx, tg))
		return tg
	}
	credential := func(tg *store.Target, user string) *store.Credential {
		t.Helper()
		c := &store.Credential{TargetID: tg.ID, Username: user, SecretType: "password", SecretEnc: "v2:x"}
		must(st.CreateCredential(ctx, c))
		return c
	}
	grant := func(tg *store.Target, subjectType, subject string, cred *store.Credential, ends *time.Time) *store.TargetGrant {
		t.Helper()
		g := &store.TargetGrant{TargetID: tg.ID, SubjectType: subjectType, Subject: subject, ExpiresAt: ends}
		if cred != nil {
			g.CredentialID = &cred.ID
		}
		must(st.CreateTargetGrant(ctx, g))
		return g
	}
	want := func(tg *store.Target, closed bool, why string) {
		t.Helper()
		got, err := st.GetTarget(ctx, tg.ID)
		must(err)
		if got.RequireGrant != closed {
			t.Fatalf("%s: %s requires a grant = %t, want %t", why, tg.Name, got.RequireGrant, closed)
		}
	}

	// Expired grants, swept.
	expired, agents, live := target("expired", ""), target("agents", ""), target("live", "")
	grant(expired, "user", "ada", nil, &past)
	grant(agents, store.GrantSubjectAgent, "robot", nil, &past)
	grant(agents, "role", "agent", nil, &past)
	grant(live, "user", "ada", nil, nil)
	gs, _, err := st.SweepExpiredGrants(ctx, now)
	must(err)
	if len(gs) != 3 {
		t.Fatalf("the sweep removed %d grants, want 3", len(gs))
	}
	want(expired, true, "its only grant expired")
	want(agents, false, "a grant only an agent can hold never closed it")
	want(live, false, "its grant is live")

	// A grant scoped to a credential that is deleted.
	scoped, whole, scopedAgent := target("scoped", ""), target("whole", ""), target("scoped-agent", "")
	ada := credential(scoped, "ada")
	credential(scoped, "root")
	grant(scoped, "user", "ada", ada, nil)
	must(st.DeleteCredential(ctx, ada.ID))
	want(scoped, true, "its only grant went with its credential")
	if left, err := st.ListTargetGrants(ctx, scoped.ID); err != nil || len(left) != 0 {
		t.Fatalf("the scoped grant must go with its credential: %+v err %v", left, err)
	}
	wc := credential(whole, "root")
	must(st.DeleteCredential(ctx, wc.ID))
	want(whole, false, "no grant closed it")
	sc := credential(scopedAgent, "svc")
	grant(scopedAgent, store.GrantSubjectAgent, "robot", sc, nil)
	must(st.DeleteCredential(ctx, sc.ID))
	want(scopedAgent, false, "a grant only an agent can hold never closed it")
	if err := st.DeleteCredential(ctx, sc.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteCredential of a missing one: %v, want ErrNotFound", err)
	}

	// A safe that is deleted.
	inSafe := target("in-safe", "")
	sf := &store.Safe{Name: "fz-safe"}
	must(st.CreateSafe(ctx, sf))
	must(st.AssignTargetSafe(ctx, inSafe.ID, &sf.ID))
	must(st.DeleteSafe(ctx, sf.ID))
	want(inSafe, true, "its safe was deleted")
	if err := st.DeleteSafe(ctx, sf.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteSafe of a missing one: %v, want ErrNotFound", err)
	}

	// A label rule that is deleted.
	labelled, other := target("labelled", "fz=yes"), target("other-label", "fz=no")
	allow := &store.LabelRule{Selector: "fz=yes", SubjectType: "user", Subject: "ada"}
	deny := &store.LabelRule{Selector: "fz=no", SubjectType: "user", Subject: "ada", Effect: store.GrantDeny}
	must(st.CreateLabelRule(ctx, allow))
	must(st.CreateLabelRule(ctx, deny))
	must(st.DeleteLabelRule(ctx, allow.ID))
	must(st.DeleteLabelRule(ctx, deny.ID))
	want(labelled, true, "the allow rule that closed it was deleted")
	want(other, false, "a deny rule closes nothing")
	if err := st.DeleteLabelRule(ctx, allow.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("DeleteLabelRule of a missing one: %v, want ErrNotFound", err)
	}

	// An edit made from a copy read before does not open it, and says so.
	stale := *expired
	stale.RequireGrant, stale.Host = false, "h2"
	must(st.UpdateTarget(ctx, &stale))
	if !stale.RequireGrant {
		t.Fatal("UpdateTarget must refresh RequireGrant from the stored row")
	}
	want(expired, true, "an edit is not an opening")
	// A grant given and taken back by hand does not either.
	must(st.DeleteTargetGrant(ctx, grant(expired, "user", "bob", nil, nil).ID))
	want(expired, true, "a grant came and went")
	// An administrator opens it.
	must(st.SetTargetRequireGrant(ctx, expired.ID, false))
	want(expired, false, "it was opened")
	// By hand on an open target: the documented rule, no grants is open.
	must(st.DeleteTargetGrant(ctx, grant(expired, "user", "bob", nil, nil).ID))
	want(expired, false, "an administrator deleted its last grant by hand")
	if err := st.SetTargetRequireGrant(ctx, 999999999, true); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("SetTargetRequireGrant on a missing target: %v, want ErrNotFound", err)
	}

	// Given at creation, it is stored and listed.
	born := &store.Target{Name: "fz-born", Host: "h", Port: 22, OSType: "linux", Protocol: "ssh", RequireGrant: true}
	must(st.CreateTarget(ctx, born))
	want(born, true, "created so")
	ts, err := st.ListTargets(ctx, 0, born.ID-1)
	must(err)
	if len(ts) == 0 || !ts[0].RequireGrant {
		t.Fatalf("ListTargets must carry require_grant: %+v", ts)
	}
	for _, tg := range []*store.Target{expired, agents, live, scoped, whole, scopedAgent, inSafe, labelled, other, born} {
		must(st.DeleteTarget(ctx, tg.ID))
	}
}
