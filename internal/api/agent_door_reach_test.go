package api_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/api"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
	"github.com/morandeirachema/pamv2/internal/store/memstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// TestTheDoorsReachIsItsAnswer (PAMv2's Phase 36): the estate-wide answer the
// lineage reads is the door's own, target for target: over an estate that
// grants by name, by the agent role, by a safe and by a label rule, and that
// refuses by an expiry, a deny rule, a retrieve-only membership and another
// agent's grant, Reach lists a target for an agent exactly when Reaches lets
// it through, and says why.
func TestTheDoorsReachIsItsAnswer(t *testing.T) {
	ctx := context.Background()
	mk, err := vault.GenerateMasterKey()
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	st := memstore.New()
	resolver, err := auth.NewResolver(st, testAPIKey, "")
	if err != nil {
		t.Fatal(err)
	}
	handler, err := api.New(st, v, resolver, nil, api.Options{})
	if err != nil {
		t.Fatal(err)
	}
	door := handler.AgentDoor()

	safe := func(name string, members ...*store.SafeMember) *int64 {
		sf := &store.Safe{Name: name}
		if err := st.CreateSafe(ctx, sf); err != nil {
			t.Fatal(err)
		}
		for _, m := range members {
			m.SafeID = sf.ID
			if err := st.AddSafeMember(ctx, m); err != nil {
				t.Fatal(err)
			}
		}
		return &sf.ID
	}
	use := []string{store.SafePermUse}
	inSafe := safe("bots", &store.SafeMember{SubjectType: store.GrantSubjectAgent, Subject: "bot", Permissions: use})
	retrieveOnly := safe("readers", &store.SafeMember{SubjectType: store.GrantSubjectAgent, Subject: "bot", Permissions: []string{store.SafePermRetrieve}})

	past := time.Now().Add(-time.Hour)
	grant := func(kind, name string) *store.TargetGrant {
		return &store.TargetGrant{SubjectType: kind, Subject: name}
	}
	expired := grant(store.GrantSubjectAgent, "bot")
	expired.ExpiresAt = &past
	var names []string
	for _, x := range []struct {
		name, labels string
		safe         *int64
		grant        *store.TargetGrant
	}{
		{name: "by-name", grant: grant(store.GrantSubjectAgent, "bot")},
		{name: "by-role", grant: grant("role", "agent")},
		{name: "by-safe", safe: inSafe},
		{name: "by-label", labels: "team=agents"},
		{name: "denied", labels: "tier=vault", grant: grant(store.GrantSubjectAgent, "bot")},
		{name: "expired", grant: expired},
		{name: "retrieve-only", safe: retrieveOnly},
		{name: "another-agents", grant: grant(store.GrantSubjectAgent, "other-bot")},
		{name: "a-persons", grant: grant("user", "bot")},
		{name: "ungated"},
	} {
		tg := &store.Target{Name: x.name, Host: "10.0.0.1", Port: 22, Protocol: "ssh", OSType: "linux", Labels: x.labels, SafeID: x.safe}
		if err := st.CreateTarget(ctx, tg); err != nil {
			t.Fatal(err)
		}
		if x.grant != nil {
			x.grant.TargetID = tg.ID
			if err := st.CreateTargetGrant(ctx, x.grant); err != nil {
				t.Fatal(err)
			}
		}
		names = append(names, x.name)
	}
	for _, r := range []*store.LabelRule{
		{Selector: "team=agents", SubjectType: "role", Subject: "agent", Effect: "allow"},
		{Selector: "tier=vault", SubjectType: "role", Subject: "agent", Effect: store.GrantDeny},
	} {
		if err := st.CreateLabelRule(ctx, r); err != nil {
			t.Fatal(err)
		}
	}

	agents := []string{"bot", "other-bot", "nobody"}
	all, err := door.Reach(ctx, agents)
	if err != nil {
		t.Fatal(err)
	}
	via := map[string]string{}
	for _, agent := range agents {
		var listed, let []string
		for _, rc := range all[agent] {
			listed = append(listed, rc.Target.Name)
			if agent == "bot" {
				via[rc.Target.Name] = rc.Via + "/" + rc.SubjectType + "/" + rc.SafeName
			}
		}
		for _, name := range names {
			ok, err := door.Reaches(ctx, agent, name)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				let = append(let, name)
			}
		}
		slices.Sort(listed)
		slices.Sort(let)
		if !slices.Equal(listed, let) {
			t.Errorf("%s: Reach lists %v, Reaches lets through %v", agent, listed, let)
		}
	}
	want := map[string]string{"by-name": "grant/agent/", "by-role": "grant/role/", "by-safe": "safe/agent/bots", "by-label": "label/role/"}
	for name, why := range want {
		if via[name] != why {
			t.Errorf("%s is reached by %q, want %q", name, via[name], why)
		}
	}
	if len(via) != len(want) {
		t.Errorf("bot reaches %v, want %v", via, want)
	}
}
