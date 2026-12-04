package storetest

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// testAgentBinding covers the Phase 26 slice: a bound agent is created with
// the sentinel hash, resolved by (issuer, subject), one live binding per pair,
// and retirement releases the pair while keeping the row.
func testAgentBinding(t *testing.T, st store.Store) {
	ctx := context.Background()
	const iss, sub = "https://kubernetes.default.svc", "system:serviceaccount:agents:deployer"
	k := &store.AgentKey{Name: "deployer", Owner: "alice", Issuer: iss, Subject: sub, Kind: "custom", Environment: "prod"}
	must(t, st.CreateAgentKey(ctx, k))
	if k.TokenHash != store.BoundTokenHash(k.ID) || !k.Bound() {
		t.Fatalf("bound sentinel not set: %q", k.TokenHash)
	}
	got, err := st.GetAgentKeyByBinding(ctx, iss, "", sub)
	must(t, err)
	if got.ID != k.ID || got.Issuer != iss || got.Subject != sub || got.TokenHash != store.BoundTokenHash(k.ID) || got.Environment != "prod" {
		t.Fatalf("binding round trip: %+v", got)
	}
	raw, _ := json.Marshal(got)
	if !strings.Contains(string(raw), `"issuer":"`+iss+`"`) || strings.Contains(string(raw), "bound:") {
		t.Fatalf("json: %s", raw)
	}
	// The row is also listed and fetched like any other.
	byID, err := st.GetAgentKey(ctx, k.ID)
	must(t, err)
	if byID.Subject != sub {
		t.Fatalf("GetAgentKey lost the binding: %+v", byID)
	}
	// Wrong subject, wrong issuer, empty pair: not found.
	for _, pair := range [][2]string{{iss, "other"}, {"https://other", sub}, {"", ""}, {iss, ""}} {
		if _, err := st.GetAgentKeyByBinding(ctx, pair[0], "", pair[1]); err == nil {
			t.Fatalf("binding %v resolved", pair)
		}
	}
	// One live binding per pair, whatever the name.
	wantErr(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "deployer-2", Owner: "alice", Issuer: iss, Subject: sub}), store.ErrConflict)
	// A key agent is untouched by bindings and never resolves through them.
	plain := &store.AgentKey{Name: "plain", Owner: "alice", TokenHash: "h-plain"}
	must(t, st.CreateAgentKey(ctx, plain))
	if plain.TokenHash != "h-plain" || plain.Bound() {
		t.Fatalf("key agent altered: %+v", plain)
	}
	// Disabled is reported, not filtered: the verifier decides, as for hashes.
	must(t, st.SetAgentKeyDisabled(ctx, k.ID, true))
	got, err = st.GetAgentKeyByBinding(ctx, iss, "", sub)
	must(t, err)
	if !got.Disabled || got.Active(time.Now()) {
		t.Fatal("disabled binding not reported")
	}
	// Retirement keeps the row (the trail) but releases the pair.
	if _, err := st.RetireAgentKey(ctx, k.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAgentKeyByBinding(ctx, iss, "", sub); err == nil {
		t.Fatal("retired binding still resolves")
	}
	retired, _ := st.GetAgentKey(ctx, k.ID)
	if retired.Issuer != iss || retired.TokenHash != store.RetiredTokenHash(k.ID) {
		t.Fatalf("retired row lost its record: %+v", retired)
	}
	k2 := &store.AgentKey{Name: "deployer-2", Owner: "alice", Issuer: iss, Subject: sub}
	must(t, st.CreateAgentKey(ctx, k2))
	got, err = st.GetAgentKeyByBinding(ctx, iss, "", sub)
	must(t, err)
	if got.ID != k2.ID {
		t.Fatalf("pair re-bound to %d, want %d", got.ID, k2.ID)
	}
	// An actor named at another issuer (Phase 62) is another binding: the
	// same issuer and subject bind a second agent under it, each lookup finds
	// its own and never the other, one live binding is per triple, and the
	// column round-trips through every read.
	const actors, actors2 = "https://agents.example", "https://agents-2.example"
	ka := &store.AgentKey{Name: "deployer-at-agents", Owner: "alice", Issuer: iss, ActorIssuer: actors, Subject: sub}
	must(t, st.CreateAgentKey(ctx, ka))
	if ka.TokenHash != store.BoundTokenHash(ka.ID) {
		t.Fatalf("bound sentinel not set under an actor issuer: %q", ka.TokenHash)
	}
	got, err = st.GetAgentKeyByBinding(ctx, iss, actors, sub)
	must(t, err)
	if got.ID != ka.ID || got.ActorIssuer != actors || got.Issuer != iss || got.Subject != sub {
		t.Fatalf("actor binding round trip: %+v", got)
	}
	if plainly, err := st.GetAgentKeyByBinding(ctx, iss, "", sub); err != nil || plainly.ID != k2.ID || plainly.ActorIssuer != "" {
		t.Fatalf("the binding without an actor issuer answered with %+v %v", plainly, err)
	}
	for _, triple := range [][3]string{{iss, actors2, sub}, {actors, "", sub}, {actors, iss, sub}, {iss, actors, "other"}} {
		if _, err := st.GetAgentKeyByBinding(ctx, triple[0], triple[1], triple[2]); err == nil {
			t.Fatalf("binding %v resolved", triple)
		}
	}
	wantErr(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "deployer-at-agents-2", Owner: "alice", Issuer: iss, ActorIssuer: actors, Subject: sub}), store.ErrConflict)
	must(t, st.CreateAgentKey(ctx, &store.AgentKey{Name: "deployer-at-agents-3", Owner: "alice", Issuer: iss, ActorIssuer: actors2, Subject: sub}))
	if byID, err := st.GetAgentKey(ctx, ka.ID); err != nil || byID.ActorIssuer != actors {
		t.Fatalf("GetAgentKey lost the actor issuer: %+v %v", byID, err)
	}
	if byName, err := st.GetAgentKeyByName(ctx, "deployer-at-agents"); err != nil || byName.ActorIssuer != actors {
		t.Fatalf("GetAgentKeyByName lost the actor issuer: %+v %v", byName, err)
	}
	all, err := st.ListAgentKeys(ctx)
	must(t, err)
	listed := map[string]string{}
	for _, a := range all {
		listed[a.Name] = a.ActorIssuer
	}
	if listed["deployer-at-agents"] != actors || listed["deployer-at-agents-3"] != actors2 || listed["deployer-2"] != "" || listed["plain"] != "" {
		t.Fatalf("listed actor issuers: %v", listed)
	}
	if raw, _ := json.Marshal(got); !strings.Contains(string(raw), `"actor_issuer":"`+actors+`"`) {
		t.Fatalf("json: %s", raw)
	}
	// Retiring it releases the triple, and only that one.
	if _, err := st.RetireAgentKey(ctx, ka.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if _, err := st.GetAgentKeyByBinding(ctx, iss, actors, sub); err == nil {
		t.Fatal("retired actor binding still resolves")
	}
	if still, err := st.GetAgentKeyByBinding(ctx, iss, "", sub); err != nil || still.ID != k2.ID {
		t.Fatalf("retiring one binding took another: %+v %v", still, err)
	}
	// The sentinel never answers for a presented hash of the same spelling
	// through the verifier's path, but the store itself is honest about it.
	if _, err := st.GetAgentKeyByTokenHash(ctx, ""); err == nil {
		t.Fatal("empty hash resolved")
	}
}
