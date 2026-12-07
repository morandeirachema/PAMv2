package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// agentInventoryContract holds both backends to one behavior for the agent
// broker's inventory (store.AgentInventoryStore and the columns of migration
// 0078, PAMv2's Phase 5): its columns round-trip, UpdateTarget leaves them,
// the conditional writes refuse the state they do not expect, and an agent's
// grants are removed by name alone.
func agentInventoryContract(t *testing.T, st store.Store) {
	t.Helper()
	ctx := context.Background()
	at := time.Now().UTC().Truncate(time.Second)

	api := &store.Target{Name: "agentinv-http", Protocol: "http", URL: "https://api.example.internal/",
		Allow: []string{"GET /v1/*", "POST /v1/jobs"}, CA: "-----BEGIN CERTIFICATE-----", UserLogin: true, Database: "jobs"}
	if err := st.CreateTarget(ctx, api); err != nil {
		t.Fatalf("CreateTarget (the agent broker's columns): %v", err)
	}
	got, err := st.GetTargetByName(ctx, "agentinv-http")
	if err != nil || got.ID != api.ID || got.URL != api.URL || len(got.Allow) != 2 || got.Allow[1] != "POST /v1/jobs" ||
		got.CA != api.CA || !got.UserLogin || got.Database != "jobs" || got.DisabledAt != nil {
		t.Fatalf("GetTargetByName: %+v %v", got, err)
	}
	if _, err := st.GetTargetByName(ctx, "agentinv-HTTP"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a name is exact: %v", err)
	}
	// The server's own edit leaves the agent broker's columns as they are.
	edit := *got
	edit.Host, edit.URL, edit.Allow, edit.UserLogin = "edited", "", nil, false
	if err := st.UpdateTarget(ctx, &edit); err != nil {
		t.Fatalf("UpdateTarget: %v", err)
	}
	if again, err := st.GetTarget(ctx, api.ID); err != nil || again.Host != "edited" || again.URL != api.URL || len(again.Allow) != 2 || !again.UserLogin {
		t.Fatalf("UpdateTarget touched the agent broker's columns: %+v %v", again, err)
	}

	// The stop: once, then only the other way.
	if err := st.DisableTarget(ctx, api.ID, at, "alice", "incident 42"); err != nil {
		t.Fatalf("DisableTarget: %v", err)
	}
	if err := st.DisableTarget(ctx, api.ID, at, "bob", "again"); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second stop: %v", err)
	}
	if stopped, _ := st.GetTarget(ctx, api.ID); stopped.DisabledAt == nil || !stopped.DisabledAt.Equal(at) || stopped.DisabledBy != "alice" || stopped.DisabledReason != "incident 42" {
		t.Fatalf("the stop was not kept: %+v", stopped)
	}
	if err := st.EnableTarget(ctx, api.ID); err != nil {
		t.Fatalf("EnableTarget: %v", err)
	}
	if err := st.EnableTarget(ctx, api.ID); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("starting a target that is not stopped: %v", err)
	}
	if err := st.DisableTarget(ctx, 1<<40, at, "alice", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("stopping no target: %v", err)
	}
	if err := st.EnableTarget(ctx, 1<<40); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("starting no target: %v", err)
	}

	// A reserved id is kept, and used once.
	id, err := st.ReserveCredentialID(ctx)
	if err != nil || id <= 0 {
		t.Fatalf("ReserveCredentialID: %d %v", id, err)
	}
	login := &store.Credential{ID: id, TargetID: api.ID, Username: "svc", SecretType: "oauth_login", SecretEnc: "v2:pending",
		TokenURL: "https://idp.example/token", ClientID: "pam", Resource: "https://api.example.internal/", ForUser: "carol",
		ForUserIssuer: "https://idp.example", AuthIssuer: "https://idp.example", Registration: "manual", ClientAuth: "private_key_jwt",
		HeaderName: "X-Token", PublicKey: "ssh-ed25519 AAAA", Template: "tmpl", RevokeURL: "https://idp.example/revoke"}
	if err := st.CreateCredential(ctx, login); err != nil || login.ID != id {
		t.Fatalf("CreateCredential with a reserved id: %d %v", login.ID, err)
	}
	if err := st.CreateCredential(ctx, &store.Credential{ID: id, TargetID: api.ID, Username: "twice", SecretType: "bearer"}); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a reserved id used twice: %v", err)
	}
	c, err := st.GetCredential(ctx, id)
	if err != nil || c.TokenURL != login.TokenURL || c.Resource != login.Resource || c.ForUser != "carol" || c.ClientAuth != "private_key_jwt" ||
		c.HeaderName != "X-Token" || c.RevokeURL != login.RevokeURL || c.ConnectedAt != nil {
		t.Fatalf("GetCredential (the agent broker's columns): %+v %v", c, err)
	}
	if listed, err := st.ListCredentialsMeta(ctx, api.ID, 0, 0); err != nil || len(listed) != 1 || listed[0].ClientID != "pam" || listed[0].SecretEnc != "" {
		t.Fatalf("ListCredentialsMeta: %+v %v", listed, err)
	}
	// One OAuth login per target and person (issuer and subject).
	twice := &store.Credential{TargetID: api.ID, Username: "svc2", SecretType: "oauth_login", ForUser: "carol", ForUserIssuer: "https://idp.example"}
	if err := st.CreateCredential(ctx, twice); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("a second OAuth login for one person: %v", err)
	}
	elsewhere := &store.Credential{TargetID: api.ID, Username: "svc2", SecretType: "oauth_login", ForUser: "carol", ForUserIssuer: "https://partner.example"}
	if err := st.CreateCredential(ctx, elsewhere); err != nil {
		t.Fatalf("one person's login at another issuer: %v", err)
	}
	if err := st.DeleteCredential(ctx, elsewhere.ID); err != nil {
		t.Fatalf("DeleteCredential: %v", err)
	}

	// An OAuth login completes once, from the envelope it opened.
	if err := st.ConnectCredential(ctx, id, "v2:other", "v2:refresh", "read", at); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("connecting from another envelope: %v", err)
	}
	if err := st.ConnectCredential(ctx, id, "v2:pending", "v2:refresh", "read write", at); err != nil {
		t.Fatalf("ConnectCredential: %v", err)
	}
	if err := st.ConnectCredential(ctx, id, "v2:refresh", "v2:again", "read", at); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("connecting a connected credential: %v", err)
	}
	if c, _ := st.GetCredential(ctx, id); c.SecretEnc != "v2:refresh" || c.Scope != "read write" || c.ConnectedAt == nil || !c.ConnectedAt.Equal(at) {
		t.Fatalf("the connection was not kept: %+v", c)
	}
	if err := st.SetScopeChallenge(ctx, id, "admin"); err != nil {
		t.Fatalf("SetScopeChallenge: %v", err)
	}
	if c, _ := st.GetCredential(ctx, id); c.ScopeChallenge != "admin" {
		t.Fatalf("the scope challenge was not kept: %+v", c)
	}

	// A rotation swaps only the envelope it opened, and clears DoubleLock.
	bearer := &store.Credential{TargetID: api.ID, Username: "bot", SecretType: "bearer", SecretEnc: "v2:one"}
	if err := st.CreateCredential(ctx, bearer); err != nil {
		t.Fatalf("CreateCredential: %v", err)
	}
	if err := st.SetScopeChallenge(ctx, bearer.ID, "x"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a scope challenge on a credential that is not an oauth_login: %v", err)
	}
	if err := st.SetCredentialDoubleLock(ctx, bearer.ID, "holder", "verifier", "enc"); err != nil {
		t.Fatalf("SetCredentialDoubleLock: %v", err)
	}
	if err := st.SwapCredentialSecret(ctx, bearer.ID, "v2:stale", "v2:two", at); !errors.Is(err, store.ErrConflict) {
		t.Fatalf("swapping from a stale envelope: %v", err)
	}
	if err := st.SwapCredentialSecret(ctx, bearer.ID, "v2:one", "v2:two", at); err != nil {
		t.Fatalf("SwapCredentialSecret: %v", err)
	}
	if c, _ := st.GetCredential(ctx, bearer.ID); c.SecretEnc != "v2:two" || c.RotatedAt == nil || c.DoubleLockHolder != "" || c.DoubleLockEnc != "" {
		t.Fatalf("the swap: %+v", c)
	}
	if err := st.SwapCredentialSecret(ctx, 1<<40, "a", "b", at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("swapping no credential: %v", err)
	}

	// A grant to an agent carries its reason and namespaces, is touched, and
	// is removed by the agent's name, on one target or on all.
	other := &store.Target{Name: "agentinv-k8s", Protocol: "kubernetes", URL: "https://k8s.example:6443"}
	if err := st.CreateTarget(ctx, other); err != nil {
		t.Fatalf("CreateTarget: %v", err)
	}
	g := &store.TargetGrant{TargetID: other.ID, SubjectType: store.GrantSubjectAgent, Subject: "deploy-bot", CreatedBy: "alice",
		Justification: "rollouts", Namespaces: []string{"prod", "staging"}}
	if err := st.CreateTargetGrant(ctx, g); err != nil || g.CreatedAt.IsZero() {
		t.Fatalf("CreateTargetGrant (an agent): %+v %v", g, err)
	}
	if err := st.CreateTargetGrant(ctx, &store.TargetGrant{TargetID: api.ID, SubjectType: store.GrantSubjectAgent, Subject: "deploy-bot"}); err != nil {
		t.Fatalf("CreateTargetGrant: %v", err)
	}
	if err := st.TouchTargetGrant(ctx, g.ID, at); err != nil {
		t.Fatalf("TouchTargetGrant: %v", err)
	}
	if err := st.TouchTargetGrant(ctx, 1<<40, at); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("touching no grant: %v", err)
	}
	gs, err := st.ListTargetGrants(ctx, other.ID)
	if err != nil || len(gs) != 1 || gs[0].Justification != "rollouts" || len(gs[0].Namespaces) != 2 || gs[0].Namespaces[1] != "staging" ||
		gs[0].LastUsedAt == nil || !gs[0].LastUsedAt.Equal(at) || gs[0].CreatedAt.IsZero() {
		t.Fatalf("ListTargetGrants (an agent's): %+v %v", gs, err)
	}
	if eff, err := st.EffectiveTargetGrants(ctx, other.ID); err != nil || len(eff) != 1 || len(eff[0].Namespaces) != 2 {
		t.Fatalf("EffectiveTargetGrants carries the namespaces: %+v %v", eff, err)
	}
	// A grant only an agent can hold gates no person (PAMv2's Phase 5, step
	// 5b): by name, or to the role agent. A person's grant still does.
	gatedNow := func() bool {
		ids, err := st.GatedTargetIDs(ctx)
		if err != nil {
			t.Fatalf("GatedTargetIDs: %v", err)
		}
		for _, id := range ids {
			if id == other.ID {
				return true
			}
		}
		return false
	}
	if gatedNow() {
		t.Fatal("a target only an agent is granted is gated for people")
	}
	role := &store.TargetGrant{TargetID: other.ID, SubjectType: "role", Subject: "agent"}
	if err := st.CreateTargetGrant(ctx, role); err != nil {
		t.Fatalf("CreateTargetGrant (the role agent): %v", err)
	}
	if gatedNow() {
		t.Fatal("a target only the role agent is granted is gated for people")
	}
	person := &store.TargetGrant{TargetID: other.ID, SubjectType: "user", Subject: "dana"}
	if err := st.CreateTargetGrant(ctx, person); err != nil {
		t.Fatalf("CreateTargetGrant (a person): %v", err)
	}
	if !gatedNow() {
		t.Fatal("a person's grant no longer gates the target")
	}
	for _, id := range []int64{role.ID, person.ID} {
		if err := st.DeleteTargetGrant(ctx, id); err != nil {
			t.Fatalf("DeleteTargetGrant: %v", err)
		}
	}
	// The agents' grants are listed, of one target or of all, and only an
	// agent's grant is removed by id.
	if all, err := st.ListAgentGrants(ctx, 0); err != nil || len(all) != 2 || all[0].Subject != "deploy-bot" {
		t.Fatalf("ListAgentGrants (all): %+v %v", all, err)
	}
	if one, err := st.ListAgentGrants(ctx, other.ID); err != nil || len(one) != 1 || len(one[0].Namespaces) != 2 {
		t.Fatalf("ListAgentGrants (one target): %+v %v", one, err)
	}
	keep := &store.TargetGrant{TargetID: other.ID, SubjectType: "user", Subject: "erin"}
	if err := st.CreateTargetGrant(ctx, keep); err != nil {
		t.Fatalf("CreateTargetGrant: %v", err)
	}
	if err := st.DeleteAgentGrant(ctx, keep.ID); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a person's grant removed as an agent's: %v", err)
	}
	if err := st.DeleteTargetGrant(ctx, keep.ID); err != nil {
		t.Fatalf("DeleteTargetGrant: %v", err)
	}
	extra := &store.TargetGrant{TargetID: other.ID, SubjectType: store.GrantSubjectAgent, Subject: "other-bot"}
	if err := st.CreateTargetGrant(ctx, extra); err != nil {
		t.Fatalf("CreateTargetGrant: %v", err)
	}
	if err := st.DeleteAgentGrant(ctx, extra.ID); err != nil {
		t.Fatalf("DeleteAgentGrant: %v", err)
	}
	if n, err := st.DeleteAgentGrants(ctx, other.ID, "deploy-bot"); err != nil || n != 1 {
		t.Fatalf("DeleteAgentGrants on one target: %d %v", n, err)
	}
	if _, err := st.DeleteAgentGrants(ctx, other.ID, "deploy-bot"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("an agent with no grant on the target: %v", err)
	}
	if n, err := st.DeleteAgentGrants(ctx, 0, "deploy-bot"); err != nil || n != 1 {
		t.Fatalf("DeleteAgentGrants everywhere: %d %v", n, err)
	}
	for _, id := range []int64{api.ID, other.ID} {
		if err := st.DeleteTarget(ctx, id); err != nil {
			t.Fatalf("DeleteTarget: %v", err)
		}
	}
}
