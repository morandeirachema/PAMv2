package api_test

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
	servermem "github.com/morandeirachema/pamv2/internal/store/memstore"
)

// TestNoOneGrantsMoreThanTheyHold: people are the server's (PAMv2's Phase 4),
// so a custom profile may carry manage_users without being an administrator.
// Such a person creates, rotates and deletes only people whose capabilities
// they hold, gives only groups they are in, and binds no one to a provider
// subject, as in the server; each refusal is 403 and on record.
func TestNoOneGrantsMoreThanTheyHold(t *testing.T) {
	ctx := context.Background()
	people := servermem.New()
	if err := people.CreateProfile(ctx, &serverstore.Profile{Name: "people-keeper", Capabilities: []string{"read_inventory", "read_audit", "manage_users"}}); err != nil {
		t.Fatal(err)
	}
	if err := people.CreateUser(ctx, &serverstore.User{Username: "kim", Role: "people-keeper", Groups: []string{"ops"}, TokenHash: auth.TokenHash("kim-token")}); err != nil {
		t.Fatal(err)
	}
	h := newMCPHarnessWith(t, adminMCPPolicy, nil)
	h.resolver.Over(people, people)

	h.want(h.do("POST", "/api/users", "kim-token", map[string]any{"username": "ann", "role": "admin"}, nil), 403)
	h.want(h.do("POST", "/api/users", "kim-token", map[string]any{"username": "abe", "role": "approver"}, nil), 403)
	h.want(h.do("POST", "/api/users", "kim-token", map[string]any{"username": "aud", "role": "auditor", "groups": []string{"sre"}}, nil), 403)
	h.want(h.do("POST", "/api/users", "kim-token", map[string]any{"username": "aud", "role": "auditor", "groups": []string{"ops"}}, nil), 201)

	var made struct {
		User struct {
			ID int64 `json:"id"`
		} `json:"user"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "boss", "role": "admin"}, &made), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/users/%d/rotate", made.User.ID), "kim-token", nil, nil), 403)
	h.want(h.do("DELETE", fmt.Sprintf("/api/users/%d", made.User.ID), "kim-token", nil, nil), 403)
	h.want(h.do("POST", fmt.Sprintf("/api/users/%d/subjects", made.User.ID), "kim-token", map[string]any{"issuer": "https://idp.example", "subject": "kim-sub"}, nil), 403)

	evs, err := h.st.ListAudit(ctx, 200)
	if err != nil {
		t.Fatal(err)
	}
	var beyond, group, admin int
	for _, e := range evs {
		if e.Actor != "kim" || e.Action != "auth.denied" {
			continue
		}
		switch {
		case strings.Contains(e.Detail, "reason:beyond-caps"):
			beyond++
		case strings.Contains(e.Detail, "reason:group-not-held group:sre"):
			group++
		case strings.Contains(e.Detail, "reason:admin-only"):
			admin++
		}
	}
	if beyond != 4 || group != 1 || admin != 1 {
		t.Fatalf("refusals on record: %d beyond capabilities, %d groups, %d administrator's acts; want 4, 1, 1", beyond, group, admin)
	}
}

// TestTokensLiveAsLongAsTheServerSays: a token this program issues or rotates
// expires after the server's PAM_USER_TOKEN_TTL_HOURS (PAMv2's Phase 4), and
// one past its expiry is refused, as in the server.
func TestTokensLiveAsLongAsTheServerSays(t *testing.T) {
	ctx := context.Background()
	h := newMCPHarnessWith(t, adminMCPPolicy, func(o *api.Options) { o.UserTokenTTL = 2 * time.Hour })
	type issued struct {
		User struct {
			ID             int64      `json:"id"`
			TokenExpiresAt *time.Time `json:"token_expires_at"`
		} `json:"user"`
		Token string `json:"token"`
	}
	inTwoHours := func(at *time.Time) bool {
		return at != nil && time.Until(*at) > 119*time.Minute && time.Until(*at) <= 2*time.Hour
	}
	var made issued
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "eve", "role": "auditor"}, &made), 201)
	if !inTwoHours(made.User.TokenExpiresAt) {
		t.Fatalf("a new token's expiry: %v", made.User.TokenExpiresAt)
	}
	h.want(h.do("GET", "/api/audit", made.Token, nil, nil), 200)

	past := time.Now().Add(-time.Minute)
	if err := h.st.SetUserToken(ctx, made.User.ID, auth.TokenHash(made.Token), &past); err != nil {
		t.Fatal(err)
	}
	h.want(h.do("GET", "/api/audit", made.Token, nil, nil), 401)

	var rotated issued
	h.want(h.do("POST", fmt.Sprintf("/api/users/%d/rotate", made.User.ID), adminKey, nil, &rotated), 200)
	if !inTwoHours(rotated.User.TokenExpiresAt) {
		t.Fatalf("a rotated token's expiry: %v", rotated.User.TokenExpiresAt)
	}
	h.want(h.do("GET", "/api/audit", rotated.Token, nil, nil), 200)
}

// TestAnAgentStopsWithItsOwner: an agent acts only while the person it acts
// for can (PAMv2's Phase 4). An owner deleted where this program does not see
// it, as the server's console deletes, or locked there, takes the agent with
// them: the call is refused, the key suspended and that put on record once,
// as a deletion here always did.
func TestAnAgentStopsWithItsOwner(t *testing.T) {
	ctx := context.Background()
	suspended := func(h *mcpHarness) int {
		t.Helper()
		k, err := h.st.GetAgentKeyByName(ctx, "bot")
		if err != nil || !k.Disabled {
			t.Fatalf("the agent is not suspended: %+v %v", k, err)
		}
		evs, err := h.st.ListAudit(ctx, 200)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, e := range evs {
			if e.Action == "agent.disable" && strings.Contains(e.Detail, "agent:bot ") && strings.Contains(e.Detail, "reason:owner-not-accountable owner:alice") {
				n++
			}
		}
		return n
	}

	// Deleted straight from the table, with nothing here suspending her agents.
	h := newMCPHarness(t, inventoryPolicy)
	h.initialize(h.botKey)
	alice, err := h.st.GetUserByName(ctx, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if err := h.st.DeleteUser(ctx, alice.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		resp, _ := h.rpc(h.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "c", "version": "1"}})
		h.want(resp, 401)
	}
	if n := suspended(h); n != 1 {
		t.Fatalf("the suspension is on record %d times, want once", n)
	}

	// Locked in the server's table of people.
	h = newMCPHarness(t, inventoryPolicy)
	people := servermem.New()
	until := time.Now().Add(time.Hour)
	if err := people.CreateUser(ctx, &serverstore.User{Username: "alice", Role: "approver", LockedReason: "on leave", LockedUntil: &until, TokenHash: auth.TokenHash("alice-token")}); err != nil {
		t.Fatal(err)
	}
	h.resolver.Over(people, people)
	resp, _ := h.rpc(h.botKey, "", "", "initialize", map[string]any{"protocolVersion": "2025-03-26", "clientInfo": map[string]any{"name": "c", "version": "1"}})
	h.want(resp, 401)
	if n := suspended(h); n != 1 {
		t.Fatalf("the suspension is on record %d times, want once", n)
	}
}
