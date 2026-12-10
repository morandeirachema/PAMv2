package api_test

import (
	"fmt"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/api"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
)

// scanningRules reads the regular expressions of deploy/secret-scanning's
// gitleaks rules, by rule id.
func scanningRules(t *testing.T) map[string]*regexp.Regexp {
	t.Helper()
	raw, err := os.ReadFile("../../../deploy/secret-scanning/gitleaks.toml")
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]*regexp.Regexp{}
	var id string
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if v, ok := strings.CutPrefix(line, "id = "); ok {
			id = strings.Trim(v, `"`)
		}
		if v, ok := strings.CutPrefix(line, "regex = "); ok {
			rules[id] = regexp.MustCompile(strings.Trim(v, "'"))
		}
	}
	return rules
}

// TestTheScanningRulesRecogniseEveryBearer is PAMv2's Phase 11: an agent key
// minted through the API carries its prefix, and each kind of bearer PAMv2
// mints (an agent's key, a person's token, a delegation) is found by its own
// rule of deploy/secret-scanning/gitleaks.toml and by no other.
func TestTheScanningRulesRecogniseEveryBearer(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	rules := scanningRules(t)
	var person struct {
		Token string `json:"token"`
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "ada", "role": "auditor"}, &person), 201)
	minted := map[string]string{
		"pam-agent-key":        h.botKey,
		"pam-person-token":     person.Token,
		"pam-delegation-token": agentid.NewDelegationToken(),
	}
	if len(rules) != len(minted) {
		t.Fatalf("gitleaks.toml has rules %v; want one for each of %d bearers", rules, len(minted))
	}
	if !strings.HasPrefix(h.botKey, auth.AgentKeyPrefix) || !strings.HasPrefix(person.Token, auth.PersonTokenPrefix) {
		t.Fatalf("minted without their prefixes: agent %q…, person %q…", h.botKey[:6], person.Token[:6])
	}
	for kind, bearer := range minted {
		for id, re := range rules {
			if got, want := re.MatchString("leaked: "+bearer+"\n"), id == kind; got != want {
				t.Errorf("rule %s on a %s: match %v, want %v", id, kind, got, want)
			}
		}
	}
}

// TestAnAgentKeyFromBeforeThePrefixStillWorks: a key minted before Phase 11
// (URL-safe base64, no prefix) is looked up by its hash like any other, so it
// authenticates until it is rotated.
func TestAnAgentKeyFromBeforeThePrefixStillWorks(t *testing.T) {
	h := newMCPHarness(t, inventoryPolicy)
	const old = "Zm9yZ2V0LW1lLW5vdC10aGlzLWlzLWFuLW9sZC1rZXk"
	if err := h.st.CreateAgentKey(t.Context(), &store.AgentKey{Name: "legacy", Owner: "alice", TokenHash: auth.TokenHash(old)}); err != nil {
		t.Fatal(err)
	}
	if id, err := agentid.NewStaticVerifier(h.st).Verify(t.Context(), old); err != nil || id.AgentName != "legacy" {
		t.Fatalf("a key from before the prefix: %+v %v", id, err)
	}
}

// TestACeilingOnAnAgentKeysLife is PAMv2's Phase 11: with
// PAM_AGENT_KEY_MAX_DAYS a key asked for beyond it, or for ever, is refused;
// one within it is issued; a key issued before keeps its own expiry until it
// is rotated, and the rotated key lives no longer than the ceiling allows.
func TestACeilingOnAnAgentKeysLife(t *testing.T) {
	// The deployment sets the ceiling after bot was issued: a second server
	// over the same store, as a restart with PAM_AGENT_KEY_MAX_DAYS would be.
	before := newMCPHarness(t, inventoryPolicy)
	s2, err := api.New(before.st, before.vault, api.NewResolver(adminKey, before.st), api.Options{Version: "test", AgentKeyMaxDays: 30})
	if err != nil {
		t.Fatal(err)
	}
	srv2 := httptest.NewServer(s2.Handler())
	t.Cleanup(srv2.Close)
	h := &harness{t: t, srv: srv2, st: before.st}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "forever", "owner": "alice"}, nil), 400)
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "too-long", "owner": "alice", "expires_in_days": 31}, nil), 400)
	var ag struct {
		Agent struct {
			ID        int64      `json:"id"`
			ExpiresAt *time.Time `json:"expires_at"`
		} `json:"agent"`
		Key string `json:"key"`
	}
	h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": "monthly", "owner": "alice", "expires_in_days": 30}, &ag), 201)
	if ag.Agent.ExpiresAt == nil || ag.Agent.ExpiresAt.After(time.Now().Add(30*24*time.Hour+time.Minute)) {
		t.Fatalf("a key within the ceiling: %+v", ag.Agent)
	}
	// bot was issued before the ceiling, with no expiry: it keeps working.
	var bot *store.AgentKey
	bot, err = h.st.GetAgentKeyByName(t.Context(), "bot")
	if err != nil || bot.ExpiresAt != nil {
		t.Fatalf("bot before rotation: %+v %v", bot, err)
	}
	if id, err := agentid.NewStaticVerifier(h.st).Verify(t.Context(), before.botKey); err != nil || id.AgentName != "bot" {
		t.Fatalf("a key issued before the ceiling: %v", err)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/agents/%d/rotate", bot.ID), adminKey, nil, nil), 200)
	if bot, err = h.st.GetAgentKey(t.Context(), bot.ID); err != nil || bot.ExpiresAt == nil || bot.ExpiresAt.After(time.Now().Add(30*24*time.Hour+time.Minute)) {
		t.Fatalf("a rotated key outlives the ceiling: %+v %v", bot, err)
	}
}
