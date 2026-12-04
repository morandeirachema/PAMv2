package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/agentid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid"
	"github.com/morandeirachema/pamv2/agentbroker/internal/jwtid/jwtidtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
)

// TestPolicyKnowsWhoseUser (gap G63): a rule that names a user can say
// which issuer's. Subject 1001 at the corporate provider is admitted; the
// partner's 1001, through an agent of the partner's provider, is not. The
// rehearsal of one call and the replay of the record read the issuer the
// same way: the binding of the agent whose session carried the user.
func TestPolicyKnowsWhoseUser(t *testing.T) {
	corp := jwtidtest.New(t, "pamvmcp")
	partner := jwtidtest.New(t, "pamvmcp")
	jv, err := jwtid.New([]jwtid.Issuer{
		{Issuer: corp.URL, JWKSURL: corp.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser},
		{Issuer: partner.URL, JWKSURL: partner.JWKSURL(), Audience: "pamvmcp", Delegation: jwtid.DelegationUser},
	})
	if err != nil {
		t.Fatal(err)
	}
	get := func() *jwtid.Verifier { return jv }
	byIssuer := func(issuer string) string {
		return fmt.Sprintf(`
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: hand-on
    tool: delegate
    effect: allow
  - id: one-person
    tool: ssh_exec
    when:
      caller.user: "1001"
      caller.user_issuer: "%s"
    effect: allow
`, issuer)
	}
	late := &lateStore{}
	ssh := sshtest.Start(t, "root", "vaulted-pw")
	h := newMCPHarnessWith(t, byIssuer(corp.URL), func(o *api.Options) {
		o.Issuers = get
		o.Agents = agentid.Chain(o.Agents, agentid.NewJWTVerifier(get, late))
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
	})
	late.st = h.st
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "olivia", "role": "approver"}, nil), 201)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "web", "host": ssh.Host, "port": ssh.Port}, &tgt), 201)
	web := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", web), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	for name, is := range map[string]*jwtidtest.Issuer{"copilot": corp, "partner-copilot": partner} {
		h.want(h.do("POST", "/api/agents", adminKey, map[string]any{"name": name, "owner": "olivia", "identity": map[string]any{"issuer": is.URL, "client": copilotClient}}, nil), 201)
		h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", web), adminKey, map[string]any{"agent": name}, nil), 201)
	}
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", web), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	token := func(is *jwtidtest.Issuer) string {
		return is.Token(t, "ES256", jwtidtest.Claims{Sub: "1001", Extra: map[string]any{"client_id": copilotClient}})
	}
	uptime := map[string]any{"target": "web", "command": "uptime"}

	if res := call(h, token(corp), "ssh_exec", uptime); res["status"] != "executed" || res["rule_id"] != "one-person" {
		t.Fatalf("the corporate 1001: %v", res)
	}
	if res := call(h, token(partner), "ssh_exec", uptime); res["status"] != "denied" {
		t.Fatalf("the partner's 1001: %v", res)
	}
	// A child the corporate 1001's session delegated to acts for that 1001,
	// of that provider: bot holds a key of its own and no issuer.
	del := call(h, token(corp), "delegate", map[string]any{"agent": "bot", "minutes": 4, "tools": []string{"ssh_exec"}})
	if del["status"] != "executed" {
		t.Fatalf("delegate: %v", del)
	}
	if res := call(h, del["result"].(map[string]any)["token"].(string), "ssh_exec", uptime); res["status"] != "executed" || res["rule_id"] != "one-person" {
		t.Fatalf("the corporate 1001's delegate: %v", res)
	}
	if n := len(ssh.Commands()); n != 2 {
		t.Fatalf("the host ran %d commands, want 2", n)
	}

	// The rehearsal reads the issuer from the agent's binding.
	for agent, want := range map[string]string{"copilot": "allow", "partner-copilot": "deny"} {
		var v map[string]any
		h.want(h.do("POST", "/api/policy/evaluate", adminKey, map[string]any{"agent": agent, "tool": "ssh_exec", "args": uptime, "user": "1001"}, &v), 200)
		if v["effect"] != want {
			t.Fatalf("evaluate as %s's 1001: %v, want %s", agent, v, want)
		}
	}

	// So does the replay: the same rule written for the partner's provider
	// turns the corporate call into a denial and the partner's into an allow.
	var sim map[string]any
	h.want(h.do("POST", "/api/policy/simulate", adminKey, map[string]any{"policy": byIssuer(partner.URL)}, &sim), 200)
	changes := map[string]string{}
	for _, c := range sim["changes"].([]any) {
		ch := c.(map[string]any)
		if ch["tool"] == "ssh_exec" {
			changes[fmt.Sprint(ch["agent"])] = fmt.Sprint(ch["from"].(map[string]any)["effect"]) + ">" + fmt.Sprint(ch["to"].(map[string]any)["effect"])
		}
	}
	if changes["copilot"] != "allow>deny" || changes["partner-copilot"] != "deny>allow" || changes["bot"] != "allow>deny" {
		t.Fatalf("the replay: %v (%v)", changes, sim)
	}
	if strings.Contains(fmt.Sprint(sim["unmatched_rules"]), "one-person") {
		t.Fatalf("the rule matched no recorded call: %v", sim)
	}
}
