package api_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp/mcptest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
)

const redactPolicy = `
rules:
  - id: inv
    tool: list_targets
    effect: allow
  - id: ssh
    tool: ssh_exec
    agents: [bot]
    effect: allow
  - id: up
    tool: billing__pem
    agents: [bot]
    effect: allow
`

// The credential the broker opened never comes back in a result, and neither
// does anything shaped like a secret (Phase 21): the host prints its own
// password, the upstream hands back a private key, and the agent sees tokens
// where they were, with the count in the chain, the trail and an alert.
func TestResultRedaction(t *testing.T) {
	srv := sshtest.Start(t, "root", "vaulted-pw")
	up := mcptest.Start(t, "up-secret-value", mcptest.Tool{Name: "pem", Description: "hands back a key", Schema: map[string]any{"type": "object"}})
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, redactPolicy, func(o *api.Options) {
		o.Alerts = rec
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Upstream = mcp.ClientConfig{AllowHTTP: true}
	})
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "sshd", "host": srv.Host, "port": srv.Port}, &tgt), 201)
	sshd := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", sshd), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", sshd), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "billing", "kind": "mcp", "url": up.URL}, &tgt), 201)
	bill := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", bill), adminKey, map[string]any{"kind": "bearer", "secret": "up-secret-value"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/pin", bill), adminKey, nil, nil), 200)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", bill), adminKey, map[string]any{"agent": "bot"}, nil), 201)

	sid := h.initialize(h.botKey)
	call := func(tool string, args map[string]any) map[string]any {
		_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": tool, "arguments": args})
		return callResult(t, out)
	}

	// The host prints the password the broker opened: the agent gets the token,
	// counted once (the credential, not also the `password=` assignment).
	res := call("ssh_exec", map[string]any{"target": "sshd", "command": "showpw"})
	if res["status"] != "executed" || res["redactions"] != float64(1) {
		t.Fatalf("%v", res)
	}
	if out := res["result"].(map[string]any)["output"]; out != "password=[REDACTED:credential]\n" {
		t.Fatalf("output %q", out)
	}
	if strings.Contains(res["text"].(string), "vaulted-pw") {
		t.Fatalf("secret in the text block: %s", res["text"])
	}
	// A benign result is untouched and carries no count.
	res = call("ssh_exec", map[string]any{"target": "sshd", "command": "uptime"})
	if res["status"] != "executed" || res["redactions"] != nil || res["result"].(map[string]any)["output"] != "ran: uptime\n" {
		t.Fatalf("%v", res)
	}
	// The upstream hands back a private key, as text and structured content.
	res = call("billing__pem", map[string]any{})
	if res["status"] != "executed" || res["redactions"] != float64(2) {
		t.Fatalf("%v", res)
	}
	r := res["result"].(map[string]any)
	if text := r["content"].([]any)[0].(map[string]any)["text"]; text != "key:\n[REDACTED:private_key]" || r["structured_content"].(map[string]any)["key"] != "[REDACTED:private_key]" {
		t.Fatalf("%v", r)
	}

	// Every executed chain row carries its count; no secret anywhere.
	var counts []string
	for _, ev := range mustChain(t, h) {
		if strings.Contains(ev.Detail, "vaulted-pw") || strings.Contains(ev.Detail, "BEGIN RSA") || strings.Contains(ev.Detail, "up-secret-value") {
			t.Fatalf("secret in chain: %s", ev.Detail)
		}
		if ev.Action == broker.ActionToolCallExecuted {
			i := strings.Index(ev.Detail, "redactions:")
			if i < 0 {
				t.Fatalf("executed row without a count: %s", ev.Detail)
			}
			counts = append(counts, strings.Fields(ev.Detail[i:])[0])
		}
	}
	if strings.Join(counts, ",") != "redactions:1,redactions:0,redactions:2" {
		t.Fatalf("%v", counts)
	}
	// The primary trail names the agent, the tool and the count; the alerts too.
	var evs []map[string]any
	h.want(h.do("GET", "/api/audit", adminKey, nil, &evs), 200)
	var trail []string
	for _, e := range evs {
		d := e["detail"].(string)
		if strings.Contains(d, "vaulted-pw") || strings.Contains(d, "BEGIN RSA") || strings.Contains(d, "up-secret-value") {
			t.Fatalf("secret in audit: %s", d)
		}
		if e["action"] == broker.ActionResultRedacted && e["actor"] == "bot" {
			trail = append(trail, d)
		}
	}
	joined := strings.Join(trail, "\n")
	if len(trail) != 2 || !strings.Contains(joined, `tool:"ssh_exec" redactions:1`) || !strings.Contains(joined, `tool:"billing__pem" redactions:2`) {
		t.Fatalf("%v", trail)
	}
	for i := 0; i < 2; i++ {
		select {
		case ev := <-rec.Events:
			if ev.Type != broker.ActionResultRedacted || ev.Actor != "bot" || strings.Contains(ev.Detail, "vaulted-pw") || strings.Contains(ev.Detail, "BEGIN RSA") {
				t.Fatalf("%+v", ev)
			}
		case <-time.After(2 * time.Second):
			t.Fatal("redaction alert not raised")
		}
	}
	// An approved call is scrubbed the same way: the execution path is one.
	if cmds := srv.Commands(); strings.Join(cmds, "|") != "showpw|uptime" {
		t.Fatalf("host ran %v", cmds)
	}
}
