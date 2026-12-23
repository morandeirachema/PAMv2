package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/morandeirachema/pamv2/internal/agents/sshexec/sshtest"
)

const agentExecPolicy = `
rules:
  - id: ssh
    tool: ssh_exec
    agents: [bot]
    effect: allow
  - id: winrm
    tool: winrm_exec
    agents: [bot]
    effect: allow
`

// TestAnAgentsCommandThroughTheWholeServer runs pam-server as it ships, with
// the agent broker on, and an agent that calls ssh_exec and winrm_exec at its
// MCP door. The server's own tools run those two, so what the manual promises
// of them is proven here, through both halves: a host that prints the vaulted
// password hands the agent a token in its place, counted and on record (6.7),
// and a Windows command that says one thing and runs another, or is on the
// deny list in capitals, never reaches the host (6.16).
func TestAnAgentsCommandThroughTheWholeServer(t *testing.T) {
	const password = "vaulted-pw-Zq81"
	linux := sshtest.Start(t, "root", password)
	var reached atomic.Int32
	windows := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		reached.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer windows.Close()
	winHost, winPort, _ := net.SplitHostPort(windows.Listener.Addr().String())
	port, _ := strconv.Atoi(winPort)

	setMinimalEnv(t)
	listen, agents := freeAddr(t), freeAddr(t)
	t.Setenv("PAM_LISTEN_ADDR", listen)
	t.Setenv("PAM_AGENT_BROKER_LISTEN_ADDR", agents)
	t.Setenv("PAM_DATABASE_URL", "memory")
	t.Setenv("PAM_API_KEY_MODE", "always")
	t.Setenv("PAM_POLICY_FILE", writeTemp(t, "policy.yaml", agentExecPolicy))
	t.Setenv("PAM_COMMAND_DENY_FILE", writeTemp(t, "deny.txt", "shutdown\n"))
	t.Setenv("PAM_WINRM_HTTPS", "false")
	t.Setenv("PAM_SSH_HOST_KEY", filepath.Join(t.TempDir(), "host.pem"))
	done := make(chan error, 1)
	go func() { done <- run() }()
	base := "http://" + listen
	waitHealthz(t, http.DefaultClient, base+"/agents/healthz")
	defer shutDown(t, done)

	send := func(url string, headers map[string]string, method string, body any) (http.Header, map[string]any, string) {
		t.Helper()
		raw, _ := json.Marshal(body)
		req, err := http.NewRequest(method, url, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		text, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			t.Fatalf("%s %s: %d %s", method, url, resp.StatusCode, text)
		}
		var out map[string]any
		_ = json.Unmarshal(text, &out)
		return resp.Header, out, string(text)
	}
	admin := map[string]string{"X-API-Key": os.Getenv("PAM_API_KEY")}
	id := func(out map[string]any) int { return int(out["id"].(float64)) }
	for _, tg := range []map[string]any{
		{"name": "lin", "host": linux.Host, "port": linux.Port, "os_type": "linux", "protocol": "ssh"},
		{"name": "win", "host": winHost, "port": port, "os_type": "windows", "protocol": "winrm"},
	} {
		_, made, _ := send(base+"/api/targets", admin, "POST", tg)
		send(base+"/api/credentials", admin, "POST", map[string]any{"target_id": id(made), "username": "root", "secret": password})
		send(fmt.Sprintf("%s/api/targets/%d/grants", base, id(made)), admin, "POST", map[string]any{"subject_type": "agent", "subject": "bot"})
	}
	_, dana, _ := send(base+"/agents/api/users", admin, "POST", map[string]any{"username": "dana", "role": "admin"})
	_, bot, _ := send(base+"/agents/api/agents", map[string]string{"X-API-Key": dana["token"].(string)}, "POST",
		map[string]any{"name": "bot", "owner": "dana", "purpose": "checks"})

	mcp := map[string]string{"Authorization": "Bearer " + bot["key"].(string)}
	rpc := func(method string, params any) (http.Header, map[string]any, string) {
		return send("http://"+agents+"/mcp", mcp, "POST", map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	}
	h, _, _ := rpc("initialize", map[string]any{"protocolVersion": "2025-06-18", "clientInfo": map[string]any{"name": "t", "version": "1"}})
	mcp["Mcp-Session-Id"] = h.Get("Mcp-Session-Id")
	call := func(tool, target, command string) (map[string]any, string) {
		t.Helper()
		_, out, text := rpc("tools/call", map[string]any{"name": tool, "arguments": map[string]any{"target": target, "command": command}})
		res, _ := out["result"].(map[string]any)
		sc, _ := res["structuredContent"].(map[string]any)
		return sc, text
	}

	// The host prints the password PAMv2 signed in with: in a shape the
	// redactor's patterns know, and in none.
	for command, want := range map[string]string{
		"showpw":      "password=[REDACTED:credential]\n",
		"showpw bare": "it is [REDACTED:credential] today\n",
	} {
		res, text := call("ssh_exec", "lin", command)
		if strings.Contains(text, password) {
			t.Errorf("%s: the vaulted password reached the agent: %s", command, text)
		}
		if data, _ := res["result"].(map[string]any); res["status"] != "executed" || res["redactions"] != 1.0 || data["output"] != want {
			t.Errorf("%s: the scrubbed answer: %v", command, res)
		}
	}
	if res, _ := call("ssh_exec", "lin", "uptime"); res["status"] != "executed" || res["redactions"] != nil {
		t.Errorf("an answer with nothing to scrub: %v", res)
	}
	_, _, trail := send(base+"/api/audit?action=broker.result.redacted", admin, "GET", nil)
	if strings.Count(trail, `redactions:1`) != 2 || strings.Contains(trail, password) {
		t.Errorf("the redaction on record: %s", trail)
	}

	// Commands that must not reach the Windows host, and one that does.
	for _, c := range []string{"shutdown /r", "SHUTDOWN /r", "sh^utdown /r", "powershell -enc AAAA", "%COMSPEC:~-7,1%hutdown"} {
		if res, _ := call("winrm_exec", "win", c); res["status"] != "failed" || !strings.Contains(fmt.Sprint(res["reason"]), "command blocked") || reached.Load() != 0 {
			t.Errorf("%q: %v, and the host heard %d requests", c, res, reached.Load())
			reached.Store(0)
		}
	}
	if call("winrm_exec", "win", "whoami"); reached.Load() == 0 {
		t.Error("a harmless command never reached the host, so the test proves nothing")
	}
}
