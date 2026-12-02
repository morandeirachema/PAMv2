package api_test

// connect_reason_test.go covers Phase 301 on the API server's doors: a target
// that requires a typed justification cannot be reached through any of them
// without one, and the reason is on the trail with the session.

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/morandeirachema/pamv1/internal/api"
	"github.com/morandeirachema/pamv1/internal/session"
	"github.com/morandeirachema/pamv1/internal/sshca"
	"github.com/morandeirachema/pamv1/internal/winrm"
	"golang.org/x/crypto/ssh"
)

// withHeader is do() with one extra request header.
func withHeader(t *testing.T, srv *httptest.Server, method, path, key, header, value string, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("X-API-Key", key)
	req.Header.Set("Content-Type", "application/json")
	if header != "" {
		req.Header.Set(header, value)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var b strings.Builder
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		b.Write(buf[:n])
		if rerr != nil {
			break
		}
	}
	return resp.StatusCode, []byte(b.String())
}

// winrmTarget seeds a WinRM target (optionally requiring a reason) with a
// credential, returning its id.
func winrmTarget(t *testing.T, srv *httptest.Server, name string, requireReason bool) int64 {
	t.Helper()
	code, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
		"name": name, "host": "10.0.0.5", "port": 5986, "os_type": "windows", "protocol": "winrm", "require_reason": requireReason,
	})
	if code != http.StatusCreated {
		t.Fatalf("seed target: %d %s", code, data)
	}
	id := int64(jsonMap(t, data)["id"].(float64))
	do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{"target_id": id, "username": "Administrator", "secret": "Win-S3cret!"})
	return id
}

// TestAWinRMRunNeedsItsJustification: the REST WinRM door refuses a
// reason-required target without one — nothing runs, nothing is decrypted —
// and with one the run goes ahead and the reason is on the trail, stamped
// with the session's id.
func TestAWinRMRunNeedsItsJustification(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok\r\n"}}
	srv, st := newTestServerOpts(t, nil, api.Options{WinRM: fake, RecordingDir: t.TempDir(), Sessions: session.NewRegistry()})
	id := winrmTarget(t, srv, "win-01", true)
	path := "/api/targets/" + itoa(id) + "/winrm"

	for why, reason := range map[string]string{"none": "", "too short": "fix it"} {
		code, body := withHeader(t, srv, http.MethodPost, path, testAPIKey, "X-PAM-Reason", reason, `{"command":"whoami"}`)
		if code != http.StatusForbidden || jsonMap(t, body)["reason_required"] != true {
			t.Fatalf("%s: status %d body %s, want 403 with reason_required", why, code, body)
		}
	}
	if fake.gotCmd != "" {
		t.Fatalf("a command ran without a justification: %q", fake.gotCmd)
	}
	denied := auditRows(t, st, "winrm.denied")
	if len(denied) != 2 || denied[0].Detail != "target:win-01 reason:justification-required" {
		t.Fatalf("winrm.denied rows = %+v", denied)
	}

	code, body := withHeader(t, srv, http.MethodPost, path, testAPIKey, "X-PAM-Reason", "  INC-2207   restart the spooler ", `{"command":"whoami"}`)
	if code != http.StatusOK {
		t.Fatalf("run with a justification: %d %s", code, body)
	}
	reasons := auditRows(t, st, "session.reason")
	if len(reasons) != 1 || !strings.HasPrefix(reasons[0].Detail, `target:win-01 path:winrm reason:"INC-2207 restart the spooler" session:`) {
		t.Fatalf("session.reason rows = %+v", reasons)
	}
	// The same session id as the run itself.
	run := auditRows(t, st, "winrm.run")
	if len(run) != 1 || session.AuditIDOf(run[0].Detail) == "" || session.AuditIDOf(run[0].Detail) != session.AuditIDOf(reasons[0].Detail) {
		t.Fatalf("the reason and the run are not the same session: %q / %q", reasons[0].Detail, run[0].Detail)
	}

	// Break-glass is not held to it.
	if code, body := withHeader(t, srv, http.MethodPost, path, breakGlassKey, "", "", `{"command":"whoami"}`); code != http.StatusOK {
		t.Fatalf("break-glass run without a justification: %d %s", code, body)
	}
}

// TestTheDeploymentWideSettingAsksEverywhere: PAM_REQUIRE_CONNECT_REASON
// holds a target with no flag of its own to the same rule; and where neither
// applies, a run needs no reason and a reason given anyway is still recorded.
func TestTheDeploymentWideSettingAsksEverywhere(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok\r\n"}}
	srv, _ := newTestServerOpts(t, nil, api.Options{WinRM: fake, RecordingDir: t.TempDir(), RequireConnectReason: true})
	id := winrmTarget(t, srv, "win-01", false)
	if code, _ := withHeader(t, srv, http.MethodPost, "/api/targets/"+itoa(id)+"/winrm", testAPIKey, "", "", `{"command":"whoami"}`); code != http.StatusForbidden {
		t.Fatalf("under the deployment-wide setting, a run without a reason: status %d, want 403", code)
	}

	srv, st := newTestServerOpts(t, nil, api.Options{WinRM: fake, RecordingDir: t.TempDir()})
	id = winrmTarget(t, srv, "win-02", false)
	path := "/api/targets/" + itoa(id) + "/winrm"
	if code, body := withHeader(t, srv, http.MethodPost, path, testAPIKey, "", "", `{"command":"whoami"}`); code != http.StatusOK {
		t.Fatalf("an ordinary target without a reason: %d %s", code, body)
	}
	if n := len(auditRows(t, st, "session.reason")); n != 0 {
		t.Fatalf("session.reason rows = %d with no reason given, want 0", n)
	}
	if code, _ := withHeader(t, srv, http.MethodPost, path, testAPIKey, "X-PAM-Reason", "routine health check", `{"command":"whoami"}`); code != http.StatusOK {
		t.Fatalf("an ordinary target with a volunteered reason: status %d", code)
	}
	if n := len(auditRows(t, st, "session.reason")); n != 1 {
		t.Fatalf("a volunteered reason was not recorded: %d rows", n)
	}
}

// TestRequireReasonOnATarget: the flag is set, read back and carried through
// a CSV export; a database target cannot carry it, because nothing could ever
// satisfy it there.
func TestRequireReasonOnATarget(t *testing.T) {
	srv, _ := newTestServerOpts(t, nil, api.Options{})
	id := winrmTarget(t, srv, "win-01", true)
	code, data := do(t, srv, http.MethodGet, "/api/targets/"+itoa(id), testAPIKey, nil)
	if code != http.StatusOK || jsonMap(t, data)["require_reason"] != true {
		t.Fatalf("GET target: %d %s", code, data)
	}
	for _, proto := range []string{"postgres", "mssql"} {
		code, body := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
			"name": "db-" + proto, "host": "10.0.0.7", "port": 5432, "os_type": "linux", "protocol": proto, "require_reason": true,
		})
		if code != http.StatusUnprocessableEntity {
			t.Fatalf("a %s target requiring a justification: status %d body %s, want 422", proto, code, body)
		}
	}
	code, data = do(t, srv, http.MethodGet, "/api/inventory/targets.csv", testAPIKey, nil)
	if code != http.StatusOK {
		t.Fatalf("CSV export: %d %s", code, data)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if !strings.HasSuffix(strings.TrimSpace(lines[0]), ",require_reason") || !strings.HasSuffix(strings.TrimSpace(lines[1]), ",true") {
		t.Fatalf("CSV export does not carry require_reason:\n%s", data)
	}
}

// TestADesktopNeedsItsJustification: the portal's viewer refuses a
// reason-required target before the WebSocket is accepted, and with a reason
// in the query string the desktop opens and the reason is on the trail.
func TestADesktopNeedsItsJustification(t *testing.T) {
	g := newJoinGuacd(t, 0)
	srv, st := newTestServerOpts(t, nil, api.Options{GuacdAddr: g.addr, RecordingDir: t.TempDir(), Sessions: session.NewRegistry()})
	_, data := do(t, srv, "POST", "/api/targets", testAPIKey, map[string]any{
		"name": "win-rdp", "host": "10.0.0.9", "port": 3389, "os_type": "windows", "protocol": "rdp", "require_reason": true,
	})
	id := int64(jsonMap(t, data)["id"].(float64))
	do(t, srv, "POST", "/api/credentials", testAPIKey, map[string]any{"target_id": id, "username": "Administrator", "secret": "Rdp-S3cret!"})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	wsBase := "ws" + strings.TrimPrefix(srv.URL, "http")
	mint := func() string {
		_, data := do(t, srv, "POST", "/api/rdp-token", testAPIKey, nil)
		return jsonMap(t, data)["token"].(string)
	}

	if c, resp, err := websocket.Dial(ctx, wsBase+"/api/targets/"+itoa(id)+"/rdp?token="+mint(), &websocket.DialOptions{Subprotocols: []string{"guacamole"}}); err == nil {
		c.Close(websocket.StatusNormalClosure, "")
		t.Fatal("a desktop opened without a justification")
	} else if resp == nil || resp.StatusCode != http.StatusForbidden {
		t.Fatalf("desktop without a justification: %v (response %v), want 403", err, resp)
	}

	owner, _, err := websocket.Dial(ctx, wsBase+"/api/targets/"+itoa(id)+"/rdp?token="+mint()+"&reason="+"quarterly+patch+window", &websocket.DialOptions{Subprotocols: []string{"guacamole"}})
	if err != nil {
		t.Fatalf("desktop with a justification: %v", err)
	}
	g.nextHandshake(t)
	owner.Close(websocket.StatusNormalClosure, "")
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && len(auditRows(t, st, "session.reason")) == 0 {
		time.Sleep(50 * time.Millisecond)
	}
	rows := auditRows(t, st, "session.reason")
	if len(rows) != 1 || !strings.HasPrefix(rows[0].Detail, `target:win-rdp path:rdp reason:"quarterly patch window" session:`) {
		t.Fatalf("session.reason rows = %+v", rows)
	}
}

// TestAnAgentCannotTypeAJustification: an AI agent's tool call has nobody to
// type a reason, so a reason-required target refuses it — the same rule that
// refuses a database client.
func TestAnAgentCannotTypeAJustification(t *testing.T) {
	fake := &fakeWinRM{result: winrm.Result{Stdout: "ok\r\n"}}
	srv, st := newTestServerOpts(t, nil, brokerOpts(t, fake, brokerRules))
	seedWinRMTarget(t, srv, "win-life", "vaulted-pw")
	_, tok := mintAgent(t, srv, "deploy-bot", "team", nil)
	if code, body := callTool(t, srv, tok, "win-life"); code != http.StatusOK || !strings.Contains(string(body), "ok") {
		t.Fatalf("the agent's call before the flag: %d %s", code, body)
	}

	// Turn the flag on for that target.
	_, data := do(t, srv, http.MethodGet, "/api/targets", testAPIKey, nil)
	var tid int64
	for _, row := range jsonArray(t, data) {
		if row["name"] == "win-life" {
			tid = int64(row["id"].(float64))
		}
	}
	if code, body := do(t, srv, http.MethodPut, fmt.Sprintf("/api/targets/%d", tid), testAPIKey, map[string]any{
		"name": "win-life", "host": "10.0.0.5", "port": 5986, "os_type": "windows", "protocol": "winrm", "require_reason": true,
	}); code != http.StatusOK {
		t.Fatalf("update target: %d %s", code, body)
	}
	fake.gotCmd = ""
	_, body := callTool(t, srv, tok, "win-life")
	if fake.gotCmd != "" {
		t.Fatalf("an agent's command ran on a target that requires a justification: %s", body)
	}
	if !strings.Contains(string(body), "justification") {
		t.Fatalf("the refusal does not say why: %s", body)
	}
	found := false
	for _, e := range auditRows(t, st, "session.denied") {
		if strings.Contains(e.Detail, "target:win-life reason:justification-required via:agent-broker") {
			found = true
		}
	}
	if !found {
		t.Fatal("no session.denied row for the agent's refused call")
	}
}

// TestAnSSHCertificateNeedsItsJustification closes the door Phase 301 left
// open. An operator certificate is the one artifact that reaches a target
// off-proxy, so a target that requires a reason must not sign one without
// it: refused with none and with one too short — each before the approval
// gate, so neither spends an approval — and signed with one, which is then on
// the ssh.cert_issued row. A target that requires nothing signs as before.
func TestAnSSHCertificateNeedsItsJustification(t *testing.T) {
	ca := sshca.New(mustTestSigner(t))
	srv, st := newTestServerOpts(t, nil, api.Options{CA: ca})
	for _, tc := range []struct {
		name    string
		require bool
	}{{"ssh-why", true}, {"ssh-plain", false}} {
		code, data := do(t, srv, http.MethodPost, "/api/targets", testAPIKey, map[string]any{
			"name": tc.name, "host": "10.0.0.9", "port": 22, "os_type": "linux", "protocol": "ssh", "require_reason": tc.require,
		})
		if code != http.StatusCreated {
			t.Fatalf("seed target: %d %s", code, data)
		}
		id := int64(jsonMap(t, data)["id"].(float64))
		if code, data := do(t, srv, http.MethodPost, "/api/credentials", testAPIKey, map[string]any{
			"target_id": id, "username": "svc", "secret": "pw",
		}); code != http.StatusCreated {
			t.Fatalf("seed credential: %d %s", code, data)
		}
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
	sign := func(target, reason string) (int, []byte) {
		t.Helper()
		_, chd := do(t, srv, http.MethodPost, "/api/ca/ssh/challenge", testAPIKey, map[string]any{})
		ch, _ := jsonMap(t, chd)["challenge"].(string)
		sig, err := signer.Sign(rand.Reader, []byte(ch))
		if err != nil {
			t.Fatal(err)
		}
		body := fmt.Sprintf(`{"public_key":%q,"challenge":%q,"signature":%q,"target":%q,"principal":"svc"}`,
			pubLine, ch, base64.StdEncoding.EncodeToString(ssh.Marshal(sig)), target)
		header := ""
		if reason != "" {
			header = "X-PAM-Reason"
		}
		return withHeader(t, srv, http.MethodPost, "/api/ca/ssh/sign", testAPIKey, header, reason, body)
	}

	for _, reason := range []string{"", "fix"} {
		code, data := sign("ssh-why", reason)
		if code != http.StatusForbidden || jsonMap(t, data)["reason_required"] != true {
			t.Fatalf("certificate with reason %q: status %d body %s, want 403 reason_required", reason, code, data)
		}
	}
	if n := len(auditRows(t, st, "ssh.cert_issued")); n != 0 {
		t.Fatalf("a refused certificate was issued: %d ssh.cert_issued rows", n)
	}
	if n := len(auditRows(t, st, "ssh.cert_issue_denied")); n != 2 {
		t.Fatalf("want 2 ssh.cert_issue_denied rows, got %d", n)
	}

	code, data := sign("ssh-why", "  INC-4711\tdisk full on /var  ")
	if code != http.StatusOK {
		t.Fatalf("certificate with a reason: %d %s", code, data)
	}
	issued := auditRows(t, st, "ssh.cert_issued")
	if len(issued) != 1 || !strings.Contains(issued[0].Detail, `reason:"INC-4711 disk full on /var"`) {
		t.Fatalf("the reason is not on the issuance row: %+v", issued)
	}

	if code, data := sign("ssh-plain", ""); code != http.StatusOK {
		t.Fatalf("a target that requires no reason: %d %s", code, data)
	}
}
