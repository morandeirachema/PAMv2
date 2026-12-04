package api_test

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/agentbroker/internal/alert"
	"github.com/morandeirachema/pamv2/agentbroker/internal/api"
	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/mcp"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec"
	"github.com/morandeirachema/pamv2/agentbroker/internal/sshexec/sshtest"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

const linkPolicy = `
rules:
  - id: prod-needs-a-human
    tool: ssh_exec
    agents: [bot]
    when: { args.target: prd }
    effect: require_approval
    approvers: [sre-oncall, alice]
    reason: "production change"
`

var linkKey = []byte("approval-link-key-0123456789abcdef")

// linkHarness is the MCP harness with decision links on, an ssh host that
// accepts only the vaulted password, and four humans besides the owner.
type linkHarness struct {
	*mcpHarness
	host   *sshtest.Server
	alerts *alert.Recorder
	sid    string
}

func newLinkHarness(t *testing.T) *linkHarness {
	t.Helper()
	host := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, linkPolicy, func(o *api.Options) {
		o.SSH = sshexec.Config{Timeout: 5 * time.Second}
		o.Alerts, o.ApprovalLinks, o.PublicURL, o.ApprovalLinkKey = rec, true, "https://pam.example.test", linkKey
	})
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": host.Host, "port": host.Port}, &tgt), 201)
	id := int(tgt["id"].(float64))
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/credentials", id), adminKey, map[string]any{"username": "root", "secret": "vaulted-pw"}, nil), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", id), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	// alice owns bot and is named by the rule: four-eyes keeps her off the
	// card. bob and dave are in the group; erin is in it but an auditor; frank
	// approves for another group. Only bob and dave get links.
	for _, u := range []map[string]any{
		{"username": "bob", "role": "approver", "groups": []string{"sre-oncall"}},
		{"username": "dave", "role": "approver", "groups": []string{"sre-oncall"}},
		{"username": "erin", "role": "auditor", "groups": []string{"sre-oncall"}},
		{"username": "frank", "role": "approver", "groups": []string{"dba"}},
	} {
		h.want(h.do("POST", "/api/users", adminKey, u, nil), 201)
	}
	return &linkHarness{mcpHarness: h, host: host, alerts: rec, sid: h.initialize(h.botKey)}
}

// park makes bot ask for a production command and returns the call id, the
// resume token and the pending alert that went out for it.
func (h *linkHarness) park(cmd string) (callID, token string, ev alert.Event) {
	h.t.Helper()
	_, out := h.rpc(h.botKey, h.sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": cmd}})
	res := callResult(h.t, out)
	if res["status"] != "pending_approval" {
		h.t.Fatalf("not parked: %v", res)
	}
	callID, token = res["call_id"].(string), res["resume_token"].(string)
	for {
		select {
		case ev = <-h.alerts.Events:
			if ev.Type == "broker.approval.pending" && ev.Approval != nil && ev.Approval.CallID == callID {
				return callID, token, ev
			}
		case <-time.After(3 * time.Second):
			h.t.Fatal("no pending alert")
		}
	}
}

// link returns the approver's link as a path on this test server (the card
// names PAM_PUBLIC_URL; the path and the token are what matter).
func (h *linkHarness) link(ev alert.Event, who string) string {
	h.t.Helper()
	for _, l := range ev.Approval.Approvers {
		if l.User == who {
			u, err := url.Parse(l.URL)
			if err != nil || u.Scheme != "https" || u.Host != "pam.example.test" {
				h.t.Fatalf("link %q", l.URL)
			}
			return u.RequestURI()
		}
	}
	h.t.Fatalf("no link for %s in %+v", who, ev.Approval.Approvers)
	return ""
}

// hit sends one request to a link path on base: GET, or a POST of form
// values or of a JSON body. It returns the status and the body.
func hit(t *testing.T, base, method, path string, form url.Values, js any, accept string) (int, string) {
	t.Helper()
	var body io.Reader
	ct := ""
	switch {
	case js != nil:
		b, _ := json.Marshal(js)
		body, ct = strings.NewReader(string(b)), "application/json"
	case form != nil:
		body, ct = strings.NewReader(form.Encode()), "application/x-www-form-urlencoded"
	}
	req, _ := http.NewRequest(method, base+path, body)
	if ct != "" {
		req.Header.Set("Content-Type", ct)
	}
	if accept != "" {
		req.Header.Set("Accept", accept)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

func (h *linkHarness) parked(callID string) bool {
	_, err := h.st.GetParkedCall(context.Background(), callID)
	return err == nil
}

func (h *linkHarness) trail(action string) []store.AuditEvent {
	h.t.Helper()
	all, err := h.st.ListAudit(context.Background(), store.MaxAuditPage)
	if err != nil {
		h.t.Fatal(err)
	}
	var out []store.AuditEvent
	for _, e := range all {
		if e.Action == action {
			out = append(out, e)
		}
	}
	return out
}

// TestApprovalLinks: a parked call's card carries one link for each human the
// rule admits and none for its owner; opening a link decides nothing; forged,
// misdirected and stale links are one opaque 404; a stop holds the link; an
// approval through the link runs the call once under the approver's name;
// the link and every other link of the call are dead afterwards.
func TestApprovalLinks(t *testing.T) {
	h := newLinkHarness(t)
	base := h.srv.URL
	callID, token, ev := h.park("systemctl restart nginx")

	var names []string
	for _, l := range ev.Approval.Approvers {
		names = append(names, l.User)
	}
	if strings.Join(names, ",") != "bob,dave" || ev.Approval.Agent != "bot" || ev.Approval.Owner != "alice" || ev.Approval.Tool != "ssh_exec" ||
		!strings.Contains(ev.Approval.Args, "systemctl restart nginx") || ev.Detail != fmt.Sprintf("agent bot (owner alice) requests ssh_exec, call %s", callID) {
		t.Fatalf("card: %+v", ev.Approval)
	}
	issued := h.trail(store.ActionApprovalLinksIssued)
	if len(issued) != 1 || issued[0].Actor != "system" || !strings.Contains(issued[0].Detail, `approvers:"bob,dave"`) || strings.Contains(issued[0].Detail, "pal1.") {
		t.Fatalf("issue row: %+v", issued)
	}
	bob, dave := h.link(ev, "bob"), h.link(ev, "dave")

	// GET shows the call and a form, as HTML or JSON, and decides nothing.
	code, page := hit(t, base, "GET", bob, nil, nil, "")
	if code != 200 || !strings.Contains(page, "deciding as <b>bob</b>") || !strings.Contains(page, "systemctl restart nginx") || !strings.Contains(page, `<form method="post"`) {
		t.Fatalf("page %d: %s", code, page)
	}
	code, js := hit(t, base, "GET", bob, nil, nil, "application/json")
	if code != 200 || !strings.Contains(js, `"approver":"bob"`) {
		t.Fatalf("json view %d: %s", code, js)
	}
	if !h.parked(callID) || len(h.host.Commands()) != 0 {
		t.Fatal("a GET decided")
	}

	// One opaque 404 for every bad link: a forged MAC, another call's path, a
	// token the server never minted, no token at all, and a correctly signed
	// link whose row has expired.
	u, _ := url.Parse(bob)
	tok := u.Query().Get("t")
	forged := tok[:len(tok)-2] + flip(tok[len(tok)-2:])
	otherCall, _, _ := h.park("uptime")
	nonce := base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	mac := hmac.New(sha256.New, linkKey)
	mac.Write([]byte("pamvmcp-approval-link\x00" + callID + "\x00" + nonce))
	stale := "pal1." + nonce + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if err := h.st.CreateApprovalLink(context.Background(), &store.ApprovalLink{JTI: auth.TokenHash(stale), CallID: callID, Approver: "bob", ExpiresAt: time.Now().Add(-time.Second)}); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{
		u.Path + "?t=" + url.QueryEscape(forged),
		"/api/approvals/" + otherCall + "/decide?t=" + url.QueryEscape(tok),
		u.Path + "?t=pal1.AAAA.BBBB",
		u.Path,
		u.Path + "?t=" + url.QueryEscape(stale),
	} {
		code, body := hit(t, base, "POST", p, url.Values{"decision": {"approve"}}, nil, "")
		if code != 404 || !strings.Contains(body, "not valid") {
			t.Fatalf("%s: %d %s", p, code, body)
		}
	}
	if !h.parked(callID) || len(h.host.Commands()) != 0 {
		t.Fatal("a bad link decided")
	}
	if rows := h.trail(store.ActionApprovalLinkRefused); len(rows) != 1 || rows[0].Actor != "anonymous" {
		t.Fatalf("refusals are recorded once a minute per address: %+v", rows)
	}

	// A denial without a reason is refused and spends nothing.
	if code, body := hit(t, base, "POST", bob, url.Values{"decision": {"deny"}}, nil, ""); code != 400 || !strings.Contains(body, "needs a reason") {
		t.Fatalf("deny without reason: %d %s", code, body)
	}
	// The kill switch holds the link: refused, nothing spent, nothing parked moved.
	h.want(h.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": true, "reason": "incident"}, nil), 200)
	if code, _ := hit(t, base, "POST", bob, url.Values{"decision": {"approve"}}, nil, ""); code != 409 {
		t.Fatalf("approve under the kill switch: %d", code)
	}
	h.want(h.do("POST", "/api/killswitch", adminKey, map[string]any{"engaged": false, "reason": "over"}, nil), 200)
	if !h.parked(callID) || len(h.host.Commands()) != 0 {
		t.Fatal("the kill switch let a decision through")
	}

	// Bob approves through the link: the call runs once, as bob decided it.
	code, page = hit(t, base, "POST", bob, url.Values{"decision": {"approve"}, "reason": {"change window CHG-7"}}, nil, "")
	if code != 200 || !strings.Contains(page, "APPROVED by bob") || !strings.Contains(page, "executed") {
		t.Fatalf("approve: %d %s", code, page)
	}
	if cmds := h.host.Commands(); len(cmds) != 1 || cmds[0] != "systemctl restart nginx" {
		t.Fatalf("host ran %v", cmds)
	}
	res := callResult(t, mustRPC(h.mcpHarness, h.botKey, h.sid, "broker/resume", map[string]any{"token": token}))
	if res["status"] != "executed" {
		t.Fatalf("collected %v", res)
	}
	granted := h.trail(store.ActionApprovalGranted)
	if len(granted) != 1 || granted[0].Actor != "bob" || !strings.Contains(granted[0].Detail, "via:link") || !strings.Contains(granted[0].Detail, `reason:"change window CHG-7"`) {
		t.Fatalf("granted row: %+v", granted)
	}
	var decider bool
	for _, e := range mustChain(t, h.mcpHarness) {
		if e.Action == store.ActionApprovalGranted && strings.Contains(e.Detail, `decider:"bob"`) && strings.Contains(e.Detail, "CHG-7") {
			decider = true
		}
	}
	if !decider {
		t.Fatal("the chain does not name bob as the decider")
	}

	// Spent: the same link again, and dave's link for the decided call.
	for _, p := range []string{bob, dave} {
		if code, _ := hit(t, base, "POST", p, url.Values{"decision": {"approve"}}, nil, ""); code != 404 {
			t.Fatalf("%s after the decision: %d", p, code)
		}
		if code, _ := hit(t, base, "GET", p, nil, nil, ""); code != 404 {
			t.Fatalf("GET %s after the decision: %d", p, code)
		}
	}
	if n, _ := h.st.DeleteApprovalLinks(context.Background(), callID); n != 0 {
		t.Fatalf("%d links of a decided call left in the store", n)
	}
	if len(h.host.Commands()) != 1 {
		t.Fatal("the call ran twice")
	}
}

// TestApprovalLinkDenyAndRevokedApprovers: a denial through the link reaches
// the agent with its reason; a link outlives neither its human nor that
// human's place in the rule's groups.
func TestApprovalLinkDenyAndRevokedApprovers(t *testing.T) {
	h := newLinkHarness(t)
	base := h.srv.URL

	callID, token, ev := h.park("rm -rf /var/cache/app")
	code, body := hit(t, base, "POST", h.link(ev, "dave"), nil, map[string]any{"decision": "deny", "reason": "not during the freeze"}, "")
	if code != 200 || !strings.Contains(body, `"status":"denied"`) {
		t.Fatalf("deny: %d %s", code, body)
	}
	res := callResult(t, mustRPC(h.mcpHarness, h.botKey, h.sid, "broker/resume", map[string]any{"token": token}))
	if res["status"] != "denied" || res["reason"] != "not during the freeze" {
		t.Fatalf("agent read %v", res)
	}
	if rows := h.trail(store.ActionApprovalDenied); len(rows) != 1 || rows[0].Actor != "dave" || !strings.Contains(rows[0].Detail, "via:link") {
		t.Fatalf("denied row: %+v", rows)
	}
	if h.parked(callID) || len(h.host.Commands()) != 0 {
		t.Fatal("a denied call ran or stayed parked")
	}

	// bob is deleted, dave is re-created outside the group: their links for
	// the next call are refused and the call stays parked for someone else.
	callID, _, ev = h.park("uptime")
	bobLink, daveLink := h.link(ev, "bob"), h.link(ev, "dave")
	var users []map[string]any
	h.want(h.do("GET", "/api/users", adminKey, nil, &users), 200)
	for _, u := range users {
		if n := u["username"]; n == "bob" || n == "dave" {
			h.want(h.do("DELETE", fmt.Sprintf("/api/users/%d", int(u["id"].(float64))), adminKey, nil, nil), 200)
		}
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dave", "role": "approver", "groups": []string{"dba"}}, nil), 201)
	if code, body := hit(t, base, "POST", bobLink, url.Values{"decision": {"approve"}}, nil, ""); code != 403 || !strings.Contains(body, "may no longer decide") {
		t.Fatalf("deleted approver: %d %s", code, body)
	}
	if code, body := hit(t, base, "POST", daveLink, url.Values{"decision": {"approve"}}, nil, ""); code != 403 || !strings.Contains(body, "approver groups") {
		t.Fatalf("approver out of the group: %d %s", code, body)
	}
	if !h.parked(callID) || len(h.host.Commands()) != 0 {
		t.Fatal("a revoked approver's link moved the call")
	}
	// A link is spent by its first POST whatever the answer: with dave back in
	// the group, his old link still decides nothing (the call is still parked,
	// so only the spent row stops it).
	h.want(h.do("GET", "/api/users", adminKey, nil, &users), 200)
	for _, u := range users {
		if u["username"] == "dave" {
			h.want(h.do("DELETE", fmt.Sprintf("/api/users/%d", int(u["id"].(float64))), adminKey, nil, nil), 200)
		}
	}
	h.want(h.do("POST", "/api/users", adminKey, map[string]any{"username": "dave", "role": "approver", "groups": []string{"sre-oncall"}}, nil), 201)
	if code, _ := hit(t, base, "POST", daveLink, url.Values{"decision": {"approve"}}, nil, ""); code != 404 {
		t.Fatalf("a spent link decided after its human was reinstated: %d", code)
	}
	if !h.parked(callID) || len(h.host.Commands()) != 0 {
		t.Fatal("a spent link moved the call")
	}
	refused := h.trail(store.ActionApprovalRefused)
	// Newest first: dave's refusal, then bob's.
	if len(refused) != 2 || !strings.Contains(refused[1].Detail, "reason:approver-invalid via:link") || !strings.Contains(refused[0].Detail, "reason:not-an-approver via:link") {
		t.Fatalf("refusal rows: %+v", refused)
	}
}

// TestApprovalLinkAcrossReplicas: one link spent on two replicas at the same
// instant decides once; every other click is a 404.
func TestApprovalLinkAcrossReplicas(t *testing.T) {
	a := newLinkHarness(t)
	bb := newBrokerOver(t, a.st, linkPolicy)
	bb.WithApproval(a.st, a.vault, time.Hour)
	s, err := api.New(a.st, a.vault, a.resolver, api.Options{Version: "b", Agents: a.verifier, Broker: bb, Upstream: mcp.ClientConfig{AllowHTTP: true},
		SSH: sshexec.Config{Timeout: 5 * time.Second}, SessionKey: []byte("0123456789abcdef0123456789abcdef"),
		ApprovalLinks: true, PublicURL: "https://pam.example.test", ApprovalLinkKey: linkKey})
	if err != nil {
		t.Fatal(err)
	}
	b := httptest.NewServer(s.Handler())
	t.Cleanup(b.Close)

	for round := range 5 {
		_, _, ev := a.park(fmt.Sprintf("echo round-%d", round))
		link := a.link(ev, "bob")
		var wg sync.WaitGroup
		codes := make(chan int, 4)
		for i := range 4 {
			base := a.srv.URL
			if i%2 == 1 {
				base = b.URL
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				code, _ := hit(t, base, "POST", link, url.Values{"decision": {"approve"}}, nil, "")
				codes <- code
			}()
		}
		wg.Wait()
		close(codes)
		ok := 0
		for c := range codes {
			switch c {
			case 200:
				ok++
			case 404:
			default:
				t.Fatalf("round %d: status %d", round, c)
			}
		}
		if ok != 1 {
			t.Fatalf("round %d: %d decisions, want 1", round, ok)
		}
	}
	if n := len(a.host.Commands()); n != 5 {
		t.Fatalf("host ran %d commands for 5 calls", n)
	}
}

// TestApprovalLinksOff: without links the pending alert is the event it has
// always been and the link route does not exist; links need their options.
func TestApprovalLinksOff(t *testing.T) {
	host := sshtest.Start(t, "root", "vaulted-pw")
	rec := alert.NewRecorder()
	h := newMCPHarnessWith(t, linkPolicy, func(o *api.Options) { o.SSH = sshexec.Config{Timeout: 5 * time.Second}; o.Alerts = rec })
	h.broker.WithApproval(h.st, h.vault, time.Hour)
	var tgt map[string]any
	h.want(h.do("POST", "/api/targets", adminKey, map[string]any{"name": "prd", "host": host.Host, "port": host.Port}, &tgt), 201)
	h.want(h.do("POST", fmt.Sprintf("/api/targets/%d/grants", int(tgt["id"].(float64))), adminKey, map[string]any{"agent": "bot"}, nil), 201)
	sid := h.initialize(h.botKey)
	_, out := h.rpc(h.botKey, sid, "", "tools/call", map[string]any{"name": "ssh_exec", "arguments": map[string]any{"target": "prd", "command": "uptime"}})
	callID := callResult(t, out)["call_id"].(string)
	select {
	case ev := <-rec.Events:
		if ev.Approval != nil {
			t.Fatalf("approval data without links or cards: %+v", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("no alert")
	}
	if code, _ := hit(t, h.srv.URL, "GET", "/api/approvals/"+callID+"/decide?t=x", nil, nil, ""); code != 404 {
		t.Fatalf("link route served while off: %d", code)
	}
	if _, err := api.New(h.st, h.vault, h.resolver, api.Options{ApprovalLinks: true, PublicURL: "https://x", ApprovalLinkKey: linkKey}); err == nil {
		t.Fatal("links without the front door accepted")
	}
	if _, err := api.New(h.st, h.vault, h.resolver, api.Options{Agents: h.verifier, Broker: newBrokerOver(t, h.st, linkPolicy), SessionKey: []byte("0123456789abcdef0123456789abcdef"), ApprovalLinks: true, ApprovalLinkKey: linkKey}); err == nil {
		t.Fatal("links without a public URL accepted")
	}
}

// flip changes the last characters of a base64url string to another valid one.
func flip(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == 'A' {
			b.WriteRune('B')
		} else {
			b.WriteRune('A')
		}
	}
	return b.String()
}
