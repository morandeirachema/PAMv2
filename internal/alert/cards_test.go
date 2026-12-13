package alert

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

func sampleApproval() *Approval {
	return &Approval{
		CallID: "c0ffee", Agent: "bot", Owner: "alice", ActorChain: "orch>bot", Tool: "ssh_exec",
		Args: `{"command":"echo <https://evil.example|click> [x](https://evil.example) <!channel>","target":"prd"}`,
		Rule: "prod-needs-a-human", Reason: "production change", ExpiresAt: time.Date(2026, 10, 22, 12, 0, 0, 0, time.UTC),
		Approvers: []ApproverLink{{User: "bob", URL: "https://pam.example/api/approvals/c0ffee/decide?t=pal1.a.b"}, {User: "dave", URL: "https://pam.example/api/approvals/c0ffee/decide?t=pal1.c.d"}},
	}
}

func decode(t *testing.T, b []byte) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return m
}

// The JSON format is the event as it has always been: four fields without an
// approval, the approval (with the links, for a relay) only when one is set.
func TestRenderJSONUnchanged(t *testing.T) {
	ev := Event{Type: "broker.approval.pending", Actor: "bot", Detail: "agent bot requests ssh_exec", Time: time.Unix(0, 0).UTC()}
	b, err := Render(FormatJSON, ev)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != `{"type":"broker.approval.pending","actor":"bot","detail":"agent bot requests ssh_exec","time":"1970-01-01T00:00:00Z"}` {
		t.Fatalf("json payload changed: %s", b)
	}
	ev.Approval = sampleApproval()
	m := decode(t, mustRender(t, FormatJSON, ev))
	ap := m["approval"].(map[string]any)
	if ap["call_id"] != "c0ffee" || len(ap["approvers"].([]any)) != 2 {
		t.Fatalf("%v", ap)
	}
}

func mustRender(t *testing.T, f Format, ev Event) []byte {
	t.Helper()
	b, err := Render(f, ev)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The Slack shape: Block Kit, every agent-supplied string as plain_text (no
// mrkdwn anywhere in the blocks), the fallback text escaped, one button per
// approver carrying exactly that approver's link.
func TestRenderSlack(t *testing.T) {
	ev := Event{Type: "broker.approval.pending", Actor: "bot", Detail: "x", Time: time.Now(), Approval: sampleApproval()}
	b := mustRender(t, FormatSlack, ev)
	m := decode(t, b)
	text := m["text"].(string)
	if strings.Contains(text, "<") || !strings.Contains(text, "ssh_exec") {
		t.Fatalf("fallback text not escaped: %q", text)
	}
	blocks := m["blocks"].([]any)
	var kinds []string
	for _, blk := range blocks {
		kinds = append(kinds, blk.(map[string]any)["type"].(string))
	}
	if !slices.Equal(kinds, []string{"header", "section", "section", "context", "actions"}) {
		t.Fatalf("blocks: %v", kinds)
	}
	raw, _ := json.Marshal(blocks)
	if strings.Contains(string(raw), "mrkdwn") {
		t.Fatal("a block parses markdown; untrusted text must be plain_text")
	}
	args := blocks[2].(map[string]any)["text"].(map[string]any)
	if args["type"] != "plain_text" || !strings.Contains(args["text"].(string), "<https://evil.example|click>") {
		t.Fatalf("args block: %v", args)
	}
	buttons := blocks[4].(map[string]any)["elements"].([]any)
	if len(buttons) != 2 {
		t.Fatalf("%d buttons", len(buttons))
	}
	for i, who := range []string{"bob", "dave"} {
		btn := buttons[i].(map[string]any)
		if btn["url"] != ev.Approval.Approvers[i].URL || btn["text"].(map[string]any)["text"] != "Decide as "+who {
			t.Fatalf("button %d: %v", i, btn)
		}
	}
	// Without links: the same card, no buttons, a pointer to the console.
	ev.Approval.Approvers = nil
	m = decode(t, mustRender(t, FormatSlack, ev))
	for _, blk := range m["blocks"].([]any) {
		if blk.(map[string]any)["type"] == "actions" {
			t.Fatal("buttons without links")
		}
	}
	// Any other event: escaped text, plain_text section.
	m = decode(t, mustRender(t, FormatSlack, Event{Type: "command.blocked", Detail: "<!here> rm -rf /"}))
	if strings.Contains(m["text"].(string), "<!here>") {
		t.Fatalf("mention not escaped: %v", m["text"])
	}
}

// The Teams shape: the Workflows webhook envelope around an Adaptive Card,
// markdown escaped in every agent-supplied string, one Action.OpenUrl per
// approver.
func TestRenderTeams(t *testing.T) {
	ev := Event{Type: "broker.approval.pending", Actor: "bot", Detail: "x", Time: time.Now(), Approval: sampleApproval()}
	m := decode(t, mustRender(t, FormatTeams, ev))
	if m["type"] != "message" {
		t.Fatalf("%v", m)
	}
	att := m["attachments"].([]any)[0].(map[string]any)
	if att["contentType"] != "application/vnd.microsoft.card.adaptive" {
		t.Fatalf("%v", att)
	}
	card := att["content"].(map[string]any)
	if card["type"] != "AdaptiveCard" || card["version"] != "1.4" {
		t.Fatalf("%v", card)
	}
	body := card["body"].([]any)
	args := body[2].(map[string]any)["text"].(string)
	if !strings.Contains(args, `\[x\]\(https://evil\.example\)`) || strings.Contains(args, "[x](") {
		t.Fatalf("markdown not escaped: %q", args)
	}
	actions := card["actions"].([]any)
	if len(actions) != 2 || actions[1].(map[string]any)["url"] != ev.Approval.Approvers[1].URL || actions[0].(map[string]any)["type"] != "Action.OpenUrl" {
		t.Fatalf("actions: %v", actions)
	}
}

func TestParseFormatAndClip(t *testing.T) {
	for _, ok := range []string{"json", "Slack", " teams "} {
		if _, err := ParseFormat(ok); err != nil {
			t.Fatalf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "xml", "discord"} {
		if _, err := ParseFormat(bad); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	if got := clip("a\nb\tc", 10); got != "a b c" {
		t.Fatalf("%q", got)
	}
	if got := clip(strings.Repeat("é", 30), 10); len([]rune(got)) != 10 || !strings.HasSuffix(got, "…") {
		t.Fatalf("%q", got)
	}
}

// A Slack-format webhook signs the body it sends, as the JSON one does.
func TestWebhookSlackSigned(t *testing.T) {
	got := make(chan bool, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		got <- Verify([]byte("s3cret-webhook-key"), b, r.Header.Get(SignatureHeader)) && m["blocks"] != nil
	}))
	defer srv.Close()
	NewWebhookFormat(srv.URL, time.Second, "s3cret-webhook-key", FormatSlack).Notify(context.Background(), Event{Type: "x", Detail: "y"})
	select {
	case ok := <-got:
		if !ok {
			t.Fatal("slack delivery not signed or not Block Kit")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("not delivered")
	}
}

// cardText is every string a rendered card carries, one per line, with the
// markdown escapes a channel removes on display taken out: what a human reads.
func cardText(v any) string {
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, strings.ReplaceAll(x, `\`, ""))
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			slices.Sort(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	walk(v)
	return strings.Join(out, "\n")
}

// TestCardNamesWhoTheUserIs (Phase 50): a card names the session's user by
// the id the token carried and, when a PAMvMCP human is bound to it, says who
// that is, in both renderings; a card for a call with no user says nothing.
func TestCardNamesWhoTheUserIs(t *testing.T) {
	for _, f := range []Format{FormatSlack, FormatTeams} {
		for name, c := range map[string]struct {
			set  func(*Approval)
			want string
		}{
			"bound":   {func(a *Approval) { a.ForUser, a.ForUserAccount = "00u7f3a", "dana" }, "00u7f3a (PAMv2 user dana)"},
			"unbound": {func(a *Approval) { a.ForUser = "00u7f3a" }, "00u7f3a"},
			"no user": {func(*Approval) {}, ""},
			// An account with no user is not a state a card is built in, and
			// says nothing if it ever is: the user is what is being named.
			"an account alone": {func(a *Approval) { a.ForUserAccount = "dana" }, ""},
		} {
			ap := sampleApproval()
			c.set(ap)
			text := cardText(decode(t, mustRender(t, f, Event{Type: "broker.approval.pending", Actor: "bot", Detail: "d", Approval: ap})))
			switch {
			case c.want == "" && (strings.Contains(text, "For user") || strings.Contains(text, "PAMv2 user")):
				t.Errorf("%v, %s: a call with no user names one:\n%s", f, name, text)
			case c.want != "" && !strings.Contains(text, "For user: "+c.want+"\n") && !strings.Contains(text, "For user\n"+c.want+"\n"):
				t.Errorf("%v, %s: no %q in\n%s", f, name, c.want, text)
			case name == "unbound" && strings.Contains(text, "PAMv2 user"):
				t.Errorf("%v, %s: an account nobody bound:\n%s", f, name, text)
			}
		}
	}
}
