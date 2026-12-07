package alert

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// Approval channels (Phase 38). A parked call's alert can carry the call in a
// structured form and, when decision links are on, one signed single-use link
// per human the rule names. The webhook renders it in one of three shapes: the
// JSON event as always (the links under `approval.approvers`, for a relay that
// delivers each link to its own human), a Slack Block Kit message, or a
// Microsoft Teams Adaptive Card. Every string that came from an agent is
// untrusted: Slack gets it only as plain_text (never mrkdwn) and the fallback
// text escaped, Teams gets it markdown-escaped, and all of it is bounded.

// Format is the shape of a webhook delivery.
type Format string

const (
	FormatJSON  Format = "json"
	FormatSlack Format = "slack"
	FormatTeams Format = "teams"
)

// ParseFormat validates a PAM_ALERT_FORMAT value.
func ParseFormat(s string) (Format, error) {
	switch f := Format(strings.ToLower(strings.TrimSpace(s))); f {
	case FormatJSON, FormatSlack, FormatTeams:
		return f, nil
	}
	return "", fmt.Errorf("alert: format must be json, slack or teams, got %q", s)
}

// forWhom is the session's user as a card names them: the `sub`, and the
// PAMvMCP human bound to it when there is one.
func (a *Approval) forWhom() string {
	if a.ForUserAccount == "" {
		return a.ForUser
	}
	return a.ForUser + " (PAMv2 user " + a.ForUserAccount + ")"
}

// Approval is a parked call as a card shows it: what a human needs to decide,
// never a credential. Args is a bounded, redacted summary of the arguments.
type Approval struct {
	CallID string `json:"call_id"`
	Agent  string `json:"agent"`
	Owner  string `json:"owner"`
	// ForUser is the human behind the session that parked the call (Phase 47);
	// ForUserAccount the PAMvMCP human bound to them, when there is one (Phase
	// 50): who an opaque `sub` is.
	ForUser        string    `json:"for_user,omitempty"`
	ForUserAccount string    `json:"for_user_account,omitempty"`
	ActorChain     string    `json:"actor_chain,omitempty"`
	Tool           string    `json:"tool"`
	Args           string    `json:"args"`
	Rule           string    `json:"rule,omitempty"`
	Reason         string    `json:"reason,omitempty"`
	ExpiresAt      time.Time `json:"expires_at"`
	// AgentPurpose is the purpose an administrator registered for the agent
	// (Phase 58 shows it beside the call).
	AgentPurpose string `json:"agent_purpose,omitempty"`
	// Plan is a request_plan call's plan (Phase 58): its purpose in the
	// agent's own words, its window, and every step, each bounded and
	// redacted. A card shows it in place of the arguments.
	Plan      *Plan          `json:"plan,omitempty"`
	Approvers []ApproverLink `json:"approvers,omitempty"`
	// More counts eligible humans beyond the links minted (MaxLinks).
	More int `json:"more_approvers,omitempty"`
}

// Plan is a parked plan as a card shows it. Purpose is the agent's words,
// shown quoted and labelled as such; each step's Args is bounded and redacted.
type Plan struct {
	Purpose string     `json:"purpose"`
	Minutes int        `json:"minutes"`
	Steps   []PlanStep `json:"steps"`
}

// PlanStep is one step of a Plan, and whether this approval covers it or
// policy allows it as it is.
type PlanStep struct {
	Tool          string `json:"tool"`
	Args          string `json:"args"`
	NeedsApproval bool   `json:"needs_approval"`
}

// heading is the plan's first line on a card.
func (p *Plan) heading() string {
	return fmt.Sprintf("Plan, in the agent's own words: %q. For %d minute(s) once approved; %d step(s):", p.Purpose, p.Minutes, len(p.Steps))
}

// line is one step on a card.
func (st PlanStep) line(i int) string {
	covers := "policy allows it as it is"
	if st.NeedsApproval {
		covers = "this approval covers it, once"
	}
	return fmt.Sprintf("%d. %s %s (%s)", i+1, st.Tool, st.Args, covers)
}

// registered is the agent's registered purpose as a card labels it.
func (a *Approval) registered() string { return fmt.Sprintf("Registered purpose: %q", a.AgentPurpose) }

// ApproverLink is one human's decision link: whoever holds URL decides as
// User, once, until the call's window closes.
type ApproverLink struct {
	User string `json:"user"`
	URL  string `json:"url"`
}

// MaxLinks bounds the links one card carries (Slack allows 25 elements in an
// actions block); the rest of the eligible humans decide in the console.
const MaxLinks = 25

// Render produces the body a delivery POSTs in the given format.
func Render(f Format, ev Event) ([]byte, error) {
	switch f {
	case FormatSlack:
		return json.Marshal(slackMessage(ev))
	case FormatTeams:
		return json.Marshal(teamsMessage(ev))
	default:
		return json.Marshal(ev)
	}
}

// clip bounds s to n runes, marking a cut with an ellipsis, and folds control
// characters (newlines included) to spaces so no value can start a new block.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}

// --- Slack ---

// slackEscape is Slack's own rule for text it parses as mrkdwn: &, < and >
// escaped, so `<https://x|label>`, `<!channel>` and `<@U…>` stay literal.
func slackEscape(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func plain(s string, n int) map[string]any {
	return map[string]any{"type": "plain_text", "text": clip(s, n), "emoji": false}
}

func slackMessage(ev Event) map[string]any {
	a := ev.Approval
	if a == nil {
		text := clip(ev.Type+": "+ev.Detail, 2900)
		return map[string]any{
			"text":   slackEscape(text),
			"blocks": []any{map[string]any{"type": "section", "text": plain(text, 2900)}},
		}
	}
	who := a.Agent
	if a.ActorChain != "" {
		who = a.Agent + " (via " + a.ActorChain + ")"
	}
	fields := []any{
		plain("Agent: "+who, 1900), plain("Owner: "+a.Owner, 1900),
		plain("Tool: "+a.Tool, 1900), plain("Expires: "+a.ExpiresAt.UTC().Format(time.RFC3339), 1900),
	}
	if a.ForUser != "" {
		fields = append(fields, plain("For user: "+a.forWhom(), 1900))
	}
	if a.Rule != "" {
		fields = append(fields, plain("Rule: "+a.Rule, 1900))
	}
	if a.Reason != "" {
		fields = append(fields, plain("Reason: "+a.Reason, 1900))
	}
	if a.AgentPurpose != "" {
		fields = append(fields, plain(a.registered(), 1900))
	}
	blocks := []any{
		map[string]any{"type": "header", "text": plain("Approval needed: "+a.Tool, 150)},
		map[string]any{"type": "section", "fields": fields},
	}
	if a.Plan != nil {
		blocks = append(blocks, map[string]any{"type": "section", "text": plain(a.Plan.heading(), 2900)})
		for i, st := range a.Plan.Steps {
			blocks = append(blocks, map[string]any{"type": "section", "text": plain(st.line(i), 2900)})
		}
	} else {
		blocks = append(blocks, map[string]any{"type": "section", "text": plain("Arguments: "+a.Args, 2900)})
	}
	note := "Call " + a.CallID + ". Each button decides as the human it names, once."
	if len(a.Approvers) == 0 {
		note = "Call " + a.CallID + ". Decide in the agent broker's console."
	} else if a.More > 0 {
		note += fmt.Sprintf(" %d more approver(s) decide in the console.", a.More)
	}
	blocks = append(blocks, map[string]any{"type": "context", "elements": []any{plain(note, 2900)}})
	if len(a.Approvers) > 0 {
		var buttons []any
		for i, l := range a.Approvers {
			if i == MaxLinks {
				break
			}
			buttons = append(buttons, map[string]any{
				"type": "button", "action_id": fmt.Sprintf("pamvmcp-decide-%d", i),
				"text": plain("Decide as "+l.User, 75), "url": l.URL,
			})
		}
		blocks = append(blocks, map[string]any{"type": "actions", "elements": buttons})
	}
	return map[string]any{
		"text":   slackEscape(clip(fmt.Sprintf("PAMv2: approval needed: %s requests %s (call %s)", who, a.Tool, a.CallID), 2900)),
		"blocks": blocks,
	}
}

// --- Microsoft Teams ---

// teamsEscape backslash-escapes every character Adaptive Card markdown reads,
// so an argument like `[click](https://evil)` renders as itself, not a link.
func teamsEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if strings.ContainsRune("\\`*_{}[]()<>#+-.!|~", r) {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

func tb(s string, n int, extra map[string]any) map[string]any {
	m := map[string]any{"type": "TextBlock", "text": teamsEscape(clip(s, n)), "wrap": true}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func fact(title, value string) map[string]any {
	return map[string]any{"title": title, "value": teamsEscape(clip(value, 500))}
}

func teamsMessage(ev Event) map[string]any {
	card := map[string]any{
		"$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
		"type":    "AdaptiveCard",
		"version": "1.4",
	}
	a := ev.Approval
	if a == nil {
		card["body"] = []any{
			tb(ev.Type, 200, map[string]any{"weight": "Bolder"}),
			tb(ev.Detail, 2900, nil),
		}
	} else {
		facts := []any{fact("Agent", a.Agent), fact("Owner", a.Owner), fact("Tool", a.Tool), fact("Expires", a.ExpiresAt.UTC().Format(time.RFC3339)), fact("Call", a.CallID)}
		if a.ForUser != "" {
			facts = append(facts, fact("For user", a.forWhom()))
		}
		if a.ActorChain != "" {
			facts = append(facts, fact("Actor chain", a.ActorChain))
		}
		if a.Rule != "" {
			facts = append(facts, fact("Rule", a.Rule))
		}
		if a.Reason != "" {
			facts = append(facts, fact("Reason", a.Reason))
		}
		if a.AgentPurpose != "" {
			facts = append(facts, fact("Registered purpose", fmt.Sprintf("%q", a.AgentPurpose)))
		}
		note := "Each button decides as the human it names, once."
		if len(a.Approvers) == 0 {
			note = "Decide in the agent broker's console."
		} else if a.More > 0 {
			note += fmt.Sprintf(" %d more approver(s) decide in the console.", a.More)
		}
		body := []any{
			tb("Approval needed: "+a.Tool, 150, map[string]any{"weight": "Bolder", "size": "Medium"}),
			map[string]any{"type": "FactSet", "facts": facts},
		}
		if a.Plan != nil {
			body = append(body, tb(a.Plan.heading(), 2900, nil))
			for i, st := range a.Plan.Steps {
				body = append(body, tb(st.line(i), 2900, map[string]any{"fontType": "Monospace"}))
			}
		} else {
			body = append(body, tb("Arguments: "+a.Args, 2900, map[string]any{"fontType": "Monospace"}))
		}
		card["body"] = append(body, tb(note, 500, map[string]any{"isSubtle": true}))
		var actions []any
		for i, l := range a.Approvers {
			if i == MaxLinks {
				break
			}
			actions = append(actions, map[string]any{"type": "Action.OpenUrl", "title": clip("Decide as "+l.User, 75), "url": l.URL})
		}
		if len(actions) > 0 {
			card["actions"] = actions
		}
	}
	return map[string]any{
		"type": "message",
		"attachments": []any{map[string]any{
			"contentType": "application/vnd.microsoft.card.adaptive",
			"contentUrl":  nil,
			"content":     card,
		}},
	}
}
