// Package policy is the broker's decision engine. It matches a tool call — the
// verified caller, the tool name and the arguments — against an ordered rule
// set and returns allow / deny / require_approval. The first matching rule
// wins; no match is an implicit deny (fail closed). Conditions compare argument
// values; there is deliberately no regex, OR or nesting.
//
// Every value operator requires the argument to be PRESENT, including the
// negative `not` and `not_in`, so a rule can never be defeated by omitting the
// argument it names: a block list satisfied by absence is a control that reads
// as a restriction and is bypassed by sending less data. `present: true|false`
// is the one operator that speaks about presence itself.
package policy

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/morandeirachema/pamv2/internal/auth"
)

// Effect is a rule outcome.
type Effect string

const (
	EffectAllow           Effect = "allow"
	EffectDeny            Effect = "deny"
	EffectRequireApproval Effect = "require_approval"
)

// toolNameRE is the MCP tool-name shape; a rule's `tool` must match it.
var toolNameRE = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// Condition is a single matcher; exactly one field is set (enforced at load).
// All conditions on a rule must hold (AND).
type Condition struct {
	Eq      *string
	Not     *string
	In      []string
	NotIn   []string
	Present *bool
	Gte     *float64
	Gt      *float64
	Lte     *float64
	Lt      *float64
}

// UnmarshalYAML accepts a scalar (equality) or a one-key mapping with one of
// not/in/not_in/present/gte/gt/lte/lt, and refuses anything else loudly — a
// typo'd operator must not load as "no condition".
func (c *Condition) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.ScalarNode:
		s := value.Value
		c.Eq = &s
		return nil
	case yaml.MappingNode:
		for i := 0; i+1 < len(value.Content); i += 2 {
			switch value.Content[i].Value {
			case "not", "in", "not_in", "present", "gte", "gt", "lte", "lt":
			default:
				return fmt.Errorf("policy: unknown condition operator %q (want not|in|not_in|present|gte|gt|lte|lt)", value.Content[i].Value)
			}
		}
		var m struct {
			Not     *string  `yaml:"not"`
			In      []string `yaml:"in"`
			NotIn   []string `yaml:"not_in"`
			Present *bool    `yaml:"present"`
			Gte     *float64 `yaml:"gte"`
			Gt      *float64 `yaml:"gt"`
			Lte     *float64 `yaml:"lte"`
			Lt      *float64 `yaml:"lt"`
		}
		if err := value.Decode(&m); err != nil {
			return err
		}
		set := 0
		for _, present := range []bool{m.Not != nil, m.In != nil, m.NotIn != nil, m.Present != nil, m.Gte != nil, m.Gt != nil, m.Lte != nil, m.Lt != nil} {
			if present {
				set++
			}
		}
		if set != 1 {
			return fmt.Errorf("policy: a condition must have exactly one of not/in/not_in/present/gte/gt/lte/lt")
		}
		c.Not, c.In, c.NotIn, c.Present, c.Gte, c.Gt, c.Lte, c.Lt = m.Not, m.In, m.NotIn, m.Present, m.Gte, m.Gt, m.Lte, m.Lt
		return nil
	}
	return fmt.Errorf("policy: condition must be a value or a {not|in|not_in|present|gte|gt|lte|lt} map")
}

// match reports whether the condition holds for (val, present). present means
// the caller SUPPLIED the argument; an empty string is present.
func (c Condition) match(val string, present bool) bool {
	switch {
	case c.Eq != nil:
		return present && val == *c.Eq
	case c.Not != nil:
		return present && val != *c.Not
	case c.In != nil:
		return present && slices.Contains(c.In, val)
	case c.NotIn != nil:
		return present && !slices.Contains(c.NotIn, val)
	case c.Present != nil:
		return present == *c.Present
	case c.Gte != nil:
		n, ok := numeric(val, present)
		return ok && n >= *c.Gte
	case c.Gt != nil:
		n, ok := numeric(val, present)
		return ok && n > *c.Gt
	case c.Lte != nil:
		n, ok := numeric(val, present)
		return ok && n <= *c.Lte
	case c.Lt != nil:
		n, ok := numeric(val, present)
		return ok && n < *c.Lt
	}
	return false
}

func numeric(val string, present bool) (float64, bool) {
	if !present {
		return 0, false
	}
	n, err := strconv.ParseFloat(val, 64)
	return n, err == nil
}

// Caller is the VERIFIED identity behind a call, as agentid established it —
// never anything the agent asserted in its arguments. Kind is the identity
// mechanism ("key" today; "spiffe" on the roadmap).
type Caller struct {
	Agent      string
	OnBehalfOf string
	Kind       string
	// AgentKind and Environment are the registry context recorded for the agent
	// (Phase 19): the client family (`claude-code`, `cursor`, …) and where it
	// lives (`prod`, `staging`, …). Absent when the administrator set none, so a
	// value operator on them never matches an agent without context.
	AgentKind   string
	Environment string
	// Delegator and Chain describe a delegated caller (Phase 31): the agent
	// that delegated and every agent the authority passed through, root first
	// and the presenter last. Both are empty for a caller that holds its own
	// credential, so caller.delegator is absent then and a value operator on it
	// never matches an undelegated call.
	Delegator string
	Chain     []string
	// User is the human behind the session (Phase 47): the subject of a token
	// an issuer declared `delegation: user` minted for the agent, verified,
	// never declared by the agent. Empty for an agent acting on its own, so
	// caller.user is absent then and a value operator on it never matches one:
	// a rule that admits named users cannot be satisfied by having no user.
	User string
	// UserIssuer is the issuer that vouched for User (Phase 50; gap G63):
	// the same `sub` from two `delegation: user` issuers is two people, and a
	// rule that names users may say whose. Absent when there is no user, and
	// for a call parked before the issuer was kept.
	UserIssuer string
	// Purpose is the agent's registered purpose (Phase 19), read by policy
	// since Phase 58: what an administrator wrote the agent is for, never
	// what the agent declares. Absent when none was recorded.
	Purpose string
	// RunTainted says the call's run has executed a tool whose output is
	// untrusted (Phase 64). It is the broker's reading of the run's state,
	// never anything the agent says. Always present, "true" or "false", so a
	// rule can name either.
	RunTainted bool
	// Proven says the request carried a good proof of possession of the key
	// its credential is bound to (Phase 65): caller.proof is "dpop" then and
	// "none" otherwise, always present, so a rule can insist on a credential
	// that is not a bearer. Proof names how (PAMv2's Phase 19): "mtls" for
	// an X.509-SVID presented at the handshake; "" reads as "dpop".
	Proven bool
	Proof  string
}

// callerFields are the `caller.*` attributes a condition may read, listed once
// so Load can refuse a rule naming one that does not exist.
var callerFields = []string{"agent", "on_behalf_of", "identity_kind", "agent_kind", "environment", "delegator", "actor_chain", "user", "user_issuer", "purpose", "run_tainted", "proof"}

func (c Caller) attr(field string) (string, bool) {
	switch field {
	case "agent":
		return c.Agent, c.Agent != ""
	case "on_behalf_of":
		return auth.CanonicalName(c.OnBehalfOf), c.OnBehalfOf != ""
	case "identity_kind":
		if c.Kind == "" {
			return "key", true
		}
		return c.Kind, true
	case "agent_kind":
		return c.AgentKind, c.AgentKind != ""
	case "environment":
		return c.Environment, c.Environment != ""
	case "delegator":
		return c.Delegator, c.Delegator != ""
	case "actor_chain":
		return strings.Join(c.Chain, ">"), len(c.Chain) > 0
	case "user":
		return c.User, c.User != ""
	case "user_issuer":
		return c.UserIssuer, c.User != "" && c.UserIssuer != ""
	case "purpose":
		return c.Purpose, c.Purpose != ""
	case "run_tainted":
		return strconv.FormatBool(c.RunTainted), true
	case "proof":
		switch {
		case !c.Proven:
			return "none", true
		case c.Proof != "":
			return c.Proof, true
		}
		return "dpop", true
	}
	return "", false
}

// Rule is one policy entry. A missing Tool matches every tool.
//
// Scope is a TEMPLATE RENDERED INTO THE AUDIT RECORD, not an execution
// constraint: the arguments are fixed before policy runs and the broker executes
// exactly those. It does assert presence — a template naming {target} fails to
// render for a call with no `target`, and a render failure is a DENY.
// TTLSeconds narrows the deployment-wide approval window on a require_approval
// rule; on any other effect it bounds nothing, so Load refuses it there.
type Rule struct {
	ID         string               `yaml:"id"`
	Tool       string               `yaml:"tool"`
	Agents     []string             `yaml:"agents"`
	NotAgents  []string             `yaml:"not_agents"`
	When       map[string]Condition `yaml:"when"`
	Effect     Effect               `yaml:"effect"`
	Approvers  []string             `yaml:"approvers"`
	Scope      string               `yaml:"scope"`
	TTLSeconds int                  `yaml:"ttl_seconds"`
	Reason     string               `yaml:"reason"`
	// After, Monitor and Budget are policy across calls (Phase 64, across.go).
	After   *After  `yaml:"after"`
	Monitor bool    `yaml:"monitor"`
	Budget  *Budget `yaml:"budget"`
}

// matchesCaller reports whether the rule's principal side admits the caller.
// Agents matches the presenter; NotAgents excludes the presenter, the
// accountable party or any agent the authority passed through (Phase 31),
// because an exclusion that only looked at the presenter would be escaped by
// delegating.
func (r Rule) matchesCaller(c Caller) bool {
	if len(r.Agents) > 0 && !slices.Contains(r.Agents, c.Agent) {
		return false
	}
	for _, id := range append([]string{c.Agent}, c.Chain...) {
		if id != "" && slices.Contains(r.NotAgents, id) {
			return false
		}
	}
	// The accountable party is a person, and a person has one spelling
	// (PAMv2's Phase 9): an exclusion that names them in the capitals the
	// policy was written with still excludes them. Compared exactly, the
	// rename of every owner made such an exclusion match nobody, which for an
	// exclusion is to open (audit of 2026-12-10).
	if c.OnBehalfOf != "" {
		owner := auth.CanonicalName(c.OnBehalfOf)
		for _, n := range r.NotAgents {
			if auth.CanonicalName(n) == owner {
				return false
			}
		}
	}
	return true
}

// asPerson is the condition with the names it compares in the one spelling a
// person's name has: what a condition on caller.on_behalf_of is read as.
func (c Condition) asPerson() Condition {
	fold := func(p *string) *string {
		if p == nil {
			return nil
		}
		v := auth.CanonicalName(*p)
		return &v
	}
	all := func(in []string) []string {
		if in == nil {
			return nil
		}
		out := make([]string, len(in))
		for i, v := range in {
			out[i] = auth.CanonicalName(v)
		}
		return out
	}
	c.Eq, c.Not, c.In, c.NotIn = fold(c.Eq), fold(c.Not), all(c.In), all(c.NotIn)
	return c
}

// Decision is the engine's verdict.
type Decision struct {
	RuleID    string
	Effect    Effect
	Scope     string
	TTL       time.Duration // the rule's ttl_seconds, zero when unset
	Approvers []string
	Reason    string
	// Monitored are the rules marked monitor that matched before the rule
	// that decided, in order (Phase 64): each is recorded, none decided.
	Monitored []Monitored
	// Budget is the deciding allow rule's budget, nil when it has none; the
	// caller spends it before the call runs. BudgetTool is the rule's tool
	// when the budget counts the tool.
	Budget     *Budget
	BudgetTool string
	// Tainted says the verdict was an allow that a tainted run's privileged
	// call turned into an approval: Approvers are then the taint section's.
	Tainted bool
	// External is what a decision point outside the engine said of the call
	// when the broker put it there too (Phase 68), for the record. The
	// engine never sets it.
	External string
}

// Engine holds an ordered, validated rule set.
type Engine struct {
	rules []Rule
	taint *Taint
}

type policyFile struct {
	Rules []Rule `yaml:"rules"`
	Taint *Taint `yaml:"taint"`
}

// LoadFile loads a policy from disk.
func LoadFile(path string) (*Engine, error) {
	f, err := os.Open(path) // #nosec G304 -- operator-configured policy path
	if err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	defer f.Close()
	return Load(f)
}

// Load parses a YAML policy, rejecting unknown keys and every shape that would
// load as something other than what the operator wrote.
func Load(r io.Reader) (*Engine, error) {
	dec := yaml.NewDecoder(r)
	dec.KnownFields(true)
	var f policyFile
	if err := dec.Decode(&f); err != nil && err != io.EOF {
		return nil, fmt.Errorf("policy: parse: %w", err)
	}
	if len(f.Rules) == 0 {
		return nil, fmt.Errorf("policy: no rules defined")
	}
	seen := map[string]bool{}
	for i := range f.Rules {
		r := &f.Rules[i]
		if r.ID == "" {
			return nil, fmt.Errorf("policy: rule at index %d has no id", i)
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("policy: duplicate rule id %q", r.ID)
		}
		seen[r.ID] = true
		if r.Tool != "" && !toolNameRE.MatchString(r.Tool) {
			return nil, fmt.Errorf("policy: rule %q: tool %q is not a valid tool name", r.ID, r.Tool)
		}
		// A rule on a reserved name would decide nothing, and would read as if it
		// did (Phase 45): refused, like every other shape that loads as something
		// other than what the operator wrote.
		if ReservedTool(r.Tool) {
			return nil, fmt.Errorf("policy: rule %q: tool %q is reserved: an agent collects or withdraws its own parked call without a rule", r.ID, r.Tool)
		}
		switch r.Effect {
		case EffectAllow, EffectDeny, EffectRequireApproval:
		default:
			return nil, fmt.Errorf("policy: rule %q has invalid effect %q", r.ID, r.Effect)
		}
		// One vocabulary of groups (PAMv2's Phase 16): an approver is a role or
		// a group, read in the one spelling a person's groups are, so "DBAs"
		// here admits the "dbas" a directory asserts.
		r.Approvers = oneSpelling(r.Approvers)
		if r.Effect == EffectRequireApproval && len(r.Approvers) == 0 {
			return nil, fmt.Errorf("policy: rule %q requires approval but lists no approvers", r.ID)
		}
		if r.Effect != EffectRequireApproval && len(r.Approvers) > 0 {
			return nil, fmt.Errorf("policy: rule %q lists approvers but its effect is %s", r.ID, r.Effect)
		}
		if r.TTLSeconds < 0 {
			return nil, fmt.Errorf("policy: rule %q has a negative ttl_seconds", r.ID)
		}
		if r.TTLSeconds > 0 && r.Effect != EffectRequireApproval {
			return nil, fmt.Errorf("policy: rule %q sets ttl_seconds on a %s rule, where it bounds nothing", r.ID, r.Effect)
		}
		for key := range r.When {
			switch {
			case strings.HasPrefix(key, "args."):
				if len(key) == len("args.") {
					return nil, fmt.Errorf("policy: rule %q: empty argument name in %q", r.ID, key)
				}
			case strings.HasPrefix(key, "caller."):
				if !slices.Contains(callerFields, strings.TrimPrefix(key, "caller.")) {
					return nil, fmt.Errorf("policy: rule %q: unknown caller attribute %q (want caller.%s)", r.ID, key, strings.Join(callerFields, "|caller."))
				}
			default:
				return nil, fmt.Errorf("policy: rule %q: condition key %q must start with \"args.\" or \"caller.\"", r.ID, key)
			}
		}
		if _, err := renderScope(r.Scope, nil, true); err != nil {
			return nil, fmt.Errorf("policy: rule %q: %w", r.ID, err)
		}
		if err := validateAfter(r.ID, r); err != nil {
			return nil, err
		}
		if err := validateBudget(r.ID, r); err != nil {
			return nil, err
		}
	}
	if err := validateTaint(f.Taint); err != nil {
		return nil, err
	}
	return &Engine{rules: f.Rules, taint: f.Taint}, nil
}

// Rules returns a copy of the rule set, for display.
func (e *Engine) Rules() []Rule { return append([]Rule(nil), e.rules...) }

// Evaluate is Decide with no record to read: for a caller that has none. A
// rule that reads the record refuses the call there.
func (e *Engine) Evaluate(c Caller, tool string, args map[string]any) Decision {
	return e.Decide(c, tool, args, Facts{})
}

// Decide returns the first matching rule's decision, or an implicit deny.
// facts is the record a rule's `after` reads (Phase 64): a rule that asks and
// cannot be answered denies the call, since the rule that would have refused
// or parked it cannot be told apart from one that would not.
func (e *Engine) Decide(c Caller, tool string, args map[string]any, facts Facts) Decision {
	var monitored []Monitored
	for _, r := range e.rules {
		if r.Tool != "" && r.Tool != tool {
			continue
		}
		if !r.matchesCaller(c) || !r.matchesArgs(c, args) {
			continue
		}
		if a := r.After; a != nil {
			if facts.Happened == nil {
				return Decision{RuleID: r.ID, Effect: EffectDeny, Reason: ReasonRecordUnread, Monitored: monitored}
			}
			happened, err := facts.Happened(a.Tool, a.Same, facts.now().Add(-time.Duration(a.WithinMinutes)*time.Minute))
			if err != nil {
				return Decision{RuleID: r.ID, Effect: EffectDeny, Reason: ReasonRecordUnread, Monitored: monitored}
			}
			if !happened {
				continue
			}
		}
		if r.Monitor {
			// Recorded, and the call goes on to the rules after it.
			monitored = append(monitored, Monitored{RuleID: r.ID, Effect: r.Effect, Reason: r.Reason})
			continue
		}
		d := Decision{RuleID: r.ID, Effect: r.Effect, Approvers: r.Approvers, Reason: r.Reason, TTL: time.Duration(r.TTLSeconds) * time.Second, Monitored: monitored}
		if r.Effect != EffectDeny && r.Scope != "" {
			scope, err := renderScope(r.Scope, args, false)
			if err != nil {
				// The rule asserts an argument the call did not carry: fail closed.
				return Decision{RuleID: r.ID, Effect: EffectDeny, Reason: err.Error(), Monitored: monitored}
			}
			d.Scope = scope
		}
		if r.Effect == EffectAllow {
			if r.Budget != nil {
				b := *r.Budget
				d.Budget = &b
				if b.Of == OfTool {
					d.BudgetTool = r.Tool
				}
			}
			// A run that has read untrusted content does not make a privileged
			// call on a rule's word alone.
			if c.RunTainted && e.Privileged(tool) {
				d.Effect, d.Approvers, d.Reason, d.Tainted = EffectRequireApproval, slices.Clone(e.taint.Approvers), ReasonTainted, true
			}
		}
		return d
	}
	return Decision{Effect: EffectDeny, Reason: "no matching policy rule", Monitored: monitored}
}

// MayEverAllow reports whether some rule could, for some arguments, admit this
// caller to this tool. It narrows a LISTING, never a call: tools/call still
// evaluates policy in full. A rule with no conditions is decisive in order; a
// conditional non-deny rule means "possibly". A monitor rule decides nothing
// and is passed over; a rule that reads the record is conditional.
func (e *Engine) MayEverAllow(c Caller, tool string) bool {
	for _, r := range e.rules {
		if (r.Tool != "" && r.Tool != tool) || !r.matchesCaller(c) || r.Monitor {
			continue
		}
		if len(r.When) == 0 && r.After == nil {
			return r.Effect != EffectDeny
		}
		if r.Effect != EffectDeny {
			return true
		}
	}
	return false
}

func (r Rule) matchesArgs(c Caller, args map[string]any) bool {
	for key, cond := range r.When {
		var val string
		var present bool
		switch {
		case strings.HasPrefix(key, "args."):
			v, ok := args[strings.TrimPrefix(key, "args.")]
			val, present = argString(v), ok
		case strings.HasPrefix(key, "caller."):
			val, present = c.attr(strings.TrimPrefix(key, "caller."))
			if key == "caller.on_behalf_of" {
				cond = cond.asPerson()
			}
		}
		if !cond.match(val, present) {
			return false
		}
	}
	return true
}

// argString renders an argument value the way a rule compares it: strings as
// they are, numbers without exponent noise, everything else as JSON.
func argString(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case bool:
		return strconv.FormatBool(x)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

var scopeVarRE = regexp.MustCompile(`\{([A-Za-z0-9_]+)\}`)

// scopeValue bounds an argument rendered into the scope label: control
// characters become spaces and the value is cut at 120 runes, so a scope — an
// HMAC-covered column shown to reviewers — cannot carry newlines or megabytes.
func scopeValue(s string) string {
	r := []rune(strings.Map(func(c rune) rune {
		if c < 0x20 || c == 0x7f {
			return ' '
		}
		return c
	}, s))
	if len(r) > 120 {
		return string(r[:120]) + "…"
	}
	return string(r)
}

// renderScope substitutes {arg} placeholders. In validate mode it only checks
// the template's shape; otherwise a placeholder with no argument is an error.
func renderScope(tmpl string, args map[string]any, validate bool) (string, error) {
	if tmpl == "" {
		return "", nil
	}
	if strings.Count(tmpl, "{") != strings.Count(tmpl, "}") {
		return "", fmt.Errorf("scope template %q has unbalanced braces", tmpl)
	}
	if validate {
		return tmpl, nil
	}
	var missing string
	out := scopeVarRE.ReplaceAllStringFunc(tmpl, func(m string) string {
		name := m[1 : len(m)-1]
		v, ok := args[name]
		if !ok && missing == "" {
			missing = name
		}
		return scopeValue(argString(v))
	})
	if missing != "" {
		return "", fmt.Errorf("scope requires argument %q, which the call did not supply", missing)
	}
	return out, nil
}

// oneSpelling is a list of approvers (roles and groups) in one spelling each,
// lower-case without surrounding spaces, as auth.CanonicalGroup spells a
// person's groups (PAMv2's Phase 16); empty entries are dropped.
func oneSpelling(names []string) []string {
	out := make([]string, 0, len(names))
	for _, n := range names {
		if c := strings.ToLower(strings.TrimSpace(n)); c != "" && !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	return out
}
