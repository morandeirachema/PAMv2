package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// Phase 23 — just-in-time access. A grant is the only path from an agent to a
// target; until now every grant was standing. request_access lets an agent ask
// for one bounded in time, under policy like any other tool (require_approval
// is the expected effect for production), and release_access hands it back
// when the task is done. The grant row records who issued it and why; the
// minute sweep deletes what expires and audits each one.

const (
	// defaultJITMaxMinutes bounds a request_access grant when PAM_JIT_MAX_MIN
	// is unset: a working day, not a standing permission.
	defaultJITMaxMinutes = 480
	// maxRESTGrantMinutes bounds a time-bound grant made by an administrator.
	maxRESTGrantMinutes = 30 * 24 * 60
	// maxJustificationRunes bounds what a requester may say it is for.
	maxJustificationRunes = 256
)

// jitMaxMinutes is the configured cap on one request_access grant.
func (s *Server) jitMaxMinutes() int {
	if s.opts.JITMaxMinutes > 0 {
		return s.opts.JITMaxMinutes
	}
	return defaultJITMaxMinutes
}

// grantIssuer is who a grant written during this execution is attributed to:
// the approver when a human decided the call, else the rule that allowed it.
func grantIssuer(ctx context.Context) string {
	if by := broker.ApprovedBy(ctx); by != "" {
		return by
	}
	return "policy:" + broker.RuleOf(ctx)
}

type requestAccessTool struct{ s *Server }

func (t *requestAccessTool) Name() string { return "request_access" }
func (t *requestAccessTool) Description() string {
	return "Request a just-in-time grant on a target for a bounded number of minutes, stating why; on a k8s target, name the one namespace it is for. Policy decides and a human may have to approve; the grant expires on its own, or sooner through release_access."
}
func (t *requestAccessTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "minutes": "int", "justification": "string", "namespace": "string?"}
}
func (t *requestAccessTool) Capability() auth.Capability { return auth.CapCallTool }

// CheckArgs bounds the window and the justification before policy sees the
// call (broker.ArgChecker): an unrunnable request is refused, never parked.
func (t *requestAccessTool) CheckArgs(args broker.Args) error {
	minutes, err := intArg(args["minutes"])
	if err != nil || minutes < 1 || minutes > t.s.jitMaxMinutes() {
		return fmt.Errorf("minutes must be 1 to %d", t.s.jitMaxMinutes())
	}
	justification, _ := args["justification"].(string)
	if n := utf8.RuneCountInString(justification); n == 0 || n > maxJustificationRunes {
		return fmt.Errorf("justification is required and at most %d characters", maxJustificationRunes)
	}
	if ns, ok := args["namespace"].(string); ok && !k8s.ValidNamespace(ns) {
		return errors.New("namespace must be a namespace name (an RFC 1123 label)")
	}
	return nil
}

func (t *requestAccessTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if err := t.CheckArgs(args); err != nil {
		return broker.Result{}, err
	}
	name, _ := args["target"].(string)
	minutes, _ := intArg(args["minutes"])
	justification, _ := args["justification"].(string)
	namespace, _ := args["namespace"].(string)
	// No grant check here — that is the point of the tool — but no oracle
	// either: an unknown target and a target the policy would never open read
	// the same to the agent.
	errUnavailable := errors.New("target not available")
	target, err := t.s.store.GetTargetByName(ctx, name)
	if err != nil {
		return broker.Result{}, errUnavailable
	}
	// A disabled target cannot be opened (Phase 46), by a rule or by a human's
	// approval: it reads as a target that is not there, and the refusal is the
	// stop's, not the agent's.
	if target.Disabled() {
		return broker.Result{}, targetStopped(errUnavailable, target)
	}
	// A grant on a k8s target names the namespace it opens (Phase 40); policy
	// saw the argument, and the grant carries exactly it.
	var namespaces []string
	switch {
	case target.Kind == store.TargetKindK8s && namespace == "":
		return broker.Result{}, errors.New("a grant on a k8s target is for one namespace; name it with the namespace argument")
	case target.Kind == store.TargetKindK8s:
		namespaces = []string{namespace}
	case namespace != "":
		return broker.Result{}, errors.New("namespace applies to a k8s target only")
	}
	now := time.Now().UTC()
	grants, err := t.s.store.ListGrants(ctx, target.ID)
	if err != nil {
		return broker.Result{}, fmt.Errorf("inventory unavailable: %w", err)
	}
	for _, g := range grants {
		if g.Agent != p.Name {
			continue
		}
		if g.Live(now) {
			// Already granted: say so and change nothing, so a retried request
			// cannot extend a window a human sized, nor widen its namespaces.
			if namespace != "" && !g.Covers(namespace) {
				return broker.Result{}, fmt.Errorf("this agent's live grant on %s does not name namespace %s; release it first", target.Name, namespace)
			}
			return broker.Result{Data: grantView(target.Name, g, true)}, nil
		}
		// Expired but not yet swept: the row would collide with the new one.
		_ = t.s.store.DeleteGrantFor(ctx, target.ID, p.Name)
	}
	exp := now.Add(time.Duration(minutes) * time.Minute)
	by := grantIssuer(ctx)
	g := store.TargetGrant{TargetID: target.ID, Agent: p.Name, ExpiresAt: &exp, GrantedBy: by, Justification: justification, Namespaces: namespaces}
	if err := t.s.store.CreateGrant(ctx, &g); err != nil {
		if errors.Is(err, store.ErrConflict) {
			// Two requests raced; the other one's grant stands.
			if again, err := t.s.store.ListGrants(ctx, target.ID); err == nil {
				for _, e := range again {
					if e.Agent == p.Name && e.Live(now) && (namespace == "" || e.Covers(namespace)) {
						return broker.Result{Data: grantView(target.Name, e, true)}, nil
					}
				}
			}
		}
		return broker.Result{}, errors.New("grant could not be written")
	}
	detail := fmt.Sprintf("target:%s agent:%s id:%d minutes:%d expires_at:%s granted_by:%s justification:%s",
		target.Name, p.Name, g.ID, minutes, exp.Format(time.RFC3339), broker.Field(by, 64), broker.Field(justification, 160))
	if namespace != "" {
		detail += " namespace:" + namespace
	}
	t.s.audit(ctx, p.Name, store.ActionGrantJITIssued, detail)
	return broker.Result{Data: grantView(target.Name, g, false)}, nil
}

// grantView is what request_access returns: the target, when the grant ends
// (null for a standing grant), who issued it, whether it already existed, and
// on a k8s target the namespaces it names.
func grantView(target string, g store.TargetGrant, existing bool) map[string]any {
	out := map[string]any{"target": target, "granted_by": g.GrantedBy, "existing": existing}
	if len(g.Namespaces) > 0 {
		out["namespaces"] = g.Namespaces
	}
	if g.ExpiresAt != nil {
		out["expires_at"] = g.ExpiresAt.UTC().Format(time.RFC3339)
	} else {
		out["expires_at"] = nil
		out["standing"] = true
	}
	return out
}

type releaseAccessTool struct{ s *Server }

func (t *releaseAccessTool) Name() string { return "release_access" }
func (t *releaseAccessTool) Description() string {
	return "Hand back this agent's grant on a target now that the task is done. The target becomes invisible and unreachable again."
}
func (t *releaseAccessTool) InputSchema() map[string]string {
	return map[string]string{"target": "string"}
}
func (t *releaseAccessTool) Capability() auth.Capability { return auth.CapCallTool }

func (t *releaseAccessTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	name, _ := args["target"].(string)
	// An unknown target and a target this agent holds no grant on read the
	// same (gap G46): releasing must not tell an agent which names exist.
	errNoGrant := errors.New("no grant to release on that target")
	target, err := t.s.store.GetTargetByName(ctx, name)
	if err != nil {
		return broker.Result{}, errNoGrant
	}
	// A disabled target is absent for this tool as for every other (Phase 46):
	// nothing of it changes until it is enabled. The refusal is the stop's
	// only when the agent holds a grant it could otherwise have handed back.
	if target.Disabled() {
		if grants, err := t.s.store.ListGrants(ctx, target.ID); err == nil && slices.ContainsFunc(grants, func(g store.TargetGrant) bool { return g.Agent == p.Name }) {
			return broker.Result{}, targetStopped(errNoGrant, target)
		}
		return broker.Result{}, errNoGrant
	}
	if err := t.s.store.DeleteGrantFor(ctx, target.ID, p.Name); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return broker.Result{}, errNoGrant
		}
		return broker.Result{}, errors.New("grant could not be released")
	}
	t.s.audit(ctx, p.Name, store.ActionGrantReleased, fmt.Sprintf("target:%s agent:%s", target.Name, p.Name))
	return broker.Result{Data: map[string]any{"target": target.Name, "released": true}}, nil
}

// intArg reads an integer argument the schema gate has already typed: JSON
// numbers arrive as float64, tests may pass an int.
func intArg(v any) (int, error) {
	switch n := v.(type) {
	case float64:
		return int(n), nil
	case int:
		return n, nil
	case string:
		return strconv.Atoi(n)
	}
	return 0, errors.New("not an integer")
}

// SweepExpiredGrants deletes every grant past its expiry and audits each under
// actor "system" (`grant.expired`); any replica may run it. It returns how many
// went. The store deletes in one statement, so two sweepers never both claim
// the same row, and a grant that is not live is already absent for every tool
// before the sweep reaches it (store.TargetGrant.Live).
func SweepExpiredGrants(ctx context.Context, st store.Store, now time.Time) (int, error) {
	gone, err := st.SweepExpiredGrants(ctx, now)
	for _, g := range gone {
		name := "#" + strconv.FormatInt(g.TargetID, 10)
		if t, err := st.GetTarget(ctx, g.TargetID); err == nil {
			name = t.Name
		}
		_ = st.AppendAudit(ctx, &store.AuditEvent{Actor: "system", Action: store.ActionGrantExpired, Detail: fmt.Sprintf("target:%s agent:%s id:%d granted_by:%s expires_at:%s",
			name, g.Agent, g.ID, broker.Field(g.GrantedBy, 64), g.ExpiresAt.UTC().Format(time.RFC3339))})
	}
	return len(gone), err
}
