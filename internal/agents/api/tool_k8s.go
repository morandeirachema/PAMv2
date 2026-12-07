package api

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/auth"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/k8s"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Phase 40 — the Kubernetes tools. Three operations on a granted k8s target,
// through its API server with a vaulted service-account token: k8s_get reads
// one object or one page of a kind from a fixed table (never secrets),
// k8s_logs the tail of a pod's log, k8s_rollout_restart restarts a workload
// the way kubectl does. The order inside Execute is ssh_exec's argument:
// grant → namespace (the grant's boundary) → credential → decrypt → request.
// Shapes (kind, names, selector, window) are refused before policy
// (CheckArgs), so nobody approves a call that cannot run; the namespace needs
// the grant and is checked at execution, so an approved call is held to the
// grant in force when it runs. No argument becomes a path: internal/k8s
// builds every path from its table and names that passed their rule, and has
// no path to exec, attach, port-forward or proxy.

const (
	defaultK8sListLimit = 100
	defaultK8sTailLines = 200
)

// grantedNamespaces is what a k8s target's grants open to this call: the
// namespaces every holder's live grant names (Phase 40; every agent a
// delegation passed through, Phase 31), in the first grant's order. A holder
// without a live grant leaves none.
func (s *Server) grantedNamespaces(ctx context.Context, agent string, targetID int64) ([]string, error) {
	grants, err := s.store.ListGrants(ctx, targetID)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	var out []string
	for i, holder := range grantHolders(ctx, agent) {
		j := slices.IndexFunc(grants, func(g store.TargetGrant) bool { return g.Agent == holder && g.Live(now) })
		if j < 0 {
			return nil, nil
		}
		if i == 0 {
			out = slices.Clone(grants[j].Namespaces)
			continue
		}
		out = slices.DeleteFunc(out, func(ns string) bool { return !grants[j].Covers(ns) })
	}
	return out, nil
}

// k8sOpen is the part every k8s tool shares: resolve the granted target, hold
// the namespace to the grant (a refusal is `k8s.blocked`, audited and alerted
// like a blocked command), pick the credential, open it, and build a client
// for the target's API server alone. The token lives in that client's token
// source and goes out of scope with it when Execute returns.
func (s *Server) k8sOpen(ctx context.Context, p *auth.Principal, tool string, args broker.Args) (*store.Target, *k8s.Client, error) {
	name, _ := args["target"].(string)
	namespace, _ := args["namespace"].(string)
	username, _ := args["username"].(string)

	target, err := s.grantedTarget(ctx, p.Name, name)
	if err != nil {
		return nil, nil, err
	}
	if target.Kind != store.TargetKindK8s {
		return nil, nil, fmt.Errorf("target %s is not a k8s target", target.Name)
	}
	granted, err := s.grantedNamespaces(ctx, p.Name, target.ID)
	if err != nil {
		return nil, nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	if !slices.Contains(granted, namespace) {
		s.audit(ctx, p.Name, store.ActionK8sBlocked, fmt.Sprintf("target:%s tool:%s namespace:%s granted:%s",
			broker.Field(target.Name, 64), tool, broker.Field(namespace, 64), strings.Join(granted, ",")))
		s.alert(ctx, store.ActionK8sBlocked, p.Name, fmt.Sprintf("agent %s on %s: %s in namespace %s", p.Name, target.Name, tool, broker.Field(namespace, 64)))
		return nil, nil, fmt.Errorf("namespace %s is outside this agent's grant on %s", namespace, target.Name)
	}
	cred, err := s.k8sCredential(ctx, p.Name, target, username)
	if err != nil {
		return nil, nil, err
	}
	secret, err := s.vault.Decrypt(ctx, cred.SecretEnc, store.CredentialAAD(target.ID, cred.ID))
	if err != nil {
		return nil, nil, errors.New("credential cannot be opened")
	}
	broker.MarkOpened(ctx, secret) // scrubbed from the result, whatever the cluster echoes (Phase 21)
	token := secret
	if cred.Kind == store.CredK8sTokenRequest {
		// Phase 60: the vaulted token only mints; the call runs on a token
		// minted for it.
		if token, err = s.mintK8sToken(ctx, p, tool, target, cred, secret); err != nil {
			return nil, nil, err
		}
	}
	c, err := k8s.New(k8s.Config{URL: target.URL, CA: []byte(target.CA), Token: k8s.StaticToken(token),
		Timeout: s.opts.K8sTools.Timeout, MaxBytes: s.opts.K8sTools.MaxBytes})
	if err != nil {
		return nil, nil, fmt.Errorf("target %s: %w", target.Name, err)
	}
	return target, c, nil
}

// k8sCredential chooses the service-account token: the one named by username,
// or the target's only one. Several and no username is a refusal, not a
// guess — which RBAC a call runs under is a policy matter.
func (s *Server) k8sCredential(ctx context.Context, agent string, target *store.Target, username string) (*store.Credential, error) {
	creds, err := s.usableCredentials(ctx, agent, target)
	if err != nil {
		return nil, fmt.Errorf("inventory unavailable: %w", err)
	}
	var out []store.Credential
	for _, c := range creds {
		switch c.Kind {
		case store.CredBearer:
			if username == "" || c.Username == username {
				out = append(out, c)
			}
		case store.CredK8sTokenRequest:
			// Named by the service account the call runs as, as db_query
			// names an ephemeral login by its template (Phase 60).
			if username == "" || c.Template == username {
				out = append(out, c)
			}
		}
	}
	switch {
	case len(out) == 0 && username != "":
		return nil, fmt.Errorf("no token for service account %q on this target", username)
	case len(out) == 0:
		return nil, errors.New("target has no service-account token")
	case len(out) > 1:
		return nil, errors.New("target has several service-account tokens; name one with the username argument")
	}
	return &out[0], nil
}

// checkK8sCommon is the shape every k8s tool shares: a namespace name and, when
// given, a service account: a name (a token vaulted for it), or namespace/name
// (a token minted for it per call, Phase 60).
func checkK8sCommon(args broker.Args) error {
	if ns, _ := args["namespace"].(string); !k8s.ValidNamespace(ns) {
		return errors.New("namespace must be a namespace name (an RFC 1123 label)")
	}
	if u, ok := args["username"].(string); ok && !k8s.ValidServiceAccount(u) && !validServiceAccountRef(u) {
		return errors.New("username must be a service account: a name, or namespace/name")
	}
	return nil
}

// optInt reads an optional integer argument, def when absent.
func optInt(args broker.Args, name string, def int) (int, error) {
	v, ok := args[name]
	if !ok {
		return def, nil
	}
	return intArg(v)
}

type k8sGetTool struct{ s *Server }

func (t *k8sGetTool) Name() string { return "k8s_get" }
func (t *k8sGetTool) Description() string {
	return "Read from a granted k8s target, in a namespace its grant names: one object by name, or one page of a kind " +
		"(optional label_selector of key, !key, key=value or key!=value terms; limit 1-500, default 100). kind is one of " +
		strings.Join(k8s.ReadableKinds(), ", ") + "; secrets are never readable. PAMv2 authenticates with the vaulted " +
		"service-account token; the agent receives the objects without managedFields, never the token."
}
func (t *k8sGetTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "namespace": "string", "kind": "string", "name": "string?",
		"label_selector": "string?", "limit": "int?", "username": "string?"}
}
func (t *k8sGetTool) Capability() auth.Capability { return auth.CapCallTool }

// CheckArgs refuses before policy a kind outside the table, a name or selector
// that is not one, both at once, and a limit out of range.
func (t *k8sGetTool) CheckArgs(args broker.Args) error {
	if err := checkK8sCommon(args); err != nil {
		return err
	}
	kind, _ := args["kind"].(string)
	switch {
	case kind == "secrets":
		return errors.New("secrets are never readable through k8s_get")
	case !k8s.Readable(kind):
		return fmt.Errorf("kind must be one of %s", strings.Join(k8s.ReadableKinds(), ", "))
	}
	name, hasName := args["name"].(string)
	sel, hasSel := args["label_selector"].(string)
	_, hasLimit := args["limit"]
	switch {
	case hasName && !k8s.ValidName(name):
		return errors.New("name must be an object name (an RFC 1123 subdomain)")
	case hasSel && !k8s.ValidSelector(sel):
		return fmt.Errorf("label_selector must be up to %d comma-separated key, !key, key=value or key!=value terms", k8s.MaxSelectorTerms)
	case hasName && (hasSel || hasLimit):
		return errors.New("name reads one object; label_selector and limit apply to a listing")
	}
	if limit, err := optInt(args, "limit", defaultK8sListLimit); err != nil || limit < 1 || limit > k8s.MaxListLimit {
		return fmt.Errorf("limit must be 1 to %d", k8s.MaxListLimit)
	}
	return nil
}

func (t *k8sGetTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if err := t.CheckArgs(args); err != nil {
		return broker.Result{}, err
	}
	target, c, err := t.s.k8sOpen(ctx, p, t.Name(), args)
	if err != nil {
		return broker.Result{}, err
	}
	namespace, _ := args["namespace"].(string)
	kind, _ := args["kind"].(string)
	data := map[string]any{"target": target.Name, "namespace": namespace, "kind": kind}
	if name, ok := args["name"].(string); ok {
		obj, err := c.GetObject(ctx, kind, namespace, name)
		if err != nil {
			return broker.Result{}, fmt.Errorf("target %s: %w", target.Name, err)
		}
		data["name"], data["object"] = name, obj
		return broker.Result{Data: data}, nil
	}
	sel, _ := args["label_selector"].(string)
	limit, _ := optInt(args, "limit", defaultK8sListLimit)
	items, more, err := c.ListObjects(ctx, kind, namespace, sel, limit)
	if err != nil {
		return broker.Result{}, fmt.Errorf("target %s: %w", target.Name, err)
	}
	if items == nil {
		items = []map[string]any{}
	}
	data["items"], data["count"], data["more"] = items, len(items), more
	if sel != "" {
		data["label_selector"] = sel
	}
	return broker.Result{Data: data}, nil
}

type k8sLogsTool struct{ s *Server }

func (t *k8sLogsTool) Name() string { return "k8s_logs" }
func (t *k8sLogsTool) Description() string {
	return "Read the tail of one pod's log on a granted k8s target, in a namespace its grant names: optional container, " +
		"tail_lines (1-5000, default 200), since_seconds (up to 7 days) and previous (the last terminated container). " +
		"No follow. The log is cut at the configured byte bound (truncated says so); the agent never receives the token."
}
func (t *k8sLogsTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "namespace": "string", "pod": "string", "container": "string?",
		"tail_lines": "int?", "since_seconds": "int?", "previous": "bool?", "username": "string?"}
}
func (t *k8sLogsTool) Capability() auth.Capability { return auth.CapCallTool }

func (t *k8sLogsTool) options(args broker.Args) (k8s.LogOptions, error) {
	var o k8s.LogOptions
	o.Container, _ = args["container"].(string)
	o.Previous, _ = args["previous"].(bool)
	var err error
	if o.TailLines, err = optInt(args, "tail_lines", defaultK8sTailLines); err != nil || o.TailLines < 1 || o.TailLines > k8s.MaxTailLines {
		return o, fmt.Errorf("tail_lines must be 1 to %d", k8s.MaxTailLines)
	}
	if o.SinceSeconds, err = optInt(args, "since_seconds", 0); err != nil || o.SinceSeconds < 0 || o.SinceSeconds > k8s.MaxSinceSeconds ||
		(args["since_seconds"] != nil && o.SinceSeconds == 0) {
		return o, fmt.Errorf("since_seconds must be 1 to %d", k8s.MaxSinceSeconds)
	}
	return o, nil
}

// CheckArgs refuses before policy a pod or container that is not a name and a
// window out of range.
func (t *k8sLogsTool) CheckArgs(args broker.Args) error {
	if err := checkK8sCommon(args); err != nil {
		return err
	}
	if pod, _ := args["pod"].(string); !k8s.ValidName(pod) {
		return errors.New("pod must be a pod name (an RFC 1123 subdomain)")
	}
	if c, ok := args["container"].(string); ok && !k8s.ValidContainer(c) {
		return errors.New("container must be a container name (an RFC 1123 label)")
	}
	_, err := t.options(args)
	return err
}

func (t *k8sLogsTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if err := t.CheckArgs(args); err != nil {
		return broker.Result{}, err
	}
	target, c, err := t.s.k8sOpen(ctx, p, t.Name(), args)
	if err != nil {
		return broker.Result{}, err
	}
	namespace, _ := args["namespace"].(string)
	pod, _ := args["pod"].(string)
	o, _ := t.options(args)
	res, err := c.PodLogs(ctx, namespace, pod, o)
	if err != nil {
		return broker.Result{}, fmt.Errorf("target %s: %w", target.Name, err)
	}
	data := map[string]any{"target": target.Name, "namespace": namespace, "pod": pod, "log": res.Text,
		"bytes": len(res.Text), "truncated": res.Truncated}
	if o.Container != "" {
		data["container"] = o.Container
	}
	return broker.Result{Data: data}, nil
}

type k8sRolloutRestartTool struct{ s *Server }

func (t *k8sRolloutRestartTool) Name() string { return "k8s_rollout_restart" }
func (t *k8sRolloutRestartTool) Description() string {
	return "Restart a workload on a granted k8s target, in a namespace its grant names, the way kubectl rollout restart does: " +
		"kind is " + strings.Join(k8s.RestartableKinds(), ", ") + ". The pod template is annotated with the time and the " +
		"PAMv2 call id, so the cluster names the call that rolled it; the agent never receives the token."
}
func (t *k8sRolloutRestartTool) InputSchema() map[string]string {
	return map[string]string{"target": "string", "namespace": "string", "kind": "string", "name": "string", "username": "string?"}
}
func (t *k8sRolloutRestartTool) Capability() auth.Capability { return auth.CapCallTool }

// CheckArgs refuses before policy a kind that cannot be restarted and a name
// that is not one.
func (t *k8sRolloutRestartTool) CheckArgs(args broker.Args) error {
	if err := checkK8sCommon(args); err != nil {
		return err
	}
	if kind, _ := args["kind"].(string); !k8s.Restartable(kind) {
		return fmt.Errorf("kind must be one of %s", strings.Join(k8s.RestartableKinds(), ", "))
	}
	if name, _ := args["name"].(string); !k8s.ValidName(name) {
		return errors.New("name must be an object name (an RFC 1123 subdomain)")
	}
	return nil
}

// CallAnnotation and AgentAnnotation tie a restarted pod template to the call
// and the agent behind it, for anyone reading the workload in the cluster.
const (
	CallAnnotation  = "pamvmcp.io/call"
	AgentAnnotation = "pamvmcp.io/agent"
)

func (t *k8sRolloutRestartTool) Execute(ctx context.Context, p *auth.Principal, args broker.Args) (broker.Result, error) {
	if err := t.CheckArgs(args); err != nil {
		return broker.Result{}, err
	}
	target, c, err := t.s.k8sOpen(ctx, p, t.Name(), args)
	if err != nil {
		return broker.Result{}, err
	}
	namespace, _ := args["namespace"].(string)
	kind, _ := args["kind"].(string)
	name, _ := args["name"].(string)
	call := broker.CallIDOf(ctx)
	r, err := c.RolloutRestart(ctx, kind, namespace, name, time.Now(), map[string]string{CallAnnotation: call, AgentAnnotation: p.Name})
	if err != nil {
		return broker.Result{}, fmt.Errorf("target %s: %w", target.Name, err)
	}
	return broker.Result{Data: map[string]any{"target": target.Name, "namespace": namespace, "kind": kind, "name": name,
		"restarted_at": r.RestartedAt, "generation": r.Generation, "call": call}}, nil
}

// mintK8sToken asks the API server, as the minting service account, for a
// token of the credential's service account for this call alone (Phase 60):
// the shortest life the API allows, recorded (k8s.token_issued, fail closed)
// before it is used, and kept nowhere but the call's client.
func (s *Server) mintK8sToken(ctx context.Context, p *auth.Principal, tool string, target *store.Target, cred *store.Credential, minter string) (string, error) {
	ns, sa, _ := strings.Cut(cred.Template, "/")
	mc, err := k8s.New(k8s.Config{URL: target.URL, CA: []byte(target.CA), Token: k8s.StaticToken(minter),
		Timeout: s.opts.K8sTools.Timeout, MaxBytes: s.opts.K8sTools.MaxBytes})
	if err != nil {
		return "", fmt.Errorf("target %s: %w", target.Name, err)
	}
	m, err := mc.RequestToken(ctx, ns, sa, k8s.MinTokenSeconds)
	if err != nil {
		return "", fmt.Errorf("target %s: %w", target.Name, err)
	}
	broker.MarkOpened(ctx, m.Token)
	detail := fmt.Sprintf("target:%s call:%s tool:%s service_account:%s minted_by:%s expires_at:%s",
		broker.Field(target.Name, 64), broker.CallIDOf(ctx), tool, cred.Template, cred.Username, m.ExpiresAt.UTC().Format(time.RFC3339))
	if m.ID != "" {
		detail += " jti:" + broker.Field(m.ID, 128)
	}
	if err := s.mustAudit(ctx, p.Name, store.ActionK8sTokenIssued, detail); err != nil {
		return "", errors.New("audit log unavailable; token not presented")
	}
	return m.Token, nil
}
