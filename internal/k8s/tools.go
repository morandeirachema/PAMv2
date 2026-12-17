package k8s

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Phase 40: the operations the k8s_* tools make with a vaulted service-account
// token. Every API path is built here, from a fixed resource table and names
// that passed their rule, through Path (each segment escaped): no caller hands
// in a path, a verb or a subresource. What can be reached is a GET of a
// namespaced object or list from the table, a GET of a pod's log, and one
// strategic-merge PATCH of a workload's pod-template annotations. Secrets,
// exec, attach, port-forward and proxy have no entry and no path. (The exec
// stream of PAMv2's Phase 31, exec.go, is a person's session through the SSH
// gateway; no tool calls it, TestNoAgentToolOpensPodsExec.)

// Resource is where one kind lives in the API.
type Resource struct {
	Group   string // "" is the core API (/api/v1)
	Version string
}

var (
	core     = Resource{"", "v1"}
	apps     = Resource{"apps", "v1"}
	batch    = Resource{"batch", "v1"}
	netv1    = Resource{"networking.k8s.io", "v1"}
	autosc   = Resource{"autoscaling", "v2"}
	policyv1 = Resource{"policy", "v1"}
)

// readable is what k8s_get may read: the namespaced kinds an operator looks at
// to diagnose a workload. Secrets are not in it and never will be; the vaulted
// token's RBAC is the outer boundary, this table the inner one.
var readable = map[string]Resource{
	"pods": core, "services": core, "configmaps": core, "events": core, "endpoints": core,
	"persistentvolumeclaims": core, "serviceaccounts": core, "resourcequotas": core,
	"deployments": apps, "statefulsets": apps, "daemonsets": apps, "replicasets": apps,
	"jobs": batch, "cronjobs": batch,
	"ingresses": netv1, "networkpolicies": netv1,
	"horizontalpodautoscalers": autosc,
	"poddisruptionbudgets":     policyv1,
}

// restartable is what k8s_rollout_restart may restart.
var restartable = map[string]Resource{"deployments": apps, "statefulsets": apps, "daemonsets": apps}

// ReadableKinds is k8s_get's table, sorted (for descriptions and errors).
func ReadableKinds() []string { return keys(readable) }

// RestartableKinds is k8s_rollout_restart's table, sorted.
func RestartableKinds() []string { return keys(restartable) }

// Readable and Restartable report table membership.
func Readable(kind string) bool    { _, ok := readable[kind]; return ok }
func Restartable(kind string) bool { _, ok := restartable[kind]; return ok }

func keys(m map[string]Resource) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// path is /api/v1/namespaces/<ns>/<kind>[/<rest>…] or the /apis/<group>/<version>
// equivalent, every segment escaped.
func (r Resource) path(namespace, kind string, rest ...string) string {
	segs := []string{"api", r.Version}
	if r.Group != "" {
		segs = []string{"apis", r.Group, r.Version}
	}
	segs = append(segs, "namespaces", namespace, kind)
	return Path(append(segs, rest...)...)
}

var labelPart = regexp.MustCompile(`^[A-Za-z0-9]([-A-Za-z0-9_.]{0,61}[A-Za-z0-9])?$`)

// ValidName is the object-name rule (an RFC 1123 subdomain, 253 at most):
// no `/`, no `..` segment, nothing a path could be bent with.
func ValidName(s string) bool { return ValidServiceAccount(s) }

// ValidContainer is the container-name rule (an RFC 1123 label).
func ValidContainer(s string) bool { return len(s) <= 63 && dnsLabel.MatchString(s) }

// MaxSelectorTerms bounds a label selector.
const MaxSelectorTerms = 20

// ValidSelector accepts an equality-based label selector: comma-separated
// `key`, `!key`, `key=value`, `key==value` or `key!=value` terms, no spaces,
// keys and values by the label rules. Set-based terms (`in`, `notin`) are not
// taken: a narrower grammar is one a policy rule can reason about.
func ValidSelector(s string) bool {
	if s == "" || len(s) > 1024 {
		return false
	}
	terms := strings.Split(s, ",")
	if len(terms) > MaxSelectorTerms {
		return false
	}
	for _, t := range terms {
		var k, v string
		switch {
		case strings.HasPrefix(t, "!"):
			k = t[1:]
		case strings.Contains(t, "!="):
			k, v, _ = strings.Cut(t, "!=")
		case strings.Contains(t, "="):
			k, v, _ = strings.Cut(t, "=")
			v = strings.TrimPrefix(v, "=")
		default:
			k = t
		}
		if !validLabelKey(k) || (v != "" && !labelPart.MatchString(v)) {
			return false
		}
	}
	return true
}

func validLabelKey(k string) bool {
	prefix, name, has := strings.Cut(k, "/")
	if !has {
		return labelPart.MatchString(k)
	}
	return len(prefix) <= 253 && dnsSubdomain.MatchString(prefix) && labelPart.MatchString(name)
}

// ToolConfig bounds the k8s_* tools' requests: Timeout one request, MaxBytes
// one answer (a JSON document over it is an error, a log is cut at it).
type ToolConfig struct {
	Timeout  time.Duration
	MaxBytes int64
}

// noisyAnnotation is kubectl's copy of the last applied manifest: large,
// redundant, and the one place an object's full history of values rests.
const noisyAnnotation = "kubectl.kubernetes.io/last-applied-configuration"

// Trim removes what an agent has no use for and what bloats every object:
// metadata.managedFields and kubectl's last-applied annotation.
func Trim(obj map[string]any) map[string]any {
	md, _ := obj["metadata"].(map[string]any)
	if md == nil {
		return obj
	}
	delete(md, "managedFields")
	if ann, _ := md["annotations"].(map[string]any); ann != nil {
		delete(ann, noisyAnnotation)
		if len(ann) == 0 {
			delete(md, "annotations")
		}
	}
	return obj
}

// GetObject reads one object of a readable kind.
func (c *Client) GetObject(ctx context.Context, kind, namespace, name string) (map[string]any, error) {
	r, ok := readable[kind]
	if !ok || !ValidNamespace(namespace) || !ValidName(name) {
		return nil, errors.New("k8s: not a readable kind, namespace and name")
	}
	var obj map[string]any
	if err := c.GetJSON(ctx, r.path(namespace, kind, name), nil, &obj); err != nil {
		return nil, err
	}
	return Trim(obj), nil
}

// MaxListLimit bounds one listing: a single page, never a walk.
const MaxListLimit = 500

// ListObjects reads one page (at most limit items) of a readable kind,
// optionally filtered by a label selector; more is true when the server has
// items past the page.
func (c *Client) ListObjects(ctx context.Context, kind, namespace, selector string, limit int) (items []map[string]any, more bool, err error) {
	r, ok := readable[kind]
	if !ok || !ValidNamespace(namespace) || (selector != "" && !ValidSelector(selector)) || limit < 1 || limit > MaxListLimit {
		return nil, false, errors.New("k8s: not a readable kind, namespace, selector and limit")
	}
	q := url.Values{"limit": {strconv.Itoa(limit)}}
	if selector != "" {
		q.Set("labelSelector", selector)
	}
	var l struct {
		Metadata struct {
			Continue           string `json:"continue"`
			RemainingItemCount *int64 `json:"remainingItemCount"`
		} `json:"metadata"`
		Items []map[string]any `json:"items"`
	}
	if err := c.GetJSON(ctx, r.path(namespace, kind), q, &l); err != nil {
		return nil, false, err
	}
	for _, it := range l.Items {
		items = append(items, Trim(it))
	}
	more = l.Metadata.Continue != "" || (l.Metadata.RemainingItemCount != nil && *l.Metadata.RemainingItemCount > 0)
	if len(items) > limit { // a server that ignored the limit is cut to it
		items, more = items[:limit], true
	}
	return items, more, nil
}

// LogOptions shape one log read. TailLines is required (no unbounded read),
// SinceSeconds and Previous are optional; there is no follow.
type LogOptions struct {
	Container    string
	TailLines    int
	SinceSeconds int
	Previous     bool
}

// Log bounds.
const (
	MaxTailLines    = 5000
	MaxSinceSeconds = 7 * 24 * 3600
)

// LogResult is a log tail as text, cut at the client's MaxBytes.
type LogResult struct {
	Text      string
	Truncated bool
}

// PodLogs reads the tail of one container's log. The API server bounds it
// (limitBytes) and so does the client.
func (c *Client) PodLogs(ctx context.Context, namespace, pod string, o LogOptions) (LogResult, error) {
	if !ValidNamespace(namespace) || !ValidName(pod) || (o.Container != "" && !ValidContainer(o.Container)) ||
		o.TailLines < 1 || o.TailLines > MaxTailLines || o.SinceSeconds < 0 || o.SinceSeconds > MaxSinceSeconds {
		return LogResult{}, errors.New("k8s: not a namespace, pod, container and log window")
	}
	q := url.Values{"tailLines": {strconv.Itoa(o.TailLines)}, "limitBytes": {strconv.FormatInt(c.max, 10)}}
	if o.Container != "" {
		q.Set("container", o.Container)
	}
	if o.SinceSeconds > 0 {
		q.Set("sinceSeconds", strconv.Itoa(o.SinceSeconds))
	}
	if o.Previous {
		q.Set("previous", "true")
	}
	r, err := c.do(ctx, http.MethodGet, core.path(namespace, "pods", pod, "log"), q, nil, "", "*/*")
	if err != nil {
		return LogResult{}, err
	}
	return LogResult{Text: string(r.Body), Truncated: r.Truncated || int64(len(r.Body)) >= c.max}, nil
}

// Restart is what a rollout restart did.
type Restart struct {
	RestartedAt string `json:"restarted_at"`
	Generation  int64  `json:"generation"`
}

// RestartedAtAnnotation is the pod-template annotation `kubectl rollout
// restart` sets; changing it rolls every pod of the workload.
const RestartedAtAnnotation = "kubectl.kubernetes.io/restartedAt"

// RolloutRestart restarts a workload the way kubectl does: a strategic-merge
// patch of its pod template's annotations, RestartedAtAnnotation set to now
// plus the extra annotations given (the call that did it). fieldManager names
// PAMvMCP in the object's managed fields.
func (c *Client) RolloutRestart(ctx context.Context, kind, namespace, name string, now time.Time, extra map[string]string) (Restart, error) {
	r, ok := restartable[kind]
	if !ok || !ValidNamespace(namespace) || !ValidName(name) {
		return Restart{}, errors.New("k8s: not a restartable kind, namespace and name")
	}
	at := now.UTC().Format(time.RFC3339)
	ann := map[string]string{RestartedAtAnnotation: at}
	for k, v := range extra {
		ann[k] = v
	}
	body, err := json.Marshal(map[string]any{"spec": map[string]any{"template": map[string]any{"metadata": map[string]any{"annotations": ann}}}})
	if err != nil {
		return Restart{}, err
	}
	resp, err := c.do(ctx, http.MethodPatch, r.path(namespace, kind, name), url.Values{"fieldManager": {"pamvmcp"}}, body, "application/strategic-merge-patch+json", "application/json")
	if err != nil {
		return Restart{}, err
	}
	var obj struct {
		Metadata struct {
			Generation int64 `json:"generation"`
		} `json:"metadata"`
	}
	if resp.Truncated {
		return Restart{RestartedAt: at}, nil // patched; the echo was too large to read back
	}
	if err := json.Unmarshal(resp.Body, &obj); err != nil {
		return Restart{}, fmt.Errorf("k8s: decoding the answer: %w", err)
	}
	return Restart{RestartedAt: at, Generation: obj.Metadata.Generation}, nil
}
