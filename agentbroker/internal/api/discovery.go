package api

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auth"
	"github.com/morandeirachema/pamv2/agentbroker/internal/broker"
	"github.com/morandeirachema/pamv2/agentbroker/internal/k8s"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
)

// AgentLabel marks a Kubernetes workload as an AI agent; its value is the
// agent name the workload expects to be registered under (Phase 37).
const AgentLabel = "pamvmcp.io/agent"

// Discovery configures the Kubernetes discovery connector (Phase 37): the API
// server client (the pod's own service account in-cluster), the cluster's
// service-account token issuer — one of the Phase 26 issuers, so a registered
// workload authenticates with its own projected token — and the namespaces to
// scan (empty = every namespace).
type Discovery struct {
	Client     *k8s.Client
	Issuer     string
	Namespaces []string
}

// Discovery classes. A workload is identified by its service account: that is
// the subject its projected token carries, so every pod running under one
// service account is the same agent to PAMvMCP.
const (
	discRegistered   = "registered"   // a live agent is bound to the subject and named as the label says
	discMismatch     = "mismatch"     // bound, but the agent's name is not the label's (or the label is unusable)
	discUnregistered = "unregistered" // labelled, running, and nothing is bound to its subject: a shadow agent
	discStale        = "stale"        // a bound agent whose service account runs no labelled workload any more
)

// discoveredItem is one row of GET /api/discovery/k8s.
type discoveredItem struct {
	Class          string          `json:"class"`
	Namespace      string          `json:"namespace"`
	ServiceAccount string          `json:"service_account"`
	Issuer         string          `json:"issuer"`
	Subject        string          `json:"subject"`
	Label          string          `json:"label,omitempty"`
	Workloads      []string        `json:"workloads,omitempty"`
	Pods           int             `json:"pods"`
	Problem        string          `json:"problem,omitempty"`
	Agent          *store.AgentKey `json:"agent,omitempty"`
}

func (s *Server) discoveryRoutes() {
	s.mux.Handle("GET /api/discovery/k8s", s.authz(auth.CapManageAgents, s.listDiscovery))
	s.mux.Handle("POST /api/discovery/k8s/register", s.authz(auth.CapManageAgents, s.registerDiscovered))
}

// discoveryOff answers when the connector is not configured.
func discoveryOff(w http.ResponseWriter) {
	writeError(w, http.StatusNotFound, "kubernetes discovery is off (set PAM_K8S_DISCOVERY)")
}

// scanNamespaces is what one discovery pass lists: each configured namespace,
// or the whole cluster.
func (d *Discovery) scanNamespaces() []string {
	if len(d.Namespaces) == 0 {
		return []string{""}
	}
	return d.Namespaces
}

// inScope reports whether a namespace is one discovery looks at, so a stale
// verdict is only given where the absence of a workload was actually observed.
func (d *Discovery) inScope(ns string) bool {
	return len(d.Namespaces) == 0 || slices.Contains(d.Namespaces, ns)
}

// discoverPods lists every labelled pod discovery can see.
func (s *Server) discoverPods(ctx context.Context) ([]k8s.Pod, error) {
	d := s.opts.K8sDiscovery
	var pods []k8s.Pod
	for _, ns := range d.scanNamespaces() {
		got, err := d.Client.ListPods(ctx, ns, AgentLabel)
		if err != nil {
			return nil, err
		}
		pods = append(pods, got...)
	}
	return pods, nil
}

// classify groups pods by service account and sets each group against the
// registry: the bound agents of the cluster's issuer, by subject. Pure, so the
// rules are tested on their own.
func classify(d *Discovery, pods []k8s.Pod, agents []store.AgentKey) []discoveredItem {
	type key struct{ ns, sa string }
	groups := map[key]*discoveredItem{}
	labels := map[key]map[string]bool{}
	var order []key
	for _, p := range pods {
		k := key{p.Namespace, p.ServiceAccount}
		it := groups[k]
		if it == nil {
			it = &discoveredItem{Namespace: p.Namespace, ServiceAccount: p.ServiceAccount, Issuer: d.Issuer, Subject: k8s.ServiceAccountSubject(p.Namespace, p.ServiceAccount)}
			groups[k], labels[k] = it, map[string]bool{}
			order = append(order, k)
		}
		it.Pods++
		if !slices.Contains(it.Workloads, p.Workload) {
			it.Workloads = append(it.Workloads, p.Workload)
		}
		labels[k][p.Labels[AgentLabel]] = true
	}
	bound := map[string]store.AgentKey{}
	for _, a := range agents {
		if a.RetiredAt == nil && a.Issuer == d.Issuer && a.Subject != "" {
			bound[a.Subject] = a
		}
	}
	var out []discoveredItem
	for _, k := range order {
		it := groups[k]
		var vals []string
		for v := range labels[k] {
			vals = append(vals, v)
		}
		sort.Strings(vals)
		switch {
		case len(vals) > 1:
			it.Label = strings.Join(vals, ",")
			it.Problem = "pods under this service account carry different " + AgentLabel + " labels; one service account is one agent"
		case !nameRE.MatchString(vals[0]):
			it.Label = vals[0]
			it.Problem = "the " + AgentLabel + " label is not a valid agent name (^[a-z0-9][a-z0-9-]{0,62}$)"
		default:
			it.Label = vals[0]
		}
		if a, ok := bound[it.Subject]; ok {
			a := a
			it.Agent = &a
			it.Class = discRegistered
			if it.Problem != "" || a.Name != it.Label {
				it.Class = discMismatch
				if it.Problem == "" {
					it.Problem = fmt.Sprintf("registered as %q, labelled %q", a.Name, it.Label)
				}
			}
			delete(bound, it.Subject)
		} else {
			it.Class = discUnregistered
		}
		out = append(out, *it)
	}
	// What is left is bound to this cluster's issuer but runs nowhere discovery
	// looked: stale, when the subject is a service account in a scanned namespace.
	for sub, a := range bound {
		ns, sa, ok := k8s.ParseServiceAccountSubject(sub)
		if !ok || !d.inScope(ns) {
			continue
		}
		a := a
		out = append(out, discoveredItem{Class: discStale, Namespace: ns, ServiceAccount: sa, Issuer: d.Issuer, Subject: sub, Agent: &a,
			Problem: "no workload labelled " + AgentLabel + " runs under this service account"})
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Namespace != out[j].Namespace {
			return out[i].Namespace < out[j].Namespace
		}
		return out[i].ServiceAccount < out[j].ServiceAccount
	})
	return out
}

// discover runs one pass: the cluster, then the registry.
func (s *Server) discover(ctx context.Context) ([]discoveredItem, error) {
	pods, err := s.discoverPods(ctx)
	if err != nil {
		return nil, err
	}
	agents, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		return nil, errStore
	}
	return classify(s.opts.K8sDiscovery, pods, agents), nil
}

var errStore = errors.New("store error")

// clusterError answers a failed read of the cluster: the API server's status
// and reason (bounded, never a token) as a 502, the store as a 500.
func (s *Server) clusterError(w http.ResponseWriter, err error) {
	if errors.Is(err, errStore) {
		writeError(w, http.StatusInternalServerError, "store error")
		return
	}
	s.log.Error("kubernetes discovery failed", "err", err)
	writeError(w, http.StatusBadGateway, "kubernetes API: "+broker.Field(err.Error(), 240))
}

func (s *Server) listDiscovery(w http.ResponseWriter, r *http.Request) {
	d := s.opts.K8sDiscovery
	if d == nil {
		discoveryOff(w)
		return
	}
	items, err := s.discover(r.Context())
	if err != nil {
		s.clusterError(w, err)
		return
	}
	counts := map[string]int{discRegistered: 0, discMismatch: 0, discUnregistered: 0, discStale: 0}
	for _, it := range items {
		counts[it.Class]++
	}
	scope := d.Namespaces
	if scope == nil {
		scope = []string{}
	}
	if items == nil {
		items = []discoveredItem{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"issuer": d.Issuer, "namespaces": scope, "label": AgentLabel, "counts": counts, "items": items})
}

// registerDiscovered binds a discovered workload's service account to a new
// agent in one call: only a service account that runs a labelled workload
// right now, under the cluster's issuer, through the same path POST
// /api/agents takes for a bound agent. Discovery never mints a key.
func (s *Server) registerDiscovered(w http.ResponseWriter, r *http.Request) {
	d := s.opts.K8sDiscovery
	if d == nil {
		discoveryOff(w)
		return
	}
	var in struct {
		Namespace      string `json:"namespace"`
		ServiceAccount string `json:"service_account"`
		Name           string `json:"name"`
		Owner          string `json:"owner"`
		ExpiresInDays  int    `json:"expires_in_days"`
		agentContext
	}
	if err := decodeJSON(w, r, &in); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	ns, sa := strings.TrimSpace(in.Namespace), strings.TrimSpace(in.ServiceAccount)
	if !k8s.ValidNamespace(ns) || !k8s.ValidServiceAccount(sa) {
		writeError(w, http.StatusBadRequest, "namespace and service_account must be Kubernetes names")
		return
	}
	if !d.inScope(ns) {
		writeError(w, http.StatusBadRequest, "namespace is outside PAM_K8S_NAMESPACES")
		return
	}
	// Look again, now, in that namespace only: a subject is registered because
	// the cluster runs it, never because a request names it.
	pods, err := d.Client.ListPods(r.Context(), ns, AgentLabel)
	if err != nil {
		s.clusterError(w, err)
		return
	}
	var mine []k8s.Pod
	for _, p := range pods {
		if p.ServiceAccount == sa {
			mine = append(mine, p)
		}
	}
	if len(mine) == 0 {
		writeError(w, http.StatusConflict, fmt.Sprintf("no workload labelled %s runs under service account %s/%s; discovery registers only what it sees", AgentLabel, ns, sa))
		return
	}
	item := classify(d, mine, nil)[0]
	name := strings.TrimSpace(in.Name)
	if name == "" {
		if item.Problem != "" {
			writeError(w, http.StatusBadRequest, item.Problem+"; name the agent explicitly")
			return
		}
		name = item.Label
	}
	req := agentRequest{Name: name, Owner: in.Owner, ExpiresInDays: in.ExpiresInDays, agentContext: in.agentContext,
		Identity: &agentBinding{Issuer: d.Issuer, Subject: item.Subject}}
	extra := fmt.Sprintf(" via:discovery namespace:%s service_account:%s workloads:%s", ns, sa, broker.Field(strings.Join(item.Workloads, ","), 200))
	k, _, code, msg := s.addAgent(r.Context(), principalFrom(r.Context()), req, extra)
	if code != 0 {
		writeError(w, code, msg)
		return
	}
	item.Agent, item.Class = k, discRegistered
	if k.Name != item.Label {
		item.Class = discMismatch
	}
	writeJSON(w, http.StatusCreated, map[string]any{"agent": k, "workload": item})
}
