package blast

import (
	"errors"
	"fmt"
	"sort"
	"strings"
)

// EdgeKind classifies a relationship between two principals. PIVOT edges expand
// an attacker's reach (compromising the source lets them act as/through the
// target); CONTAINMENT edges are structural/read-only and do NOT expand reach.
type EdgeKind string

const (
	// Pivot edges — a compromise of `from` yields control of/through `to`.
	CanAssume     EdgeKind = "can_assume"      // sts:AssumeRole, Okta app-as, etc.
	MemberOf      EdgeKind = "member_of"       // a group's privileges flow to members
	CanEscalateTo EdgeKind = "can_escalate_to" // a known privilege-escalation primitive
	CredentialFor EdgeKind = "credential_for"  // holds a credential/secret for `to`
	// Containment edges — structural, not a pivot.
	Contains EdgeKind = "contains" // an account/org contains a principal
	Reads    EdgeKind = "reads"    // read-only visibility, no control
)

// pivotKinds is the set of edges that expand blast radius.
var pivotKinds = map[EdgeKind]bool{CanAssume: true, MemberOf: true, CanEscalateTo: true, CredentialFor: true}

// IsPivot reports whether an edge expands reach.
func (k EdgeKind) IsPivot() bool { return pivotKinds[k] }

// Principal is one identity node (a user, role, group, or service identity),
// possibly carrying the IAM inputs the evaluator needs.
type Principal struct {
	ID       string            `json:"id"`       // globally unique, e.g. "aws:user/alice"
	Kind     string            `json:"kind"`     // user | role | group | service
	Provider string            `json:"provider"` // aws | okta | github | google | oauth
	Labels   map[string]string `json:"labels,omitempty"`
	// Identity/SCP/Boundary policies (AWS). Optional; used by the IAM evaluator and
	// by findings that key on effective admin.
	Identity []Policy `json:"identity,omitempty"`
	SCPs     []Policy `json:"scps,omitempty"`
	Boundary []Policy `json:"boundary,omitempty"`
	Admin    bool     `json:"admin,omitempty"` // pre-classified effective-admin (or derived)
}

// Edge is a directed relationship from one principal to another.
type Edge struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Kind         EdgeKind `json:"kind"`
	Via          string   `json:"via,omitempty"` // the policy/grant that enables it (for remediation)
	HasCondition bool     `json:"has_condition,omitempty"`
}

// Graph is a normalized identity graph produced by an ingester and consumed by
// the engine. It is provider-agnostic: cross-provider edges are ordinary edges.
type Graph struct {
	Principals []Principal `json:"principals"`
	Edges      []Edge      `json:"edges"`
}

// index builds fast lookup maps and validates references. It returns an error if
// an edge references an unknown principal (fail-loud on a malformed graph).
func (g *Graph) index() (map[string]*Principal, map[string][]Edge, error) {
	byID := make(map[string]*Principal, len(g.Principals))
	for i := range g.Principals {
		p := &g.Principals[i]
		if p.ID == "" {
			return nil, nil, fmt.Errorf("blast: a principal has no id")
		}
		if _, dup := byID[p.ID]; dup {
			return nil, nil, fmt.Errorf("blast: duplicate principal id %q", p.ID)
		}
		byID[p.ID] = p
	}
	out := make(map[string][]Edge, len(g.Principals))
	for _, e := range g.Edges {
		if byID[e.From] == nil || byID[e.To] == nil {
			return nil, nil, fmt.Errorf("blast: edge %s -> %s references an unknown principal", e.From, e.To)
		}
		out[e.From] = append(out[e.From], e)
	}
	sortAdjacency(out)
	return byID, out, nil
}

// sortAdjacency orders every node's edges by destination, once, so a search
// visits them in the same order whatever order the graph arrived in.
func sortAdjacency(adj map[string][]Edge) {
	for _, edges := range adj {
		sort.SliceStable(edges, func(i, j int) bool { return edges[i].To < edges[j].To })
	}
}

// The bounds of one analysis. A graph is a document somebody sends
// (POST /api/blast/analyze takes one from anybody who may read the audit
// trail), so what the analysis may cost is decided here and not by the graph.
//
// Until the 2026-12 review a search copied the whole path at every node it
// reached, and the findings pass ran one from every principal: cubic in the
// length of a chain. A thousand principals in a row took four seconds; the
// twenty thousand the route accepts, in two megabytes of JSON, would have taken
// hours of one core and gigabytes of memory. One request.
const (
	// MaxHops is how far a path is followed. An escalation path a person can
	// act on is a handful of hops; a principal further away than this is not
	// reported as reachable.
	MaxHops = 64
	// MaxFindings is how many findings one analysis returns. Past it the
	// result says it was cut short.
	MaxFindings = 10000
	// maxWork is how many edges one analysis may examine, over all its
	// searches. A sparse graph of the largest accepted size stays far under
	// it; a dense one is refused in about a second instead of being worked on.
	maxWork = 20_000_000
)

// ErrTooCostly is returned when a graph would take more work than one
// analysis is allowed. Nothing partial is returned with it.
var ErrTooCostly = errors.New("blast: the graph is too densely connected to analyse in one request; send a smaller part of it")

// budget is the work one analysis has left.
type budget struct{ left int }

func newBudget() *budget { return &budget{left: maxWork} }

// spend takes n from the budget and reports whether there was that much.
func (b *budget) spend(n int) bool {
	b.left -= n
	return b.left >= 0
}

// step is how a search reached a node: from where, by which edge, how deep.
// A path is rebuilt from these when it is wanted (pathTo), never carried.
type step struct {
	from  string
	edge  PathEdge
	depth int
}

// pathTo rebuilds the path a search found to node: at most MaxHops edges.
func pathTo(tree map[string]step, node string) []PathEdge {
	s, ok := tree[node]
	if !ok {
		return nil
	}
	path := make([]PathEdge, s.depth)
	for i := s.depth - 1; i >= 0; i-- {
		path[i] = s.edge
		s = tree[s.from]
	}
	return path
}

// Reach is one reachable principal and the path (pivot edges) that reaches it.
type Reach struct {
	Principal string     `json:"principal"`
	Uncertain bool       `json:"uncertain"` // a conditional edge lies on the path
	Path      []PathEdge `json:"path"`
}

// PathEdge is one hop on a reachability path.
type PathEdge struct {
	From string   `json:"from"`
	To   string   `json:"to"`
	Kind EdgeKind `json:"kind"`
	Via  string   `json:"via,omitempty"`
}

// BlastRadius returns every principal reachable from source by following PIVOT
// edges transitively. The source is not included. Containment/read edges are
// ignored — an edge in the result means control that really transfers. A reach is
// marked Uncertain only when EVERY path to it crosses a conditional edge: a node
// with any all-unconditional path is certain (and that certain path is reported,
// so remediation cuts a real edge). An unknown source yields an empty result.
func (g *Graph) BlastRadius(source string) ([]Reach, error) {
	byID, adj, err := g.index()
	if err != nil {
		return nil, err
	}
	if byID[source] == nil {
		return nil, nil
	}
	b := newBudget()
	certain, all, err := reachTrees(adj, source, b)
	if err != nil {
		return nil, err
	}
	out := make([]Reach, 0, len(all))
	for node := range all {
		r := reachOf(certain, all, node)
		if !b.spend(len(r.Path)) {
			return nil, ErrTooCostly
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Principal < out[j].Principal })
	return out, nil
}

// reachTrees runs the two searches a reach is read from: over unconditional
// pivot edges only (what is certainly reachable) and over all of them.
func reachTrees(adj map[string][]Edge, source string, b *budget) (certain, all map[string]step, err error) {
	if certain, err = bfs(adj, source, true, b); err != nil {
		return nil, nil, err
	}
	if all, err = bfs(adj, source, false, b); err != nil {
		return nil, nil, err
	}
	return certain, all, nil
}

// reachOf describes how node is reached: by the all-unconditional path when
// there is one (so a remediation cuts a real edge), else by a path that
// crosses a condition, marked uncertain.
func reachOf(certain, all map[string]step, node string) Reach {
	if _, ok := certain[node]; ok {
		return Reach{Principal: node, Path: pathTo(certain, node)}
	}
	return Reach{Principal: node, Uncertain: true, Path: pathTo(all, node)}
}

// bfs finds the shortest pivot-edge path from source to each node within
// MaxHops (source excluded), as a tree of steps: pathTo rebuilds a path from
// it. When unconditionalOnly is set, conditional edges are not traversed, so a
// node in the tree is CERTAINLY reachable. Every edge it looks at is taken
// from b; when b runs out it stops with ErrTooCostly. adj must be sorted
// (sortAdjacency), which is what makes the tree the same on every run.
func bfs(adj map[string][]Edge, source string, unconditionalOnly bool, b *budget) (map[string]step, error) {
	tree := map[string]step{}
	seen := map[string]bool{source: true}
	type visit struct {
		id    string
		depth int
	}
	queue := []visit{{id: source}}
	for head := 0; head < len(queue); head++ {
		cur := queue[head]
		if cur.depth >= MaxHops {
			continue
		}
		edges := adj[cur.id]
		if !b.spend(len(edges) + 1) {
			return nil, ErrTooCostly
		}
		for _, e := range edges {
			if !e.Kind.IsPivot() || seen[e.To] || (unconditionalOnly && e.HasCondition) {
				continue
			}
			seen[e.To] = true
			tree[e.To] = step{from: cur.id, edge: PathEdge{From: e.From, To: e.To, Kind: e.Kind, Via: e.Via}, depth: cur.depth + 1}
			queue = append(queue, visit{id: e.To, depth: cur.depth + 1})
		}
	}
	return tree, nil
}

// WhoCanReach returns every principal that can reach target via pivot edges — a
// single reverse BFS over the pivot edges, not a forward scan from every node.
func (g *Graph) WhoCanReach(target string) ([]string, error) {
	byID, adj, err := g.index()
	if err != nil {
		return nil, err
	}
	if byID[target] == nil {
		return nil, nil
	}
	// Reverse adjacency over pivot edges: to → sources.
	radj := map[string][]Edge{}
	for from, edges := range adj {
		for _, e := range edges {
			if e.Kind.IsPivot() {
				radj[e.To] = append(radj[e.To], Edge{From: e.To, To: from, Kind: e.Kind})
			}
		}
	}
	sortAdjacency(radj)
	reached, err := bfs(radj, target, false, newBudget())
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(reached))
	for id := range reached {
		out = append(out, id)
	}
	sort.Strings(out)
	return out, nil
}

// Severity is a finding's derived severity.
type Severity string

const (
	SevCritical Severity = "critical"
	SevHigh     Severity = "high"
	SevMedium   Severity = "medium"
)

// Finding is a toxic-combination result: a source principal whose blast radius
// reaches something it should not.
type Finding struct {
	Source      string      `json:"source"`
	Target      string      `json:"target"`
	Severity    Severity    `json:"severity"`
	Title       string      `json:"title"`
	Uncertain   bool        `json:"uncertain"`
	Path        []PathEdge  `json:"path"`
	Remediation Remediation `json:"remediation"`
}

// Remediation is the reviewable fix for a finding: cut the EARLIEST pivot edge on
// the reported path (closest to the source), which breaks THAT path with the
// least disruption. Note: it breaks the reported path only — if the source
// reaches the target by a second, edge-disjoint path, the escalation persists, so
// re-run the analysis after applying a remediation to confirm no residual path
// remains (NeedsReview flags a conditional path for a human).
type Remediation struct {
	CutEdge     PathEdge `json:"cut_edge"`
	Action      string   `json:"action"`       // human-readable instruction
	NeedsReview bool     `json:"needs_review"` // the cut edge (or path) is conditional/uncertain
}

// Findings computes toxic-combination findings over the graph: a non-admin (or
// low-privilege) principal that can pivot to an effective-admin principal, and
// any cross-provider pivot (lateral movement across trust domains). Each finding
// carries a remediation cutting the earliest pivot edge. Deterministic ordering.
func (g *Graph) Findings() ([]Finding, error) {
	out, _, err := g.FindingsLimited(MaxFindings)
	return out, err
}

// FindingsLimited is Findings with the cap on how many are returned stated,
// and whether it was reached. A graph whose analysis would cost more than one
// request is allowed is ErrTooCostly, with nothing partial.
func (g *Graph) FindingsLimited(limit int) (out []Finding, truncated bool, err error) {
	byID, adj, err := g.index()
	if err != nil {
		return nil, false, err
	}
	b := newBudget()
	// Memoize effective-admin per principal so isAdmin isn't recomputed per reach.
	admin := make(map[string]bool, len(g.Principals))
	for i := range g.Principals {
		admin[g.Principals[i].ID] = isAdmin(&g.Principals[i])
	}
scan:
	for i := range g.Principals {
		src := &g.Principals[i]
		if admin[src.ID] {
			continue // an admin reaching admin is not an escalation
		}
		certain, all, err := reachTrees(adj, src.ID, b)
		if err != nil {
			return nil, false, err
		}
		// Only what is a finding has its path rebuilt, and in a fixed order,
		// so a result cut at the limit is the same one every time.
		targets := make([]string, 0, len(all))
		for node := range all {
			dst := byID[node]
			if admin[node] || (dst.Provider != "" && src.Provider != "" && dst.Provider != src.Provider) {
				targets = append(targets, node)
			}
		}
		sort.Strings(targets)
		for _, node := range targets {
			if len(out) >= limit {
				truncated = true
				break scan
			}
			dst := byID[node]
			escalation := admin[node]
			crossProvider := dst.Provider != "" && src.Provider != "" && dst.Provider != src.Provider
			r := reachOf(certain, all, node)
			if !b.spend(len(r.Path)) {
				return nil, false, ErrTooCostly
			}
			f := Finding{Source: src.ID, Target: r.Principal, Uncertain: r.Uncertain, Path: r.Path}
			switch {
			case escalation && crossProvider:
				f.Severity, f.Title = SevCritical, "cross-provider privilege escalation to an effective admin"
			case escalation:
				f.Severity, f.Title = SevHigh, "privilege escalation to an effective admin"
			default:
				f.Severity, f.Title = SevMedium, "cross-provider lateral movement"
			}
			f.Remediation = remediate(r.Path, r.Uncertain)
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].Target < out[j].Target
	})
	return out, truncated, nil
}

// remediate proposes cutting the earliest pivot edge on a path.
func remediate(path []PathEdge, uncertain bool) Remediation {
	if len(path) == 0 {
		return Remediation{}
	}
	cut := path[0]
	via := cut.Via
	if via == "" {
		via = fmt.Sprintf("the %s edge", cut.Kind)
	}
	return Remediation{
		CutEdge:     cut,
		Action:      fmt.Sprintf("Remove %s (%s %s → %s) to break this path at its source.", via, cut.Kind, cut.From, cut.To),
		NeedsReview: uncertain,
	}
}

// isAdmin reports whether a principal is an effective admin: pre-classified
// (Admin flag or an "admin"/"priv:high" label), or derivable from an identity
// policy that allows "*" on "*". A *:* allow that is only CONDITIONALLY granted
// (Uncertain) still counts as effective-admin — a potentially all-powerful
// principal must not be silently dropped from escalation findings (the safe,
// over-reporting direction).
func isAdmin(p *Principal) bool {
	if p == nil {
		return false
	}
	if p.Admin || strings.EqualFold(p.Labels["priv"], "high") || strings.EqualFold(p.Labels["admin"], "true") {
		return true
	}
	ev := Evaluator{Identity: p.Identity, SCPs: p.SCPs, Boundary: p.Boundary}
	// Allowed OR Uncertain on "*"/"*" ⇒ effective (or potential) admin; only a
	// definite Denied excludes the principal.
	return ev.Evaluate("*", "*").Decision != Denied
}

// Principal returns the principal with the given id, or nil.
func (g *Graph) Principal(id string) *Principal {
	for i := range g.Principals {
		if g.Principals[i].ID == id {
			return &g.Principals[i]
		}
	}
	return nil
}

// Stats summarizes a graph for the analysis response.
type Stats struct {
	Principals int `json:"principals"`
	Edges      int `json:"edges"`
	PivotEdges int `json:"pivot_edges"`
	Admins     int `json:"admins"`
}

// Summary returns graph statistics over the DISTINCT principals (so a duplicate id
// isn't double-counted) — the API validates the graph via Findings first, so this
// stays cheap and consistent for a direct caller too.
func (g *Graph) Summary() Stats {
	ids := make(map[string]bool, len(g.Principals))
	s := Stats{}
	for i := range g.Principals {
		if ids[g.Principals[i].ID] {
			continue
		}
		ids[g.Principals[i].ID] = true
		s.Principals++
		if isAdmin(&g.Principals[i]) {
			s.Admins++
		}
	}
	for _, e := range g.Edges {
		s.Edges++
		if e.Kind.IsPivot() {
			s.PivotEdges++
		}
	}
	return s
}
