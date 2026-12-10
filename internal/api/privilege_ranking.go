package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/store"
)

// Who holds the most privilege, people and agents ranked together (PAMv2's
// Phase 13), from the one inventory and its grants: GET /api/access/ranking
// (read_audit). Each entry is what the subject reaches, by the same
// ReachableTargets the access review and the connect gates use (an agent as
// the server's agent door reaches, by grant alone): how many targets, how
// many of them critical, how many secrets it could take out as data, how
// much of the reach is standing and how much just in time, and whether it
// holds administrative capabilities, traced to the grants, memberships and
// bypasses that give each target. An investigation starts from the top.

const (
	defaultRankingLimit = 50
	maxRankingLimit     = 500
)

// rankedReach is one target in an entry, and why the subject reaches it.
type rankedReach struct {
	Target      string `json:"target"`
	Critical    bool   `json:"critical,omitempty"`
	Via         string `json:"via"`
	SubjectType string `json:"subject_type,omitempty"`
	Subject     string `json:"subject,omitempty"`
	Safe        string `json:"safe,omitempty"`
	// JustInTime is true when every grant or membership that admits it ends
	// (an expiry or a time frame); a bypass, an open target and an unbounded
	// grant are standing.
	JustInTime bool `json:"just_in_time,omitempty"`
}

// rankedSubject is one person or agent and what they hold.
type rankedSubject struct {
	Kind string `json:"kind"` // person | agent
	Name string `json:"name"`
	// Directory marks a person of a directory with no local row, ranked by
	// the roles of the sign-ins they hold now: signed out, they are not
	// listed, because their roles are decided at sign-in and nowhere kept.
	Directory bool `json:"directory,omitempty"`
	// EveryAgent marks the row of what a grant to the agent role gives every
	// agent, whether or not a grant names it.
	EveryAgent     bool          `json:"every_agent,omitempty"`
	Active         bool          `json:"active"`
	Role           string        `json:"role,omitempty"`
	Administrative bool          `json:"administrative"`
	Targets        int           `json:"targets"`
	Critical       int           `json:"critical"`
	Secrets        int           `json:"secrets"`
	Standing       int           `json:"standing"`
	JustInTime     int           `json:"just_in_time"`
	Reaches        []rankedReach `json:"reaches"`
}

// privilegeRanking is GET /api/access/ranking?limit=.
func (s *Server) privilegeRanking(w http.ResponseWriter, r *http.Request) {
	limit := defaultRankingLimit
	if q := r.URL.Query().Get("limit"); q != "" {
		n, err := strconv.Atoi(q)
		if err != nil || n < 1 || n > maxRankingLimit {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("limit must be 1 to %d", maxRankingLimit))
			return
		}
		limit = n
	}
	ranked, err := s.rankPrivilege(r.Context())
	if err != nil {
		storeError(w, err)
		return
	}
	total := len(ranked)
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	s.audit(r.Context(), "access.ranking_query", fmt.Sprintf("subjects:%d shown:%d", total, len(ranked)))
	writeJSON(w, http.StatusOK, map[string]any{"total": total, "subjects": ranked})
}

// rankPrivilege ranks every person with a local row and every agent the
// inventory grants anything to, most privilege first.
func (s *Server) rankPrivilege(ctx context.Context) ([]rankedSubject, error) {
	users, err := s.store.ListUsers(ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	targets, err := s.store.ListTargets(ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	creds := map[int64]int{} // login credentials a target holds, which a reveal takes out
	agents := map[string]bool{}
	for _, t := range targets {
		cs, err := s.store.ListCredentials(ctx, t.ID, 0, 0)
		if err != nil {
			return nil, err
		}
		creds[t.ID] = len(cs)
		grants, err := s.store.ListTargetGrants(ctx, t.ID)
		if err != nil {
			return nil, err
		}
		for _, g := range grants {
			if g.SubjectType == store.GrantSubjectAgent {
				agents[g.Subject] = true
			}
		}
	}
	var out []rankedSubject
	for _, u := range users {
		p, err := s.resolver.PrincipalForRole(ctx, u.Username, u.Role)
		if err != nil {
			continue // a role that no longer resolves reaches nothing at login either
		}
		p.Groups = u.Groups
		rs, err := s.rankOne(ctx, "person", p, u.Active, s.rt().ungated, creds)
		if err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	// A directory's people have no row, and their roles are decided when
	// they sign in: the ones signed in now are ranked by the roles their
	// sign-ins carry (audit of 2026-12-10: none was listed).
	local := map[string]bool{}
	for _, u := range users {
		local[auth.CanonicalName(u.Username)] = true
	}
	sessions, err := s.store.ListSessions(ctx)
	if err != nil {
		return nil, err
	}
	type signedIn struct {
		role  string
		roles []auth.Role
	}
	directory := map[string]*signedIn{}
	var directoryNames []string
	now := time.Now()
	for _, x := range sessions {
		name := auth.CanonicalName(x.Username)
		if x.Scope != "" || !now.Before(x.ExpiresAt) || local[name] {
			continue
		}
		d := directory[name]
		if d == nil {
			d = &signedIn{role: x.Role}
			directory[name] = d
			directoryNames = append(directoryNames, name)
		}
		for _, r := range append(auth.SplitRoles(x.Roles), auth.Role(x.Role)) {
			if r != "" && !slices.Contains(d.roles, r) {
				d.roles = append(d.roles, r)
			}
		}
	}
	for _, name := range directoryNames {
		d := directory[name]
		p, err := s.resolver.PrincipalForRole(ctx, name, d.role)
		if err != nil {
			continue
		}
		if len(d.roles) > 1 {
			p.Roles = d.roles
		}
		rs, err := s.rankOne(ctx, "person", p, true, s.rt().ungated, creds)
		if err != nil {
			return nil, err
		}
		rs.Directory = true
		out = append(out, rs)
	}
	for name := range agents {
		rs, err := s.rankOne(ctx, "agent", agentPrincipal(name), true, auth.UngatedDeny, creds)
		if err != nil {
			return nil, err
		}
		out = append(out, rs)
	}
	// What a grant to the agent role gives every agent: an agent no grant
	// names reaches it too, and this server does not keep the agents (they
	// are the agent broker's), so it is one row for all of them (audit of
	// 2026-12-10: such an agent was absent).
	if rs, err := s.rankOne(ctx, "agent", agentPrincipal(everyAgentName), true, auth.UngatedDeny, creds); err != nil {
		return nil, err
	} else if rs.Targets > 0 {
		rs.EveryAgent = true
		out = append(out, rs)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		switch {
		case a.Active != b.Active:
			return a.Active
		case a.Administrative != b.Administrative:
			return a.Administrative
		case a.Critical != b.Critical:
			return a.Critical > b.Critical
		case a.Secrets != b.Secrets:
			return a.Secrets > b.Secrets
		case a.Targets != b.Targets:
			return a.Targets > b.Targets
		case a.Standing != b.Standing:
			return a.Standing > b.Standing
		}
		return a.Kind+"/"+a.Name < b.Kind+"/"+b.Name
	})
	return out, nil
}

// everyAgentName names the row of what every agent reaches by the agent
// role; no agent can be named so (a name has no space or parenthesis).
const everyAgentName = "(every agent)"

// administrativeCaps are the capabilities that change who may do what.
var administrativeCaps = []auth.Capability{auth.CapManageUsers, auth.CapManageTargets, auth.CapManageCredentials, auth.CapManageAgents}

// rankOne is one subject's entry.
func (s *Server) rankOne(ctx context.Context, kind string, p *auth.Principal, active bool, ungated auth.UngatedDefault, creds map[int64]int) (rankedSubject, error) {
	rs := rankedSubject{Kind: kind, Name: p.Name, Active: active, Role: string(p.Role), Reaches: []rankedReach{}}
	for _, c := range administrativeCaps {
		if p.Can(c) {
			rs.Administrative = true
		}
	}
	reaches, err := auth.ReachableTargets(ctx, s.store, p, ungated)
	if err != nil {
		return rs, err
	}
	grants, _, err := s.store.ReachGrantSnapshot(ctx, auth.GrantSubjects(p))
	if err != nil {
		return rs, err
	}
	bounded := map[int64]bool{} // target → every admitting grant ends
	unbounded := map[int64]bool{}
	for _, g := range grants {
		if g.ExpiresAt != nil || g.TimeFrame != "" {
			bounded[g.TargetID] = true
		} else {
			unbounded[g.TargetID] = true
		}
	}
	reveal := p.Can(auth.CapRevealSecret)
	for _, rc := range reaches {
		jit := (rc.Via == auth.ReachViaGrant || rc.Via == auth.ReachViaSafe) && bounded[rc.Target.ID] && !unbounded[rc.Target.ID]
		rs.Reaches = append(rs.Reaches, rankedReach{Target: rc.Target.Name, Critical: rc.Target.Critical, Via: rc.Via,
			SubjectType: rc.SubjectType, Subject: rc.Subject, Safe: rc.SafeName, JustInTime: jit})
		rs.Targets++
		if rc.Target.Critical {
			rs.Critical++
		}
		if jit {
			rs.JustInTime++
		} else {
			rs.Standing++
		}
		// A secret is taken out with the capability and, through a grant or
		// a safe, only where it confers "retrieve" (audit of 2026-12-10: a
		// use-only grant counted).
		granted := rc.Via == auth.ReachViaGrant || rc.Via == auth.ReachViaSafe
		if reveal && (!granted || slices.Contains(rc.Permissions, store.SafePermRetrieve)) {
			if len(rc.CredentialIDs) > 0 {
				rs.Secrets += len(rc.CredentialIDs)
			} else {
				rs.Secrets += creds[rc.Target.ID]
			}
		}
	}
	return rs, nil
}
