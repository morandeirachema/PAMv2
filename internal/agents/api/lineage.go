package api

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/activity"
	"github.com/morandeirachema/pamv2/internal/agents/agentid"
	"github.com/morandeirachema/pamv2/internal/agents/broker"
	"github.com/morandeirachema/pamv2/internal/agents/review"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auth"
	"github.com/morandeirachema/pamv2/internal/k8s"
)

// PAMv2's Phase 36 — an agent's lineage, read in one place: who it is, who
// answers for it, for whom it acted, what it may reach, what it did and what
// is wrong. Nothing of it is stored: each part is read, on every request,
// from the store and the record, by the function the screen that already
// shows that part reads it with, so the two agree. It removes and changes
// nothing: what the agent was admitted to and did not use is said, as a
// candidate for removal. Who the agent is and what it may reach are as of
// now; what it did, for whom and what it left unused are the period's.

const (
	// lineageRows bounds the rows read of one kind (delegations, uses of a
	// credential); a part that reaches it is said to be incomplete.
	lineageRows = 2000
	// lineageLead is how long before the period the record is searched for
	// the issue of a delegation that ended inside it.
	lineageLead = 31 * 24 * time.Hour
)

// How the record accounts for a credential in the period.
const (
	UseUsed    = "used"     // a call of the agent opened it
	UseUnused  = "unused"   // every call that could have is accounted for by another
	UseNotSaid = "not_said" // the agent used the target, and the record does not say with which credential
)

// delegationHeld is a delegation neither revoked nor expired whose bearer is
// refused now, because an agent of its chain is disabled, expired or retired.
const delegationHeld = "held"

// Lineage is one agent's.
type Lineage struct {
	Since      time.Time          `json:"since"`
	Until      time.Time          `json:"until"`
	Agent      LineageAgent       `json:"agent"`
	Owner      LineageOwner       `json:"owner"`
	OnBehalfOf LineageOnBehalf    `json:"on_behalf_of"`
	Reach      []LineageTarget    `json:"reach"`
	Refused    []LineageIdleGrant `json:"grants_not_admitting"`
	Activity   agentActivity      `json:"activity"`
	Unused     []LineageUnused    `json:"unused"`
	Risk       RiskReport         `json:"risk"`
	Findings   []review.Finding   `json:"findings"`
	NotOnFile  []string           `json:"not_on_record"`
}

// LineageAgent is who the agent is and how it signs in.
type LineageAgent struct {
	ID          int64      `json:"id"`
	Name        string     `json:"name"`
	Purpose     string     `json:"purpose,omitempty"`
	Kind        string     `json:"kind,omitempty"`
	Environment string     `json:"environment,omitempty"`
	Status      string     `json:"status"`
	Disabled    bool       `json:"disabled"`
	RetiredAt   *time.Time `json:"retired_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	// SignIn is "key", an agent key of PAMv2's, or "token", one of Issuer's
	// naming Subject (or, at ActorIssuer, the actor Subject).
	SignIn       string     `json:"sign_in"`
	KeySince     *time.Time `json:"key_since,omitempty"` // when the key in force was made
	Issuer       string     `json:"issuer,omitempty"`
	Subject      string     `json:"subject,omitempty"`
	ActorIssuer  string     `json:"actor_issuer,omitempty"`
	DPoPRequired bool       `json:"dpop_required"`
	DPoPJKT      string     `json:"dpop_jkt,omitempty"`
	// ServiceAccount is the Kubernetes service account the subject names.
	ServiceAccount *LineageServiceAccount `json:"service_account,omitempty"`
}

// LineageServiceAccount is the Kubernetes service account an agent runs
// under. Discovered says discovery registered the agent from it, seeing a
// labelled pod run under it (Workloads); otherwise a person bound the subject.
type LineageServiceAccount struct {
	Namespace  string `json:"namespace"`
	Name       string `json:"name"`
	Discovered bool   `json:"discovered"`
	Workloads  string `json:"workloads,omitempty"`
}

// LineageOwner is who answers for the agent, and how that came to be.
type LineageOwner struct {
	Name string `json:"name"`
	// Accountable is whether the owner can still act: an agent acts only
	// while they can.
	Accountable bool                 `json:"accountable"`
	CreatedAt   time.Time            `json:"created_at"`
	CreatedBy   string               `json:"created_by,omitempty"`
	FirstOwner  string               `json:"first_owner,omitempty"`
	Changes     []LineageOwnerChange `json:"changes"` // oldest first
}

// LineageOwnerChange is one change of owner, from the trail.
type LineageOwnerChange struct {
	At   time.Time `json:"at"`
	By   string    `json:"by"`
	From string    `json:"from"`
	To   string    `json:"to"`
}

// LineageOnBehalf is for whom the agent acts: the people its calls ran for in
// the period, and the delegations its authority came from or went to.
type LineageOnBehalf struct {
	People      []LineagePerson     `json:"people"`
	Delegations []LineageDelegation `json:"delegations"`
}

// LineagePerson is one person the agent's calls ran for: the `user:` of its
// rows as a token named them, and the PAMv2 accounts that are that person's
// (the same name, or bound to that subject), the ones four-eyes excludes.
type LineagePerson struct {
	User     string    `json:"user"`
	Accounts []string  `json:"accounts"`
	Calls    int       `json:"calls"`
	Last     time.Time `json:"last"`
}

// LineageDelegation is a delegation the agent's name is in: one live now, or
// one issued or ended in the period.
type LineageDelegation struct {
	ID         int64    `json:"id"`
	Role       string   `json:"role"` // gave, received, or passed_through
	Parent     string   `json:"parent"`
	Child      string   `json:"child"`
	ActorChain string   `json:"actor_chain"`
	Tools      []string `json:"tools"`
	RootOwner  string   `json:"root_owner,omitempty"`
	// User is the person behind the session the authority came from, and
	// Accounts the PAMv2 accounts that are theirs.
	User      string     `json:"user,omitempty"`
	Accounts  []string   `json:"accounts,omitempty"`
	IssuedAt  *time.Time `json:"issued_at,omitempty"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	// Status is live while its bearer is accepted; held while an agent of its
	// chain cannot act; revoked or expired, itself or a delegation above it;
	// or ended, when the record does not say how.
	Status  string     `json:"status"`
	EndedAt *time.Time `json:"ended_at,omitempty"`
	EndedBy string     `json:"ended_by,omitempty"`
}

// LineageTarget is one target the agent may reach, and why.
type LineageTarget struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
	// Via is what admits it: "grant", "safe" or "label"; SubjectType and
	// Subject whom that names (the agent, or the role agent), Safe the safe.
	Via         string `json:"via"`
	SubjectType string `json:"subject_type"`
	Subject     string `json:"subject"`
	Safe        string `json:"safe,omitempty"`
	// Served is false for a kind of target no agent tool opens.
	Served    bool       `json:"served"`
	StoppedAt *time.Time `json:"stopped_at,omitempty"` // a person stopped it for every agent
	// Grants are the live grants that name the agent here, with their
	// namespaces, expiry, issuer and last use.
	Grants      []store.TargetGrant `json:"grants"`
	Credentials []LineageCredential `json:"credentials"`
	Tools       []LineageTool       `json:"tools,omitempty"` // an upstream's pinned tools
	// Calls are the agent's calls here in the period that ran or failed, and
	// Handed those of agents it handed its authority to.
	Calls  int        `json:"calls"`
	Handed int        `json:"handed_on_calls,omitempty"`
	Last   *time.Time `json:"last,omitempty"`
}

// LineageCredential is a credential the agent's grants admit: never a secret.
type LineageCredential struct {
	ID              int64      `json:"id"`
	Account         string     `json:"account,omitempty"`
	Kind            string     `json:"kind"`
	SharedAccountID *int64     `json:"shared_account_id,omitempty"`
	ForUser         string     `json:"for_user,omitempty"` // a person's own login at an upstream
	CreatedAt       time.Time  `json:"created_at"`
	RotatedAt       *time.Time `json:"rotated_at,omitempty"`
	Use             string     `json:"use"` // used, unused or not_said
}

// LineageTool is a pinned tool of an upstream MCP server, by the name an
// agent calls it by.
type LineageTool struct {
	Name     string    `json:"name"`
	PinnedAt time.Time `json:"pinned_at"`
	PinnedBy string    `json:"pinned_by"`
}

// LineageIdleGrant is a grant that names the agent and admits it to nothing
// now.
type LineageIdleGrant struct {
	Target string            `json:"target"`
	Why    string            `json:"why"`
	Grant  store.TargetGrant `json:"grant"`
}

// LineageUnused is something the agent was admitted to and did not use in the
// period: a candidate for removal, which this read never removes.
type LineageUnused struct {
	What     string `json:"what"` // grant, reach (a role's grant, a safe, a label rule) or credential
	ID       int64  `json:"id,omitempty"`
	Target   string `json:"target"`
	Evidence string `json:"evidence"`
}

func (s *Server) lineageRoutes() {
	s.mux.Handle("GET /api/agents/{id}/lineage", s.authz(auth.CapReadAudit, s.getLineage))
	s.mux.Handle("GET /api/users/{id}/agents", s.authz(auth.CapReadAudit, s.getPersonAgents))
}

// getLineage is GET /api/agents/{id}/lineage.
func (s *Server) getLineage(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	since, until, err := s.activityPeriod(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	k, err := s.store.GetAgentKey(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "agent not found")
		return
	}
	l, err := s.readLineage(r.Context(), principalFrom(r.Context()), k, since, until)
	if errors.Is(err, errAuditUnavailable) {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; not shown")
		return
	}
	if err != nil {
		s.lineageError(w, "lineage of agent "+k.Name, err)
		return
	}
	writeJSON(w, http.StatusOK, l)
}

// readLineage is the lineage as a person reads it, by REST or from their
// assistant (pam___lineage): the trail says who read whose, or it is not
// shown.
func (s *Server) readLineage(ctx context.Context, p *auth.Principal, k *store.AgentKey, since, until time.Time) (*Lineage, error) {
	l, err := s.lineage(ctx, k, since, until)
	if err != nil {
		return nil, err
	}
	if err := s.mustAudit(ctx, p.Name, store.ActionAgentLineageRead,
		fmt.Sprintf("agent:%s id:%d since:%s until:%s", k.Name, k.ID, since.Format(time.RFC3339), until.Format(time.RFC3339))); err != nil {
		return nil, errAuditUnavailable
	}
	return l, nil
}

func (s *Server) lineageError(w http.ResponseWriter, what string, err error) {
	if errors.Is(err, errActivityTooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
		return
	}
	s.log.Error(what+" could not be read", "err", err)
	writeError(w, http.StatusInternalServerError, "store error")
}

// lineage reads the whole of it. A part that cannot be read fails the read:
// an answer that leaves something out without saying so is worse than none.
func (s *Server) lineage(ctx context.Context, k *store.AgentKey, since, until time.Time) (*Lineage, error) {
	now := time.Now().UTC()
	l := &Lineage{Since: since, Until: until, NotOnFile: []string{}}
	rows, err := s.periodRows(ctx, since, until)
	if err != nil {
		return nil, err
	}
	created, err := s.lineageOwner(ctx, l, k)
	if err != nil {
		return nil, err
	}
	if err := s.lineageAgent(ctx, l, k, created, now); err != nil {
		return nil, err
	}

	reach, err := s.reachOf(ctx, k.Name)
	if err != nil {
		return nil, err
	}
	l.Activity = s.activityOf(k, activity.Build(rows, since, until), reach)
	people, err := s.peopleIndex(ctx)
	if err != nil {
		return nil, err
	}
	l.OnBehalfOf.People = s.lineagePeople(k, &l.Activity.Agent, people)
	var cut bool
	if l.OnBehalfOf.Delegations, cut, err = s.lineageDelegations(ctx, since, until, now, people, func(chain []string) bool { return slices.Contains(chain, k.Name) }); err != nil {
		return nil, err
	}
	if cut {
		l.NotOnFile = append(l.NotOnFile, fmt.Sprintf("the period has more than %d delegations on record: the earliest are left out", lineageRows))
	}
	for i := range l.OnBehalfOf.Delegations {
		d := &l.OnBehalfOf.Delegations[i]
		switch k.Name {
		case d.Parent:
			d.Role = "gave"
		case d.Child:
			d.Role = "received"
		default:
			d.Role = "passed_through"
		}
	}
	if err := s.lineageReach(ctx, l, k, reach, usesOf(rows, k.Name, s.opts.ServerDoor != nil), now); err != nil {
		return nil, err
	}

	if l.Risk, err = s.riskReport(ctx, k.Name); err != nil {
		return nil, err
	}
	open, _, err := s.reviewFindings(ctx, now)
	if err != nil {
		return nil, err
	}
	l.Findings = findingsNaming(open, k.ID, reach.grants, k.Name)
	return l, nil
}

// lineageOwner fills who answers for the agent, and returns its agent.create
// row, or nil when the record holds none.
func (s *Server) lineageOwner(ctx context.Context, l *Lineage, k *store.AgentKey) (*store.AuditEvent, error) {
	l.Owner = LineageOwner{Name: k.Owner, CreatedAt: k.CreatedAt, Changes: []LineageOwnerChange{}}
	var err error
	if l.Owner.Accountable, err = s.resolver.Accountable(ctx, k.Owner); err != nil {
		return nil, err
	}
	made, err := s.agentRows(ctx, store.ActionAgentCreate, k)
	if err != nil {
		return nil, err
	}
	var created *store.AuditEvent
	if len(made) > 0 {
		created = &made[len(made)-1]
		l.Owner.CreatedBy, l.Owner.FirstOwner = created.Actor, broker.ParseFields(created.Detail)["owner"]
	} else {
		l.NotOnFile = append(l.NotOnFile, "who created the agent: no "+store.ActionAgentCreate+" row names it (made before this record, or its rows were cut by retention)")
	}
	changes, err := s.agentRows(ctx, store.ActionAgentOwnerChanged, k)
	if err != nil {
		return nil, err
	}
	for _, ev := range slices.Backward(changes) {
		f := broker.ParseFields(ev.Detail)
		l.Owner.Changes = append(l.Owner.Changes, LineageOwnerChange{At: ev.TS, By: ev.Actor, From: f["from"], To: f["to"]})
	}
	return created, nil
}

// agentRows is the trail's rows of one action about the agent, newest first.
// The id tells it from an agent deleted before it whose name it took.
func (s *Server) agentRows(ctx context.Context, action string, k *store.AgentKey) ([]store.AuditEvent, error) {
	id := strconv.FormatInt(k.ID, 10)
	rows, err := s.store.FindAudit(ctx, store.ChainQuery{Action: action, Contains: []string{"agent:" + k.Name, "id:" + id}, Limit: lineageRows})
	if err != nil {
		return nil, err
	}
	return slices.DeleteFunc(rows, func(ev store.AuditEvent) bool {
		f := broker.ParseFields(ev.Detail)
		return f["agent"] != k.Name || f["id"] != id
	}), nil
}

func (s *Server) lineageAgent(ctx context.Context, l *Lineage, k *store.AgentKey, created *store.AuditEvent, now time.Time) error {
	a := LineageAgent{ID: k.ID, Name: k.Name, Purpose: k.Purpose, Kind: k.Kind, Environment: k.Environment,
		Status: k.Status(now), Disabled: k.Disabled, RetiredAt: k.RetiredAt, ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt,
		SignIn: "key", DPoPRequired: k.DPoPRequired, DPoPJKT: k.DPoPJKT}
	if k.Bound() {
		a.SignIn, a.Issuer, a.Subject, a.ActorIssuer = "token", k.Issuer, k.Subject, k.ActorIssuer
	} else {
		rotated, err := s.agentRows(ctx, store.ActionAgentRotate, k)
		if err != nil {
			return err
		}
		a.KeySince = &k.CreatedAt
		if len(rotated) > 0 {
			a.KeySince = &rotated[0].TS
		}
	}
	if ns, name, ok := k8s.ParseServiceAccountSubject(k.Subject); ok && k.Bound() {
		a.ServiceAccount = &LineageServiceAccount{Namespace: ns, Name: name}
		if created != nil {
			if f := broker.ParseFields(created.Detail); f["via"] == "discovery" {
				a.ServiceAccount.Discovered, a.ServiceAccount.Workloads = true, f["workloads"]
			}
		}
	}
	l.Agent = a
	return nil
}

// lineagePeople is who the agent's calls ran for in the period, most calls
// first.
func (s *Server) lineagePeople(k *store.AgentKey, a *activity.Agent, people *peopleIndex) []LineagePerson {
	out := []LineagePerson{}
	for _, u := range a.Uses {
		if u.User == "" {
			continue
		}
		i := slices.IndexFunc(out, func(p LineagePerson) bool { return p.User == u.User })
		if i < 0 {
			out = append(out, LineagePerson{User: u.User, Accounts: people.accounts(s.userIssuerOf(k), u.User)})
			i = len(out) - 1
		}
		out[i].Calls += u.Calls
		if u.Last.After(out[i].Last) {
			out[i].Last = u.Last
		}
	}
	slices.SortFunc(out, func(a, b LineagePerson) int {
		return cmp.Or(cmp.Compare(b.Calls, a.Calls), cmp.Compare(a.User, b.User))
	})
	return out
}

// lineageDelegations is every delegation whose chain in() takes: the ones
// live now, and those issued or ended in the period, newest first. The
// table's rows are swept once they end; the trail keeps what they were.
func (s *Server) lineageDelegations(ctx context.Context, since, until, now time.Time, people *peopleIndex, in func(chain []string) bool) (out []LineageDelegation, cut bool, err error) {
	inPeriod := func(t *time.Time) bool { return t != nil && !t.Before(since) && t.Before(until) }
	byID := map[int64]*LineageDelegation{}
	rows, err := s.store.ListDelegations(ctx)
	if err != nil {
		return nil, false, err
	}
	for i := range rows {
		d := &rows[i]
		if !in(agentid.SplitChain(d.ActorChain)) {
			continue
		}
		v := &LineageDelegation{ID: d.ID, Parent: d.Parent, Child: d.Child, ActorChain: d.ActorChain, Tools: d.Tools, RootOwner: d.RootOwner,
			User: d.SessionUser, IssuedAt: &d.CreatedAt, ExpiresAt: &d.ExpiresAt, Status: d.Status(now)}
		if d.SessionUser != "" {
			v.Accounts = people.accounts(d.SessionUserIssuer, d.SessionUser)
		}
		// Live is what the verifier accepts: a delegation ends with any above
		// it, and is held while an agent of its chain cannot act.
		ended := d
		if v.Status == store.DelegationLive {
			if _, err := agentid.ResolveDelegation(ctx, s.store, d, now); err != nil {
				v.Status = delegationHeld
				for up := d.ParentDelegation; up != 0; {
					i := slices.IndexFunc(rows, func(r store.Delegation) bool { return r.ID == up })
					if i < 0 {
						break
					}
					if ended = &rows[i]; !ended.Live(now) {
						v.Status = ended.Status(now)
						break
					}
					up = ended.ParentDelegation
				}
			}
		}
		switch v.Status {
		case store.DelegationRevoked:
			v.EndedAt, v.EndedBy = ended.RevokedAt, ended.RevokedBy
		case store.DelegationExpired:
			v.EndedAt = &ended.ExpiresAt
		}
		byID[d.ID] = v
	}
	for _, action := range []string{store.ActionDelegationIssued, store.ActionDelegationRevoked, store.ActionDelegationExpired} {
		from := since
		if action == store.ActionDelegationIssued {
			from = since.Add(-lineageLead)
		}
		evs, err := s.store.FindAudit(ctx, store.ChainQuery{Action: action, Since: from, Before: until, Limit: lineageRows})
		if err != nil {
			return nil, false, err
		}
		cut = cut || len(evs) == lineageRows
		for i := range evs {
			ev := &evs[i]
			f := broker.ParseFields(ev.Detail)
			id, perr := strconv.ParseInt(f["id"], 10, 64)
			if perr != nil || !in(agentid.SplitChain(f["actor_chain"])) {
				continue
			}
			v := byID[id]
			if v == nil {
				v = &LineageDelegation{ID: id, Parent: f["parent"], Child: f["child"], ActorChain: f["actor_chain"], Tools: []string{}, Status: "ended"}
				byID[id] = v
			}
			if exp, perr := time.Parse(time.RFC3339, f["expires_at"]); perr == nil && v.ExpiresAt == nil {
				v.ExpiresAt = &exp
			}
			switch action {
			case store.ActionDelegationIssued:
				if v.IssuedAt == nil {
					v.IssuedAt, v.RootOwner, v.User = &ev.TS, f["root_owner"], f["user"]
					if f["tools"] != "" {
						v.Tools = strings.Split(f["tools"], ",")
					}
					if v.User != "" {
						v.Accounts = people.accounts("", v.User)
					}
				}
			case store.ActionDelegationRevoked:
				v.Status, v.EndedAt, v.EndedBy = store.DelegationRevoked, &ev.TS, ev.Actor
			case store.ActionDelegationExpired:
				if v.Status != store.DelegationRevoked {
					v.Status, v.EndedAt = store.DelegationExpired, v.ExpiresAt
				}
			}
		}
	}
	out = []LineageDelegation{}
	for _, v := range byID {
		if v.Status != store.DelegationLive && v.Status != delegationHeld && !inPeriod(v.IssuedAt) && !inPeriod(v.EndedAt) {
			continue
		}
		out = append(out, *v)
	}
	slices.SortFunc(out, func(a, b LineageDelegation) int { return cmp.Compare(b.ID, a.ID) })
	return out, cut, nil
}

// targetUse is what the period's rows say of an agent's calls on one target.
type targetUse struct {
	calls, handed int
	last          time.Time
	users         map[string]bool // the people its calls ran for
	// ran are the accounts its executed calls named with their username
	// argument, and tried those only failed calls did, which may have opened
	// nothing; ranUnnamed and triedUnnamed say a call named none.
	ran, tried               map[string]bool
	ranUnnamed, triedUnnamed bool
	// serverRan and serverFailed count the calls of a tool pam-server runs
	// itself, whose own rows, not the argument, say the account.
	serverRan, serverFailed int
	opened                  map[int64]bool // the credentials those rows name by id
}

// usesOf reads the period's rows for the agent's calls that ran or failed, by
// target: its own, and those of agents its authority was handed on to, whose
// chain goes through it (each needs its grant too). A call that was denied,
// withdrawn or stopped opened nothing; one let through whose outcome is not on
// record (it still runs, or a restart cut it) may have, and counts as one that
// failed. byServer says pam-server runs ssh_exec and winrm_exec.
func usesOf(rows []store.ChainEvent, agent string, byServer bool) map[string]*targetUse {
	out := map[string]*targetUse{}
	settled := map[string]bool{}
	for _, ev := range rows {
		switch ev.Action {
		case store.ActionToolCallExecuted, store.ActionToolCallFailed, store.ActionToolCallStopped, store.ActionToolCallDenied:
			settled[broker.ParseFields(ev.Detail)["call"]] = true
		}
	}
	for _, ev := range rows {
		if ev.Action != store.ActionToolCallExecuted && ev.Action != store.ActionToolCallFailed && ev.Action != store.ActionToolCallRequested {
			continue
		}
		f := broker.ParseFields(ev.Detail)
		if ev.Action == store.ActionToolCallRequested && settled[f["call"]] {
			continue
		}
		own := ev.Actor == agent
		if !own && !slices.Contains(agentid.SplitChain(f["actor_chain"]), agent) {
			continue
		}
		tool, args := f["tool"], broker.SummaryArgs(f["args"])
		target := args["target"]
		if up, _, ok := strings.Cut(tool, "__"); ok {
			target = up // an upstream's tool names its target itself
		}
		// Asking for a grant, or giving one back, is not a use of the target.
		if target == "" || tool == "request_access" || tool == "release_access" {
			continue
		}
		u := out[target]
		if u == nil {
			u = &targetUse{users: map[string]bool{}, ran: map[string]bool{}, tried: map[string]bool{}, opened: map[int64]bool{}}
			out[target] = u
		}
		if ev.TS.After(u.last) {
			u.last = ev.TS
		}
		if !own {
			u.handed++
			continue
		}
		u.calls++
		if f["user"] != "" {
			u.users[f["user"]] = true
		}
		ran, account := ev.Action == store.ActionToolCallExecuted, args["username"]
		switch {
		case tool == "list_credentials": // opens none
		case byServer && (tool == "ssh_exec" || tool == "winrm_exec"):
			if ran {
				u.serverRan++
			} else {
				u.serverFailed++
			}
		case account != "" && ran:
			u.ran[account] = true
		case account != "":
			u.tried[account] = true
		case ran:
			u.ranUnnamed = true
		default:
			u.triedUnnamed = true
		}
	}
	return out
}

// readServerUses adds what pam-server's own rows say of the calls it ran for
// the agent on a target: the account each ssh.exec names, the credential each
// credential.use does. A failed ssh_exec leaves neither.
func (s *Server) readServerUses(ctx context.Context, agent string, t *store.Target, u *targetUse, since, until time.Time) error {
	q := store.ChainQuery{Action: "ssh.exec", Actor: agent, Since: since, Before: until, Contains: []string{"target:" + t.Name + " "}, Limit: lineageRows}
	if t.Kind == store.TargetKindWinRM {
		q.Action = "credential.use"
	}
	rows, err := s.store.FindAudit(ctx, q)
	if err != nil {
		return err
	}
	named := 0
	for _, ev := range rows {
		f := broker.ParseFields(ev.Detail)
		if f["target"] != t.Name {
			continue
		}
		named++
		if id, perr := strconv.ParseInt(f["credential"], 10, 64); perr == nil {
			u.opened[id] = true
		} else {
			u.ran[f["user"]] = true
		}
	}
	u.ranUnnamed = u.ranUnnamed || named < u.serverRan
	u.triedUnnamed = u.triedUnnamed || t.Kind == store.TargetKindSSH && u.serverFailed > 0
	return nil
}

// accountOf is the account a call names a credential by: for one that makes
// an account or a token per call, the role or service account it is made for.
func accountOf(c *store.Credential) string {
	if c.Kind == store.CredEphemeralRole || c.Kind == store.CredK8sTokenRequest {
		return c.Template
	}
	return c.Username
}

// credentialUse is what the record says of the agent's use of a credential it
// is admitted to on a target of that kind, one of admitted. It says unused
// only when every call that could have opened it is accounted for otherwise.
func credentialUse(c *store.Credential, kind string, admitted []store.Credential, u *targetUse) string {
	if u == nil || u.calls == 0 || c.CreatedAt.After(u.last) {
		return UseUnused
	}
	if u.opened[c.ID] {
		return UseUsed
	}
	if kind == store.TargetKindMCP || kind == store.TargetKindHTTP {
		// A request carries every credential of the target, and of its logins
		// the one of the person it is made for.
		switch {
		case c.ForUser != "" && !u.users[c.ForUser]:
			return UseUnused
		case u.ranUnnamed:
			return UseUsed
		case u.triedUnnamed:
			return UseNotSaid
		}
		return UseUnused
	}
	account, same := accountOf(c), 0
	for i := range admitted {
		if accountOf(&admitted[i]) == account {
			same++
		}
	}
	switch {
	case u.ran[account] && same == 1, u.ranUnnamed && len(admitted) == 1:
		return UseUsed
	case u.ran[account], u.tried[account], u.ranUnnamed, u.triedUnnamed:
		return UseNotSaid
	}
	return UseUnused
}

// lineageReach fills what the agent may reach, the grants that admit it to
// nothing now, and what it was admitted to and did not use.
func (s *Server) lineageReach(ctx context.Context, l *Lineage, k *store.AgentKey, r *reach, uses map[string]*targetUse, now time.Time) error {
	l.Reach, l.Refused, l.Unused = []LineageTarget{}, []LineageIdleGrant{}, []LineageUnused{}
	pins, err := s.store.ListPins(ctx, 0)
	if err != nil {
		return err
	}
	renamed, err := s.maybeRenamed(ctx, l, k, r, uses)
	if err != nil {
		return err
	}
	reached := map[int64]bool{}
	for _, rc := range r.of[k.Name] {
		reached[rc.Target.ID] = true
		v := LineageTarget{ID: rc.Target.ID, Name: rc.Target.Name, Kind: rc.Target.Protocol, Via: rc.Via, SubjectType: rc.SubjectType,
			Subject: rc.Subject, Safe: rc.SafeName, Grants: []store.TargetGrant{}, Credentials: []LineageCredential{}}
		stamped := false // a grant's last use is stamped by handed-on calls too
		for _, g := range r.grants {
			if g.Agent != k.Name || g.TargetID != v.ID || !g.Live(now) {
				continue
			}
			v.Grants = append(v.Grants, g)
			stamped = stamped || g.LastUsedAt != nil && !g.LastUsedAt.Before(l.Since)
		}
		t := r.targets[v.ID]
		v.Served = t != nil
		u := uses[v.Name]
		if u != nil {
			v.Calls, v.Handed, v.Last = u.calls, u.handed, &u.last
		}
		if t != nil {
			v.Kind, v.StoppedAt = t.Kind, t.DisabledAt
			for _, p := range pins {
				if p.TargetID == v.ID {
					v.Tools = append(v.Tools, LineageTool{Name: t.Name + "__" + p.ToolName, PinnedAt: p.PinnedAt, PinnedBy: p.PinnedBy})
				}
			}
			creds, err := s.listableCredentials(ctx, k.Name, t)
			if err != nil {
				return err
			}
			if u != nil && u.serverRan+u.serverFailed > 0 {
				if err := s.readServerUses(ctx, k.Name, t, u, l.Since, l.Until); err != nil {
					return err
				}
			}
			for i := range creds {
				c := &creds[i]
				use := credentialUse(c, t.Kind, creds, u)
				if use == UseUnused && renamed[v.ID] {
					use = UseNotSaid
				}
				v.Credentials = append(v.Credentials, LineageCredential{ID: c.ID, Account: accountOf(c), Kind: c.Kind, SharedAccountID: c.SharedAccountID,
					ForUser: c.ForUser, CreatedAt: c.CreatedAt, RotatedAt: c.RotatedAt, Use: use})
			}
		}
		l.Reach = append(l.Reach, v)

		// Candidates for removal: a grant, or what else admits it, with no use;
		// and on a target it does use, the credentials it does not.
		period := func(made time.Time) string {
			from := l.Since // what was made inside the period could not be used before
			if made.After(from) {
				from = made
			}
			return "from " + from.Format(time.RFC3339) + " to " + l.Until.Format(time.RFC3339)
		}
		switch {
		case renamed[v.ID]: // its calls may be there under the name it had
		case v.Calls+v.Handed > 0:
			for _, c := range v.Credentials {
				if c.Use == UseUnused && c.ForUser == "" {
					l.Unused = append(l.Unused, LineageUnused{What: "credential", ID: c.ID, Target: v.Name,
						Evidence: "no call of the agent's own opened it " + period(c.CreatedAt)})
				}
			}
		case stamped: // used after the period, or by a call no longer on record
		default:
			evidence := func(made time.Time) string {
				if !v.Served {
					return "no agent tool opens a target of kind " + v.Kind
				}
				return "no call reached the target " + period(made)
			}
			for _, g := range v.Grants {
				l.Unused = append(l.Unused, LineageUnused{What: "grant", ID: g.ID, Target: v.Name, Evidence: evidence(g.CreatedAt)})
			}
			if len(v.Grants) == 0 {
				l.Unused = append(l.Unused, LineageUnused{What: "reach", Target: v.Name, Evidence: evidence(l.Since) + "; " + v.because()})
			}
		}
	}
	for _, g := range r.grants {
		if g.Agent != k.Name || reached[g.TargetID] && g.Live(now) {
			continue
		}
		v := LineageIdleGrant{Target: strconv.FormatInt(g.TargetID, 10), Grant: g, Why: "refused now: a deny rule, a time frame, or permissions that do not include use"}
		if t := r.targets[g.TargetID]; t != nil {
			v.Target = t.Name
		}
		switch {
		case !g.Live(now):
			v.Why = "expired"
		case k.RetiredAt != nil:
			v.Why = "the agent is retired"
		}
		l.Refused = append(l.Refused, v)
	}
	return nil
}

// maybeRenamed is the targets the agent may reach that may have had another
// name when it called them. The record names a target by the name it had, and
// says of a change only the name it was given: a target changed since the
// period began may be the one behind a name the agent called and none has now.
// Nothing of such a target is said to be unused, and the lineage says why.
func (s *Server) maybeRenamed(ctx context.Context, l *Lineage, k *store.AgentKey, r *reach, uses map[string]*targetUse) (map[int64]bool, error) {
	named := map[string]bool{}
	for _, t := range r.targets {
		named[t.Name] = true
	}
	for _, rc := range r.of[k.Name] {
		named[rc.Target.Name] = true
	}
	var gone []string
	for name := range uses {
		if !named[name] {
			gone = append(gone, name)
		}
	}
	if len(gone) == 0 {
		return nil, nil
	}
	// Up to now, not to the period's end: the names compared are today's.
	rows, err := s.store.FindAudit(ctx, store.ChainQuery{Action: "target.update", Since: l.Since, Limit: lineageRows})
	if err != nil {
		return nil, err
	}
	changed := map[string]bool{}
	for _, ev := range rows {
		changed[broker.ParseFields(ev.Detail)["target"]] = true
	}
	out, now := map[int64]bool{}, []string{}
	for _, rc := range r.of[k.Name] {
		if changed[strconv.FormatInt(rc.Target.ID, 10)] || len(rows) == lineageRows {
			out[rc.Target.ID] = true
			now = append(now, rc.Target.Name)
		}
	}
	if len(now) > 0 {
		slices.Sort(gone)
		slices.Sort(now)
		l.NotOnFile = append(l.NotOnFile, fmt.Sprintf("what it left unused on %s: changed since the period began, and its calls name %s, which no target is called now",
			strings.Join(now, ", "), strings.Join(gone, ", ")))
	}
	return out, nil
}

// because says what admits the agent to the target.
func (t *LineageTarget) because() string {
	whom := "the agent"
	if t.SubjectType == "role" {
		whom = "the role " + t.Subject
	}
	switch t.Via {
	case auth.ReachViaSafe:
		return "admitted by safe " + t.Safe + ", for " + whom
	case auth.ReachViaLabel:
		return "admitted by a label rule, for " + whom
	}
	return "admitted by a grant to " + whom
}

// findingsNaming is the open review findings about the agent: those of the
// agent itself, and of the grants that name it.
func findingsNaming(open []review.Finding, agent int64, grants []store.TargetGrant, name string) []review.Finding {
	out := []review.Finding{}
	for _, f := range open {
		switch f.Kind {
		case review.KindAgentIdle, review.KindAgentOrphaned, review.KindKeyNoExpiry, review.KindToolUnused:
			if f.ID == agent {
				out = append(out, f)
			}
		case review.KindGrantUnused, review.KindGrantStanding:
			if slices.ContainsFunc(grants, func(g store.TargetGrant) bool { return g.ID == f.ID && g.Agent == name }) {
				out = append(out, f)
			}
		}
	}
	return out
}

// --- people -------------------------------------------------------------------

// peopleIndex answers whose a session's user is.
type peopleIndex struct {
	users    []store.User
	subjects []store.UserSubject
}

func (s *Server) peopleIndex(ctx context.Context) (*peopleIndex, error) {
	users, err := s.store.ListUsers(ctx)
	if err != nil {
		return nil, err
	}
	subjects, err := s.store.ListUserSubjects(ctx)
	if err != nil {
		return nil, err
	}
	return &peopleIndex{users: users, subjects: subjects}, nil
}

// accounts are the PAMv2 accounts of the person a token named sub: the one of
// that name, and the one bound to that subject at issuer, as four-eyes reads
// them. With issuer unknown (a row does not say it), or nobody bound there,
// everyone bound to that subject anywhere is answered.
func (p *peopleIndex) accounts(issuer, sub string) []string {
	out := []string{}
	for _, u := range p.users {
		if strings.EqualFold(u.Username, sub) {
			out = append(out, u.Username)
			continue
		}
		at, anywhere := false, false
		for _, b := range p.subjects {
			if b.UserID == u.ID && b.Subject == sub {
				anywhere = true
				at = at || b.Issuer == issuer
			}
		}
		if at || anywhere && !p.bound(issuer, sub) {
			out = append(out, u.Username)
		}
	}
	return out
}

// bound reports whether somebody is bound to sub at issuer.
func (p *peopleIndex) bound(issuer, sub string) bool {
	return issuer != "" && slices.ContainsFunc(p.subjects, func(b store.UserSubject) bool { return b.Issuer == issuer && b.Subject == sub })
}

// PersonAgents is the agents a person has to do with: those they answer for,
// and those that acted for them.
type PersonAgents struct {
	Since       time.Time `json:"since"`
	Until       time.Time `json:"until"`
	UserID      int64     `json:"user_id"`
	Username    string    `json:"username"`
	Accountable bool      `json:"accountable"`
	// AnswersFor are the agents they own, retired ones included.
	AnswersFor []PersonAgent `json:"answers_for"`
	// DelegatedTo are the agents whose calls ran for them in the period, or
	// that hold, or held in it, a delegation from a session of theirs.
	DelegatedTo []PersonDelegate `json:"delegated_to"`
	NotOnFile   []string         `json:"not_on_record"`
}

// PersonAgent is an agent a person answers for.
type PersonAgent struct {
	ID         int64      `json:"id"`
	Name       string     `json:"name"`
	Status     string     `json:"status"`
	Purpose    string     `json:"purpose,omitempty"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
	Calls      int        `json:"calls"` // in the period, for anyone
}

// PersonDelegate is an agent that acted for a person.
type PersonDelegate struct {
	ID          int64               `json:"id,omitempty"` // 0 when the agent is gone
	Name        string              `json:"name"`
	Status      string              `json:"status,omitempty"`
	Owner       string              `json:"owner,omitempty"`
	Calls       int                 `json:"calls"` // for this person, in the period
	Last        *time.Time          `json:"last,omitempty"`
	Delegations []LineageDelegation `json:"delegations"`
}

// getPersonAgents is GET /api/users/{id}/agents.
func (s *Server) getPersonAgents(w http.ResponseWriter, r *http.Request) {
	id, err := pathID(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	since, until, err := s.activityPeriod(r)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	u, err := s.userByID(r.Context(), id)
	if err != nil {
		writeError(w, storeStatus(err), "user not found")
		return
	}
	v, err := s.personAgents(r.Context(), u, since, until)
	if err != nil {
		s.lineageError(w, "the agents of "+u.Username, err)
		return
	}
	if err := s.mustAudit(r.Context(), principalFrom(r.Context()).Name, store.ActionAgentLineageRead,
		fmt.Sprintf("person:%s id:%d since:%s until:%s", broker.Field(u.Username, 64), u.ID, since.Format(time.RFC3339), until.Format(time.RFC3339))); err != nil {
		writeError(w, http.StatusServiceUnavailable, "audit unavailable; not shown")
		return
	}
	writeJSON(w, http.StatusOK, v)
}

func (s *Server) personAgents(ctx context.Context, u *store.User, since, until time.Time) (*PersonAgents, error) {
	now := time.Now().UTC()
	v := &PersonAgents{Since: since, Until: until, UserID: u.ID, Username: u.Username, AnswersFor: []PersonAgent{}, DelegatedTo: []PersonDelegate{}, NotOnFile: []string{}}
	var err error
	if v.Accountable, err = s.resolver.Accountable(ctx, u.Username); err != nil {
		return nil, err
	}
	m, err := s.activityMap(ctx, since, until)
	if err != nil {
		return nil, err
	}
	did := map[string]*activity.Agent{}
	for i := range m.Agents {
		did[m.Agents[i].Agent] = &m.Agents[i]
	}
	keys, err := s.store.ListAgentKeys(ctx)
	if err != nil {
		return nil, err
	}
	byName := map[string]*store.AgentKey{}
	for i := range keys {
		k := &keys[i]
		byName[k.Name] = k
		if !strings.EqualFold(k.Owner, u.Username) {
			continue
		}
		a := PersonAgent{ID: k.ID, Name: k.Name, Status: k.Status(now), Purpose: k.Purpose, ExpiresAt: k.ExpiresAt, LastUsedAt: k.LastUsedAt}
		if d := did[k.Name]; d != nil {
			a.Calls = d.Calls
		}
		v.AnswersFor = append(v.AnswersFor, a)
	}
	people, err := s.peopleIndex(ctx)
	if err != nil {
		return nil, err
	}
	to := map[string]*PersonDelegate{}
	delegate := func(name string) *PersonDelegate {
		d := to[name]
		if d == nil {
			d = &PersonDelegate{Name: name, Delegations: []LineageDelegation{}}
			if k := byName[name]; k != nil {
				d.ID, d.Status, d.Owner = k.ID, k.Status(now), k.Owner
			}
			to[name] = d
		}
		return d
	}
	for name, a := range did {
		issuer := ""
		if k := byName[name]; k != nil {
			issuer = s.userIssuerOf(k)
		}
		for _, use := range a.Uses {
			if use.User == "" || !slices.Contains(people.accounts(issuer, use.User), u.Username) {
				continue
			}
			d := delegate(name)
			d.Calls += use.Calls
			if d.Last == nil || use.Last.After(*d.Last) {
				d.Last = &use.Last
			}
		}
	}
	all, cut, err := s.lineageDelegations(ctx, since, until, now, people, func([]string) bool { return true })
	if err != nil {
		return nil, err
	}
	if cut {
		v.NotOnFile = append(v.NotOnFile, fmt.Sprintf("the period has more than %d delegations on record: the earliest are left out", lineageRows))
	}
	for _, d := range all {
		if slices.Contains(d.Accounts, u.Username) {
			d.Role = "received"
			c := delegate(d.Child)
			c.Delegations = append(c.Delegations, d)
		}
	}
	for _, d := range to {
		v.DelegatedTo = append(v.DelegatedTo, *d)
	}
	slices.SortFunc(v.DelegatedTo, func(a, b PersonDelegate) int { return cmp.Compare(a.Name, b.Name) })
	slices.SortFunc(v.AnswersFor, func(a, b PersonAgent) int { return cmp.Compare(a.Name, b.Name) })
	return v, nil
}
