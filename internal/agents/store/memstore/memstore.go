// Package memstore is an in-memory store.Store for tests and the "memory" demo
// mode. Nothing survives a restart; production runs on pgstore (Phase 7).
package memstore

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Memstore implements store.Store behind one mutex.
type Memstore struct {
	mu     sync.Mutex
	nextID int64
	// elsewhere is set when the inventory is another store's (PAMv2's Phase
	// 5, inventory.Over): its targets and credentials are not in these maps.
	elsewhere    bool
	targets      map[int64]store.Target
	creds        map[int64]store.Credential
	agentKeys    map[int64]store.AgentKey
	grants       map[int64]store.TargetGrant
	users        map[int64]store.User
	audit        []store.AuditEvent
	chain        []store.ChainEvent
	tokens       map[string]store.ResumeToken
	pins         map[int64][]store.UpstreamPin
	pinsGen      int64 // bumped on every pin mutation so PinsVersion moves even within one nanosecond
	parked       map[string]store.ParkedCall
	outcomes     map[string]outcomeRow
	callArgs     map[string]json.RawMessage
	keyMaterial  map[string]string
	settings     map[string]string
	certs        map[string]store.Certification     // Phase 25, keyed kind:id
	delegations  map[int64]store.Delegation         // Phase 31
	results      map[string]store.CallResult        // Phase 32, keyed by call id
	links        map[string]store.ApprovalLink      // Phase 38, keyed by jti
	backchannel  map[int64]store.BackchannelRequest // Phase 67
	logins       map[string]store.OAuthLogin        // Phase 48, keyed by state hash
	subjects     map[int64]store.UserSubject        // Phase 50
	signins      map[string]store.SignInState       // Phase 52, keyed by state hash
	modernRuns   map[string]modernRun               // Phase 55, keyed by run key
	stoppedRuns  map[string]store.StoppedRun        // Phase 57
	budgets      map[budgetKey]int                  // Phase 64
	taints       map[string]store.RunTaint          // Phase 64
	proofs       map[proofKey]time.Time             // Phase 65
	signals      map[signalKey]store.SubjectSignal
	spentSETs    map[signalKey]time.Time
	plans        map[string]store.Plan       // Phase 58, by the request_plan call
	usage        map[usageKey]*store.Usage   // Phase 59, made on first use
	pendingDrops map[int64]store.PendingDrop // Phase 60, made on first use
}

// New returns an empty store.
func New() *Memstore {
	return &Memstore{
		targets:     map[int64]store.Target{},
		creds:       map[int64]store.Credential{},
		agentKeys:   map[int64]store.AgentKey{},
		grants:      map[int64]store.TargetGrant{},
		users:       map[int64]store.User{},
		keyMaterial: map[string]string{},
		settings:    map[string]string{},
		certs:       map[string]store.Certification{},
		delegations: map[int64]store.Delegation{},
		tokens:      map[string]store.ResumeToken{},
		pins:        map[int64][]store.UpstreamPin{},
		parked:      map[string]store.ParkedCall{},
		outcomes:    map[string]outcomeRow{},
		callArgs:    map[string]json.RawMessage{},
		results:     map[string]store.CallResult{},
		links:       map[string]store.ApprovalLink{},
		backchannel: map[int64]store.BackchannelRequest{},
		logins:      map[string]store.OAuthLogin{},
		subjects:    map[int64]store.UserSubject{},
		signins:     map[string]store.SignInState{},
		modernRuns:  map[string]modernRun{},
		stoppedRuns: map[string]store.StoppedRun{},
		budgets:     map[budgetKey]int{},
		taints:      map[string]store.RunTaint{},
		proofs:      map[proofKey]time.Time{},
		signals:     map[signalKey]store.SubjectSignal{},
		spentSETs:   map[signalKey]time.Time{},
		plans:       map[string]store.Plan{},
	}
}

func (m *Memstore) id() int64 {
	m.nextID++
	return m.nextID
}

// Close implements store.Store.
func (m *Memstore) Close() error { return nil }

// InventoryElsewhere stops this store looking for targets and credentials in
// its own maps: they are another store's (PAMv2's Phase 5, inventory.Over).
// DeleteTarget and DeleteCredential then delete only what this store keeps of
// them (upstream pins, pending OAuth logins), for the other store's row.
func (m *Memstore) InventoryElsewhere() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.elsewhere = true
}

// Ping implements store.Store.
func (m *Memstore) Ping(context.Context) error { return nil }

// --- targets ---

func (m *Memstore) CreateTarget(_ context.Context, t *store.Target) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.targets {
		if strings.EqualFold(e.Name, t.Name) {
			return store.ErrConflict
		}
	}
	t.ID, t.CreatedAt = m.id(), time.Now().UTC()
	m.targets[t.ID] = cloneTarget(*t)
	return nil
}

// cloneTarget copies the allow list, so a caller editing a target it was
// handed can never edit the stored row (Phase 33).
func cloneTarget(t store.Target) store.Target {
	if len(t.Allow) == 0 {
		t.Allow = nil
	} else {
		t.Allow = append([]string(nil), t.Allow...)
	}
	if t.DisabledAt != nil {
		at := *t.DisabledAt
		t.DisabledAt = &at
	}
	return t
}

// DisableTarget and EnableTarget are conditional on the state they leave
// (Phase 46), as the pgstore UPDATEs are.
func (m *Memstore) DisableTarget(_ context.Context, id int64, at time.Time, by, reason string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[id]
	if !ok {
		return store.ErrNotFound
	}
	if t.DisabledAt != nil {
		return store.ErrConflict
	}
	at = at.UTC()
	t.DisabledAt, t.DisabledBy, t.DisabledReason = &at, by, reason
	m.targets[id] = t
	return nil
}

func (m *Memstore) EnableTarget(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[id]
	if !ok {
		return store.ErrNotFound
	}
	if t.DisabledAt == nil {
		return store.ErrConflict
	}
	t.DisabledAt, t.DisabledBy, t.DisabledReason = nil, "", ""
	m.targets[id] = t
	return nil
}

func (m *Memstore) GetTarget(_ context.Context, id int64) (*store.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.targets[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	t = cloneTarget(t)
	return &t, nil
}

func (m *Memstore) GetTargetByName(_ context.Context, name string) (*store.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, t := range m.targets {
		if t.Name == name {
			t = cloneTarget(t)
			return &t, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) ListTargets(_ context.Context) ([]store.Target, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := sortedByID(m.targets, func(t store.Target) int64 { return t.ID })
	for i := range out {
		out[i] = cloneTarget(out[i])
	}
	return out, nil
}

func (m *Memstore) DeleteTarget(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[id]; !ok && !m.elsewhere {
		return store.ErrNotFound
	}
	delete(m.targets, id)
	if len(m.pins[id]) > 0 {
		m.pinsGen++
	}
	delete(m.pins, id)
	for cid, c := range m.creds {
		if c.TargetID == id {
			delete(m.creds, cid)
			m.dropLoginsOf(cid)
		}
	}
	for gid, g := range m.grants {
		if g.TargetID == id {
			delete(m.grants, gid)
		}
	}
	return nil
}

// --- credentials ---

func (m *Memstore) ReserveCredentialID(_ context.Context) (int64, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.id(), nil
}

func (m *Memstore) CreateCredential(_ context.Context, c *store.Credential) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[c.TargetID]; !ok {
		return store.ErrNotFound
	}
	// One oauth_login per target and user (Phase 48), a user being an
	// (issuer, subject) (gap G61): the unique index credentials_oauth_login in
	// pgstore.
	if c.Kind == store.CredOAuthLogin {
		for _, e := range m.creds {
			if e.Kind == store.CredOAuthLogin && e.TargetID == c.TargetID && e.ForUser == c.ForUser && e.ForUserIssuer == c.ForUserIssuer {
				return store.ErrConflict
			}
		}
	}
	if c.ID == 0 {
		c.ID = m.id()
	} else if _, taken := m.creds[c.ID]; taken {
		return store.ErrConflict
	}
	c.CreatedAt = time.Now().UTC()
	m.creds[c.ID] = cloneCred(*c)
	return nil
}

func (m *Memstore) SetCredentialSecret(_ context.Context, id int64, secretEnc string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return store.ErrNotFound
	}
	c.SecretEnc = secretEnc
	m.creds[id] = c
	return nil
}

func (m *Memstore) GetCredential(_ context.Context, id int64) (*store.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	c = cloneCred(c)
	return &c, nil
}

func (m *Memstore) ListCredentials(_ context.Context, targetID int64) ([]store.Credential, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := sortedByID(m.creds, func(c store.Credential) int64 { return c.ID })
	for i := range all {
		all[i] = cloneCred(all[i])
	}
	if targetID <= 0 {
		return all, nil
	}
	out := all[:0]
	for _, c := range all {
		if c.TargetID == targetID {
			out = append(out, c)
		}
	}
	return out, nil
}

func (m *Memstore) DeleteCredential(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.creds[id]; !ok && !m.elsewhere {
		return store.ErrNotFound
	}
	delete(m.creds, id)
	m.dropLoginsOf(id)
	return nil
}

// --- agent keys ---

func (m *Memstore) CreateAgentKey(_ context.Context, k *store.AgentKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.agentKeys {
		if strings.EqualFold(e.Name, k.Name) {
			return store.ErrConflict
		}
		if k.Issuer != "" && e.RetiredAt == nil && e.Issuer == k.Issuer && e.ActorIssuer == k.ActorIssuer && e.Subject == k.Subject {
			return store.ErrConflict
		}
	}
	k.ID, k.CreatedAt = m.id(), time.Now().UTC()
	if k.Issuer != "" {
		k.TokenHash = store.BoundTokenHash(k.ID)
	}
	m.agentKeys[k.ID] = cloneKey(*k)
	return nil
}

func (m *Memstore) GetAgentKey(_ context.Context, id int64) (*store.AgentKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	k = cloneKey(k)
	return &k, nil
}

func (m *Memstore) GetAgentKeyByName(_ context.Context, name string) (*store.AgentKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.agentKeys {
		if k.Name == name {
			k = cloneKey(k)
			return &k, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) GetAgentKeyByTokenHash(_ context.Context, hash string) (*store.AgentKey, error) {
	if hash == "" {
		return nil, store.ErrNotFound
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, k := range m.agentKeys {
		if k.TokenHash == hash {
			k = cloneKey(k)
			return &k, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) ListAgentKeys(_ context.Context) ([]store.AgentKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := sortedByID(m.agentKeys, func(k store.AgentKey) int64 { return k.ID })
	for i := range out {
		out[i] = cloneKey(out[i])
	}
	return out, nil
}

func (m *Memstore) SetAgentKeyDisabled(_ context.Context, id int64, disabled bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	k.Disabled = disabled
	m.agentKeys[id] = k
	return nil
}

func (m *Memstore) TouchAgentKey(_ context.Context, id int64, at time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	at = at.UTC()
	k.LastUsedAt = &at
	m.agentKeys[id] = k
	return nil
}

func (m *Memstore) DeleteAgentKey(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	delete(m.agentKeys, id)
	for gid, g := range m.grants {
		if g.Agent == k.Name {
			delete(m.grants, gid)
		}
	}
	return nil
}

// cloneKey copies the time pointers so a caller cannot mutate stored rows.
func cloneKey(k store.AgentKey) store.AgentKey {
	if k.ExpiresAt != nil {
		t := *k.ExpiresAt
		k.ExpiresAt = &t
	}
	if k.LastUsedAt != nil {
		t := *k.LastUsedAt
		k.LastUsedAt = &t
	}
	if k.RetiredAt != nil {
		t := *k.RetiredAt
		k.RetiredAt = &t
	}
	return k
}

// --- grants ---

func (m *Memstore) CreateGrant(_ context.Context, g *store.TargetGrant) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[g.TargetID]; !ok {
		return store.ErrNotFound
	}
	for _, e := range m.grants {
		if e.TargetID == g.TargetID && e.Agent == g.Agent {
			return store.ErrConflict
		}
	}
	g.ID, g.CreatedAt = m.id(), time.Now().UTC()
	m.grants[g.ID] = cloneGrant(*g)
	return nil
}

func (m *Memstore) ListGrants(_ context.Context, targetID int64) ([]store.TargetGrant, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	all := sortedByID(m.grants, func(g store.TargetGrant) int64 { return g.ID })
	for i := range all {
		all[i] = cloneGrant(all[i])
	}
	if targetID <= 0 {
		return all, nil
	}
	out := all[:0]
	for _, g := range all {
		if g.TargetID == targetID {
			out = append(out, g)
		}
	}
	return out, nil
}

func (m *Memstore) DeleteGrant(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.grants[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.grants, id)
	return nil
}

// --- users ---

func (m *Memstore) CreateUser(_ context.Context, u *store.User) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, e := range m.users {
		if strings.EqualFold(e.Username, u.Username) {
			return store.ErrConflict
		}
	}
	u.ID, u.CreatedAt = m.id(), time.Now().UTC()
	m.users[u.ID] = cloneUser(*u)
	return nil
}

// UpdateUserGroups changes a row's groups under the store's lock (PAMv2's
// Phase 23). This store holds no sign-in sessions and no sign-in groups, so
// the row is all there is to change.
func (m *Memstore) UpdateUserGroups(_ context.Context, id int64, change func([]string) []string) (before, after []string, err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return nil, nil, store.ErrNotFound
	}
	before = append([]string(nil), u.Groups...)
	after = append([]string(nil), change(append([]string(nil), u.Groups...))...)
	u.Groups = append([]string(nil), after...)
	m.users[id] = u
	return before, after, nil
}

func (m *Memstore) GetUserByName(_ context.Context, username string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if strings.EqualFold(u.Username, username) {
			u = cloneUser(u)
			return &u, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) GetUserByTokenHash(_ context.Context, hash string) (*store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, u := range m.users {
		if u.TokenHash == hash {
			u = cloneUser(u)
			return &u, nil
		}
	}
	return nil, store.ErrNotFound
}

func (m *Memstore) ListUsers(_ context.Context) ([]store.User, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := sortedByID(m.users, func(u store.User) int64 { return u.ID })
	for i := range out {
		out[i] = cloneUser(out[i])
	}
	return out, nil
}

func (m *Memstore) DeleteUser(_ context.Context, id int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.users[id]; !ok {
		return store.ErrNotFound
	}
	delete(m.users, id)
	// A user's bindings go with them (Phase 50), as the table's cascade does,
	// and so do the sign-ins they started (Phase 52).
	for bid, b := range m.subjects {
		if b.UserID == id {
			delete(m.subjects, bid)
		}
	}
	for h, s := range m.signins {
		if s.UserID == id {
			delete(m.signins, h)
		}
	}
	return nil
}

func cloneUser(u store.User) store.User {
	if u.Groups != nil {
		u.Groups = append([]string(nil), u.Groups...)
	}
	if u.TokenExpiresAt != nil {
		t := *u.TokenExpiresAt
		u.TokenExpiresAt = &t
	}
	return u
}

// EndSessions ends none: the in-memory store keeps no sign-in sessions.
func (m *Memstore) EndSessions(context.Context, string) (int, error) { return 0, nil }

// --- audit ---

func (m *Memstore) AppendAudit(_ context.Context, ev *store.AuditEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ev.ID, ev.TS = m.id(), time.Now().UTC()
	m.audit = append(m.audit, *ev)
	return nil
}

func (m *Memstore) ListAudit(_ context.Context, limit int) ([]store.AuditEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	limit = store.ClampAuditLimit(limit)
	n := len(m.audit)
	if limit > n {
		limit = n
	}
	out := make([]store.AuditEvent, 0, limit)
	for i := n - 1; i >= n-limit; i-- {
		out = append(out, m.audit[i])
	}
	return out, nil
}

// FindAudit returns the primary rows q finds, newest first (PAMv2's Phase 36).
func (m *Memstore) FindAudit(_ context.Context, q store.ChainQuery) ([]store.AuditEvent, error) {
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	out := []store.AuditEvent{}
	if q.SessionID != "" {
		return out, nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
rows:
	for i := len(m.audit) - 1; i >= 0 && len(out) < limit; i-- {
		ev := m.audit[i]
		switch {
		case ev.Action != q.Action, q.Actor != "" && ev.Actor != q.Actor,
			ev.TS.Before(q.Since), !q.Before.IsZero() && !ev.TS.Before(q.Before):
			continue
		}
		for _, part := range q.Contains {
			if !strings.Contains(ev.Detail, part) {
				continue rows
			}
		}
		out = append(out, ev)
	}
	return out, nil
}

// --- key material ---

func (m *Memstore) GetKeyMaterial(_ context.Context, name string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	v, ok := m.keyMaterial[name]
	if !ok {
		return "", store.ErrNotFound
	}
	return v, nil
}

func (m *Memstore) PutKeyMaterial(_ context.Context, name, value string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.keyMaterial[name]; ok {
		return store.ErrConflict
	}
	m.keyMaterial[name] = value
	return nil
}

// sortedByID returns a map's values ordered by id ascending.
func sortedByID[T any](mp map[int64]T, id func(T) int64) []T {
	out := make([]T, 0, len(mp))
	for _, v := range mp {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return id(out[i]) < id(out[j]) })
	return out
}

// --- chain ---

func (m *Memstore) AppendChainLinked(_ context.Context, link func(head *store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var head *store.ChainEvent
	if n := len(m.chain); n > 0 {
		h := m.chain[n-1]
		head = &h
	}
	ev := link(head)
	ev.ID, ev.TS = m.id(), time.Now().UTC()
	m.chain = append(m.chain, ev)
	return ev, nil
}

func (m *Memstore) ListChain(_ context.Context, limit int) ([]store.ChainEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.chain)
	if limit > 0 && limit < n {
		n = limit
	}
	out := make([]store.ChainEvent, n)
	copy(out, m.chain[:n])
	return out, nil
}

func (m *Memstore) GetChainHead(_ context.Context) (*store.ChainEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.chain) == 0 {
		return nil, nil
	}
	h := m.chain[len(m.chain)-1]
	return &h, nil
}

// --- resume tokens ---

func (m *Memstore) CreateResumeToken(_ context.Context, t *store.ResumeToken) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tokens[t.JTI]; ok {
		return store.ErrConflict
	}
	m.tokens[t.JTI] = *t
	return nil
}

// liveToken is the one definition of a spendable token: known, this subject's,
// unexpired. Unknown, foreign and expired are indistinguishable (no oracle).
func (m *Memstore) liveToken(jti, subject string, now time.Time) (store.ResumeToken, error) {
	t, ok := m.tokens[jti]
	if !ok || t.Subject != subject || !now.Before(t.ExpiresAt) {
		return store.ResumeToken{}, store.ErrNotFound
	}
	return t, nil
}

func (m *Memstore) PeekResumeToken(_ context.Context, jti, subject string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, err := m.liveToken(jti, subject, now)
	if err != nil {
		return "", err
	}
	if t.UsedAt != nil {
		return "", store.ErrTokenSpent
	}
	return t.CallID, nil
}

func (m *Memstore) ConsumeResumeToken(_ context.Context, jti, subject string, now time.Time) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, err := m.liveToken(jti, subject, now)
	if err != nil {
		return "", err
	}
	if t.UsedAt != nil {
		return "", store.ErrTokenSpent
	}
	used := now.UTC()
	t.UsedAt = &used
	m.tokens[jti] = t
	return t.CallID, nil
}

// --- upstream pins ---

func (m *Memstore) ReplacePins(_ context.Context, targetID int64, pins []store.UpstreamPin) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.targets[targetID]; !ok && !m.elsewhere {
		return store.ErrNotFound
	}
	cp := make([]store.UpstreamPin, len(pins))
	copy(cp, pins)
	sort.Slice(cp, func(i, j int) bool { return cp[i].ToolName < cp[j].ToolName })
	m.pins[targetID] = cp
	m.pinsGen++
	return nil
}

func (m *Memstore) ListPins(_ context.Context, targetID int64) ([]store.UpstreamPin, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.UpstreamPin{}
	if targetID > 0 {
		out = append(out, m.pins[targetID]...)
	} else {
		for _, ps := range m.pins {
			out = append(out, ps...)
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].TargetID != out[j].TargetID {
				return out[i].TargetID < out[j].TargetID
			}
			return out[i].ToolName < out[j].ToolName
		})
	}
	return out, nil
}

func (m *Memstore) CountChainActions(_ context.Context, actor string, actions []string, since time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	want := map[string]bool{}
	for _, a := range actions {
		want[a] = true
	}
	n := 0
	for _, ev := range m.chain {
		if ev.Actor == actor && want[ev.Action] && !ev.TS.Before(since) {
			n++
		}
	}
	return n, nil
}

// --- parked calls ---

func cloneParked(p store.ParkedCall) store.ParkedCall {
	p.Args = append(json.RawMessage(nil), p.Args...)
	p.Approvers = append([]string(nil), p.Approvers...)
	if p.Owners != nil {
		p.Owners = append([]string(nil), p.Owners...)
	}
	return p
}

func (m *Memstore) CreateParkedCall(_ context.Context, p *store.ParkedCall) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.parked[p.CallID]; ok {
		return store.ErrConflict
	}
	m.parked[p.CallID] = cloneParked(*p)
	return nil
}

func (m *Memstore) GetParkedCall(_ context.Context, callID string) (*store.ParkedCall, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	p, ok := m.parked[callID]
	if !ok {
		return nil, store.ErrNotFound
	}
	p = cloneParked(p)
	return &p, nil
}

func (m *Memstore) listParked(now time.Time, expired bool) []store.ParkedCall {
	out := []store.ParkedCall{}
	for _, p := range m.parked {
		if now.Before(p.ExpiresAt) != expired {
			out = append(out, cloneParked(p))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].RequestedAt.Equal(out[j].RequestedAt) {
			return out[i].CallID < out[j].CallID
		}
		return out[i].RequestedAt.Before(out[j].RequestedAt)
	})
	return out
}

func (m *Memstore) ListParkedCalls(_ context.Context, now time.Time) ([]store.ParkedCall, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listParked(now, false), nil
}

func (m *Memstore) ListExpiredParkedCalls(_ context.Context, now time.Time) ([]store.ParkedCall, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.listParked(now, true), nil
}

func (m *Memstore) DeleteParkedCall(_ context.Context, callID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.parked[callID]; !ok {
		return store.ErrNotFound
	}
	delete(m.parked, callID)
	return nil
}

func (m *Memstore) CountParkedCalls(_ context.Context, subject string, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, p := range m.listParked(now, false) {
		if subject == "" || p.Subject == subject {
			n++
		}
	}
	return n, nil
}

// --- call outcomes ---

type outcomeRow struct {
	sealed    string
	expiresAt time.Time
}

func (m *Memstore) PutCallOutcome(_ context.Context, callID, sealed string, expiresAt time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outcomes[callID] = outcomeRow{sealed: sealed, expiresAt: expiresAt}
	return nil
}

func (m *Memstore) GetCallOutcome(_ context.Context, callID string) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	r, ok := m.outcomes[callID]
	if !ok {
		return "", store.ErrNotFound
	}
	return r.sealed, nil
}

func (m *Memstore) DeleteCallOutcome(_ context.Context, callID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.outcomes[callID]; !ok {
		return store.ErrNotFound
	}
	delete(m.outcomes, callID)
	return nil
}

func (m *Memstore) SweepCallOutcomes(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, r := range m.outcomes {
		if !now.Before(r.expiresAt) {
			delete(m.outcomes, id)
			n++
		}
	}
	return n, nil
}

func (m *Memstore) ListChainBySession(_ context.Context, sessionID string) ([]store.ChainEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.ChainEvent{}
	for _, ev := range m.chain {
		if ev.SessionID == sessionID && sessionID != "" {
			out = append(out, ev)
		}
	}
	return out, nil
}

func (m *Memstore) ListRuns(_ context.Context, limit int) ([]store.RunSummary, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return summarizeRuns(m.chain, limit), nil
}

// summarizeRuns folds chain events into per-session summaries, newest last
// activity first with the session id as tiebreak; pgstore aggregates the same
// definition in SQL. Pending is parked minus decided, never below zero.
func summarizeRuns(chain []store.ChainEvent, limit int) []store.RunSummary {
	byID := map[string]*store.RunSummary{}
	decidedCount := map[string]int{}
	decided := map[string]bool{}
	for _, a := range store.RunDecidedActions {
		decided[a] = true
	}
	for _, ev := range chain {
		if ev.SessionID == "" {
			continue
		}
		r := byID[ev.SessionID]
		if r == nil {
			r = &store.RunSummary{SessionID: ev.SessionID, Agent: ev.Actor, Owner: ev.OnBehalfOf, FirstAt: ev.TS}
			byID[ev.SessionID] = r
		}
		if ev.Client != "" {
			r.Client = ev.Client
		}
		r.LastAt = ev.TS
		r.Events++
		switch {
		case ev.Action == store.ActionToolCallExecuted:
			r.Executed++
		case ev.Action == store.ActionToolCallDenied || ev.Action == store.ActionApprovalDenied:
			r.Denied++
		case ev.Action == store.ActionToolCallPending:
			r.Pending++
		}
		// A decision settles a parked call whatever else it is: an approver's
		// denial is a denial too, as pgstore counts it.
		if decided[ev.Action] {
			decidedCount[ev.SessionID]++
		}
	}
	out := make([]store.RunSummary, 0, len(byID))
	for _, r := range byID {
		// The same definition as pgstore's GREATEST(parked - decided, 0) over the
		// whole run, whatever order the rows arrived in (gap G25).
		r.Pending -= decidedCount[r.SessionID]
		if r.Pending < 0 {
			r.Pending = 0
		}
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastAt.Equal(out[j].LastAt) {
			return out[i].LastAt.After(out[j].LastAt)
		}
		return out[i].SessionID < out[j].SessionID
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// --- call arguments ---

func (m *Memstore) PutCallArgs(_ context.Context, hash string, args json.RawMessage) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	if _, ok := m.callArgs[hash]; !ok {
		m.callArgs[hash] = append(json.RawMessage(nil), args...)
	}
	return nil
}

func (m *Memstore) GetCallArgs(_ context.Context, hash string) (json.RawMessage, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	a, ok := m.callArgs[hash]
	if !ok {
		return nil, store.ErrNotFound
	}
	return append(json.RawMessage(nil), a...), nil
}

func (m *Memstore) DeletePin(_ context.Context, targetID int64, toolName string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ps := m.pins[targetID]
	for i, p := range ps {
		if p.ToolName == toolName {
			m.pins[targetID] = append(ps[:i:i], ps[i+1:]...)
			m.pinsGen++
			return nil
		}
	}
	return store.ErrNotFound
}

func (m *Memstore) PinsVersion(_ context.Context) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	var latest time.Time
	for _, ps := range m.pins {
		n += len(ps)
		for _, p := range ps {
			if p.PinnedAt.After(latest) {
				latest = p.PinnedAt
			}
		}
	}
	return fmt.Sprintf("%d/%d/%d", n, latest.UnixNano(), m.pinsGen), nil
}

func (m *Memstore) ExtendResumeToken(_ context.Context, jti string, until time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	t, ok := m.tokens[jti]
	if !ok {
		return store.ErrNotFound
	}
	if t.UsedAt == nil && until.After(t.ExpiresAt) {
		t.ExpiresAt = until.UTC()
		m.tokens[jti] = t
	}
	return nil
}

func (m *Memstore) ListChainAfter(_ context.Context, afterID int64, limit int) ([]store.ChainEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []store.ChainEvent{}
	for _, ev := range m.chain {
		if ev.ID > afterID {
			out = append(out, ev)
			if limit > 0 && len(out) >= limit {
				break
			}
		}
	}
	return out, nil
}

func (m *Memstore) SweepResumeTokens(_ context.Context, now time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for jti, t := range m.tokens {
		if !now.Before(t.ExpiresAt) {
			delete(m.tokens, jti)
			n++
		}
	}
	return n, nil
}

func (m *Memstore) SetAgentKeyExpiry(_ context.Context, id int64, expiresAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	if expiresAt != nil {
		at := expiresAt.UTC()
		expiresAt = &at
	}
	k.ExpiresAt = expiresAt
	m.agentKeys[id] = k
	return nil
}

func (m *Memstore) SetAgentKeyToken(_ context.Context, id int64, tokenHash string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	k, ok := m.agentKeys[id]
	if !ok {
		return store.ErrNotFound
	}
	for _, other := range m.agentKeys {
		if other.ID != id && other.TokenHash == tokenHash {
			return store.ErrConflict
		}
	}
	k.TokenHash = tokenHash
	m.agentKeys[id] = k
	return nil
}

func (m *Memstore) SetUserToken(_ context.Context, id int64, tokenHash string, expiresAt *time.Time) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	u, ok := m.users[id]
	if !ok {
		return store.ErrNotFound
	}
	u.TokenHash, u.TokenExpiresAt = tokenHash, expiresAt
	m.users[id] = cloneUser(u)
	return nil
}
