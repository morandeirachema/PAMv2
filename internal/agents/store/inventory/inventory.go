// Package inventory is the agent broker's inventory over the server's store
// (PAMv2's Phase 5): in pam-server its targets, credentials and grants are the
// server's rows, read and written through the server's store in the agent
// broker's vocabulary, and everything else stays in the agent broker's own
// store. Until Phase 7 pam-broker alone kept an inventory of its own.
//
// The agent broker sees only what it serves: targets of its kinds (the
// server's protocol "kubernetes" is its kind "k8s"; rdp, vnc and telnet are
// not its), credentials of its types, and grants to agents. A person's grant,
// a credential type only the server uses, and a provisioner (PAMv2's Phase
// 34) stay the server's alone.
package inventory

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	serverstore "github.com/morandeirachema/pamv2/internal/store"
)

// Store is the agent broker's store with its inventory in the server's.
type Store struct {
	store.Store
	srv serverstore.Store
}

// elsewhere is what a store of the agent broker does once its inventory is
// another's: it stops looking for targets and credentials in its own tables.
type elsewhere interface{ InventoryElsewhere() }

// Over returns own with its inventory read and written in srv.
func Over(own store.Store, srv serverstore.Store) *Store {
	if e, ok := own.(elsewhere); ok {
		e.InventoryElsewhere()
	}
	return &Store{Store: own, srv: srv}
}

// --- the two vocabularies ---------------------------------------------------

// kindOf is the agent broker's kind for a server protocol, and whether it
// serves that protocol at all.
func kindOf(protocol string) (string, bool) {
	switch protocol {
	case "kubernetes":
		return store.TargetKindK8s, true
	case store.TargetKindSSH, store.TargetKindWinRM, store.TargetKindPostgres, store.TargetKindMSSQL,
		store.TargetKindMySQL, store.TargetKindMCP, store.TargetKindHTTP:
		return protocol, true
	}
	return "", false
}

// protocolOf is the server's protocol for an agent broker's kind.
func protocolOf(kind string) string {
	if kind == store.TargetKindK8s {
		return "kubernetes"
	}
	return kind
}

// osTypeOf is the server's os_type for a target the agent broker creates: the
// operating system its kind implies, or none.
func osTypeOf(kind string) string {
	switch kind {
	case store.TargetKindSSH:
		return "linux"
	case store.TargetKindWinRM:
		return "windows"
	}
	return ""
}

// credKinds are the credential types the agent broker uses.
var credKinds = func() map[string]bool {
	m := make(map[string]bool, len(store.CredKinds))
	for _, k := range store.CredKinds {
		m[k] = true
	}
	return m
}()

func fromServerTarget(t *serverstore.Target) (*store.Target, bool) {
	kind, ok := kindOf(t.Protocol)
	if !ok {
		return nil, false
	}
	return &store.Target{ID: t.ID, Name: t.Name, Kind: kind, Host: t.Host, Port: t.Port, Database: t.Database,
		URL: t.URL, Allow: slices.Clone(t.Allow), CA: t.CA, CreatedAt: t.CreatedAt, DisabledAt: cloneTime(t.DisabledAt),
		DisabledBy: t.DisabledBy, DisabledReason: t.DisabledReason, UserLogin: t.UserLogin}, true
}

func toServerTarget(t *store.Target) *serverstore.Target {
	return &serverstore.Target{ID: t.ID, Name: t.Name, Protocol: protocolOf(t.Kind), OSType: osTypeOf(t.Kind),
		Host: t.Host, Port: t.Port, Database: t.Database, URL: t.URL, Allow: slices.Clone(t.Allow), CA: t.CA,
		UserLogin: t.UserLogin}
}

func fromServerCredential(c *serverstore.Credential) (*store.Credential, bool) {
	// A provisioner makes accounts for people's sessions (PAMv2's Phase 34):
	// it is a password to the server's door, and never an agent's credential,
	// which would let db_query run as the login that makes accounts.
	if !credKinds[c.SecretType] || c.Provisioner {
		return nil, false
	}
	return &store.Credential{ID: c.ID, TargetID: c.TargetID, Username: c.Username, Kind: c.SecretType,
		HeaderName: c.HeaderName, TokenURL: c.TokenURL, ClientID: c.ClientID, Scope: c.Scope, PublicKey: c.PublicKey,
		Template: c.Template, SecretEnc: c.SecretEnc, CreatedAt: c.CreatedAt, RotatedAt: cloneTime(c.RotatedAt),
		RevokeURL: c.RevokeURL, Resource: c.Resource, ForUser: c.ForUser, ForUserIssuer: c.ForUserIssuer,
		ConnectedAt: cloneTime(c.ConnectedAt), AuthIssuer: c.AuthIssuer, Registration: c.Registration,
		ScopeChallenge: c.ScopeChallenge, ClientAuth: c.ClientAuth, SharedAccountID: c.SharedAccountID}, true
}

func toServerCredential(c *store.Credential) *serverstore.Credential {
	return &serverstore.Credential{ID: c.ID, TargetID: c.TargetID, Username: c.Username, SecretType: c.Kind,
		HeaderName: c.HeaderName, TokenURL: c.TokenURL, ClientID: c.ClientID, Scope: c.Scope, PublicKey: c.PublicKey,
		Template: c.Template, SecretEnc: c.SecretEnc, RevokeURL: c.RevokeURL, Resource: c.Resource,
		ForUser: c.ForUser, ForUserIssuer: c.ForUserIssuer, ConnectedAt: cloneTime(c.ConnectedAt), AuthIssuer: c.AuthIssuer,
		Registration: c.Registration, ScopeChallenge: c.ScopeChallenge, ClientAuth: c.ClientAuth}
}

func fromServerGrant(g serverstore.TargetGrant) store.TargetGrant {
	return store.TargetGrant{ID: g.ID, TargetID: g.TargetID, Agent: g.Subject, ExpiresAt: cloneTime(g.ExpiresAt),
		GrantedBy: g.CreatedBy, Justification: g.Justification, Namespaces: slices.Clone(g.Namespaces),
		LastUsedAt: cloneTime(g.LastUsedAt), CreatedAt: g.CreatedAt}
}

// cloneTime copies a time a caller may change without changing the stored one.
func cloneTime(p *time.Time) *time.Time {
	if p == nil {
		return nil
	}
	v := *p
	return &v
}

// mapErr carries the server store's sentinels over as the agent broker's.
func mapErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, serverstore.ErrNotFound):
		return store.ErrNotFound
	case errors.Is(err, serverstore.ErrConflict):
		return store.ErrConflict
	}
	return err
}

// --- targets ------------------------------------------------------------------

// CreateTarget creates the target in the server's table. A name is the
// agent broker's whatever its case, as it always was: one that differs only
// in case from a target the server holds is taken.
func (s *Store) CreateTarget(ctx context.Context, t *store.Target) error {
	ts, err := s.srv.ListTargets(ctx, 0, 0)
	if err != nil {
		return err
	}
	for i := range ts {
		if strings.EqualFold(ts[i].Name, t.Name) {
			return store.ErrConflict
		}
	}
	st := toServerTarget(t)
	if err := s.srv.CreateTarget(ctx, st); err != nil {
		return mapErr(err)
	}
	t.ID, t.CreatedAt = st.ID, st.CreatedAt
	return nil
}

// GetTarget returns the target of that id, if the agent broker serves its kind.
func (s *Store) GetTarget(ctx context.Context, id int64) (*store.Target, error) {
	t, err := s.srv.GetTarget(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	out, ok := fromServerTarget(t)
	if !ok {
		return nil, store.ErrNotFound
	}
	return out, nil
}

// GetTargetByName returns the target of that name, if the agent broker serves its kind.
func (s *Store) GetTargetByName(ctx context.Context, name string) (*store.Target, error) {
	t, err := s.srv.GetTargetByName(ctx, name)
	if err != nil {
		return nil, mapErr(err)
	}
	out, ok := fromServerTarget(t)
	if !ok {
		return nil, store.ErrNotFound
	}
	return out, nil
}

// ListTargets returns the targets of the agent broker's kinds, in id order.
func (s *Store) ListTargets(ctx context.Context) ([]store.Target, error) {
	ts, err := s.srv.ListTargets(ctx, 0, 0)
	if err != nil {
		return nil, err
	}
	out := make([]store.Target, 0, len(ts))
	for i := range ts {
		if t, ok := fromServerTarget(&ts[i]); ok {
			out = append(out, *t)
		}
	}
	return out, nil
}

// DeleteTarget deletes a target of the agent broker's kinds, with its
// credentials and grants, and what the agent broker's own store keeps of
// them (the pins of its upstream tools, pending OAuth logins), first.
func (s *Store) DeleteTarget(ctx context.Context, id int64) error {
	if _, err := s.GetTarget(ctx, id); err != nil {
		return err
	}
	creds, err := s.srv.ListCredentials(ctx, id, 0, 0)
	if err != nil {
		return err
	}
	for _, c := range creds {
		if err := s.Store.DeleteCredential(ctx, c.ID); err != nil {
			return err
		}
	}
	if err := s.Store.DeleteTarget(ctx, id); err != nil {
		return err
	}
	return mapErr(s.srv.DeleteTarget(ctx, id))
}

// DisableTarget stops a target for agents.
func (s *Store) DisableTarget(ctx context.Context, id int64, at time.Time, by, reason string) error {
	if _, err := s.GetTarget(ctx, id); err != nil {
		return err
	}
	return mapErr(s.srv.DisableTarget(ctx, id, at, by, reason))
}

// EnableTarget clears the stop.
func (s *Store) EnableTarget(ctx context.Context, id int64) error {
	if _, err := s.GetTarget(ctx, id); err != nil {
		return err
	}
	return mapErr(s.srv.EnableTarget(ctx, id))
}

// --- credentials --------------------------------------------------------------

// ReserveCredentialID reserves the next id of the server's credentials.
func (s *Store) ReserveCredentialID(ctx context.Context) (int64, error) {
	return s.srv.ReserveCredentialID(ctx)
}

// CreateCredential creates the credential in the server's table, on a target
// of the agent broker's kinds.
func (s *Store) CreateCredential(ctx context.Context, c *store.Credential) error {
	if !credKinds[c.Kind] {
		return errors.New("inventory: not a credential type of the agent broker: " + c.Kind)
	}
	if _, err := s.GetTarget(ctx, c.TargetID); err != nil {
		return err
	}
	sc := toServerCredential(c)
	if err := s.srv.CreateCredential(ctx, sc); err != nil {
		return mapErr(err)
	}
	c.ID, c.CreatedAt = sc.ID, sc.CreatedAt
	return nil
}

// SetCredentialSecret sets the sealed secret of a credential just created.
func (s *Store) SetCredentialSecret(ctx context.Context, id int64, secretEnc string) error {
	if _, err := s.GetCredential(ctx, id); err != nil {
		return err
	}
	return mapErr(s.srv.UpdateCredentialSecretEnc(ctx, id, secretEnc))
}

// GetCredential returns the credential of that id, if the agent broker uses its type.
func (s *Store) GetCredential(ctx context.Context, id int64) (*store.Credential, error) {
	c, err := s.srv.GetCredential(ctx, id)
	if err != nil {
		return nil, mapErr(err)
	}
	out, ok := fromServerCredential(c)
	if !ok {
		return nil, store.ErrNotFound
	}
	return out, nil
}

// ListCredentials returns the credentials of the agent broker's types, of one
// target or of all, with their sealed secrets, in id order.
func (s *Store) ListCredentials(ctx context.Context, targetID int64) ([]store.Credential, error) {
	cs, err := s.srv.ListCredentials(ctx, targetID, 0, 0)
	if err != nil {
		return nil, err
	}
	out := make([]store.Credential, 0, len(cs))
	attached := false
	for i := range cs {
		if c, ok := fromServerCredential(&cs[i]); ok {
			out = append(out, *c)
			attached = attached || c.SharedAccountID != nil
		}
	}
	if !attached {
		return out, nil
	}
	// An attachment's secret is its shared account's (PAMv2's Phase 18), and
	// so is when it was last rotated: its own row is never stamped.
	accounts, err := s.srv.ListSharedAccounts(ctx)
	if err != nil {
		return nil, err
	}
	rotated := map[int64]*time.Time{}
	for i := range accounts {
		rotated[accounts[i].ID] = accounts[i].RotatedAt
	}
	for i := range out {
		if id := out[i].SharedAccountID; id != nil {
			out[i].RotatedAt = cloneTime(rotated[*id])
		}
	}
	return out, nil
}

// DeleteCredential deletes a credential of the agent broker's types, and what
// the agent broker's own store keeps of it (a pending OAuth login), first.
func (s *Store) DeleteCredential(ctx context.Context, id int64) error {
	if _, err := s.GetCredential(ctx, id); err != nil {
		return err
	}
	if err := s.Store.DeleteCredential(ctx, id); err != nil {
		return err
	}
	return mapErr(s.srv.DeleteCredential(ctx, id))
}

// RotateCredentialSecret swaps the sealed secret from the envelope the
// rotation opened.
func (s *Store) RotateCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	// A rotation the agent broker made, for the notices the server's store
	// writes with it (PAMv2's Phase 26).
	ctx = serverstore.WithRotationCause(ctx, serverstore.RotationCauseAgentBroker)
	return mapErr(s.srv.SwapCredentialSecret(ctx, id, oldEnc, newEnc, at))
}

// ConnectCredential completes an OAuth login.
func (s *Store) ConnectCredential(ctx context.Context, id int64, oldEnc, newEnc, scope string, at time.Time) error {
	return mapErr(s.srv.ConnectCredential(ctx, id, oldEnc, newEnc, scope, at))
}

// SetScopeChallenge records the scope an upstream asked for.
func (s *Store) SetScopeChallenge(ctx context.Context, id int64, scope string) error {
	return mapErr(s.srv.SetScopeChallenge(ctx, id, scope))
}

// CreateOAuthLogin starts a login on a credential the server's table holds.
func (s *Store) CreateOAuthLogin(ctx context.Context, l *store.OAuthLogin) error {
	if _, err := s.GetCredential(ctx, l.CredentialID); err != nil {
		return err
	}
	return s.Store.CreateOAuthLogin(ctx, l)
}

// ReplacePins pins an upstream's tools on a target the server's table holds.
func (s *Store) ReplacePins(ctx context.Context, targetID int64, pins []store.UpstreamPin) error {
	if _, err := s.GetTarget(ctx, targetID); err != nil {
		return err
	}
	return s.Store.ReplacePins(ctx, targetID, pins)
}

// --- grants -------------------------------------------------------------------

// CreateGrant grants a target of the agent broker's kinds to an agent.
func (s *Store) CreateGrant(ctx context.Context, g *store.TargetGrant) error {
	if _, err := s.GetTarget(ctx, g.TargetID); err != nil {
		return err
	}
	sg := &serverstore.TargetGrant{TargetID: g.TargetID, SubjectType: serverstore.GrantSubjectAgent, Subject: g.Agent,
		CreatedBy: g.GrantedBy, ExpiresAt: cloneTime(g.ExpiresAt), Justification: g.Justification, Namespaces: slices.Clone(g.Namespaces)}
	if err := s.srv.CreateTargetGrant(ctx, sg); err != nil {
		return mapErr(err)
	}
	g.ID, g.CreatedAt = sg.ID, sg.CreatedAt
	return nil
}

// ListGrants returns the agents' grants, of one target or of all.
func (s *Store) ListGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error) {
	gs, err := s.srv.ListAgentGrants(ctx, targetID)
	if err != nil {
		return nil, err
	}
	out := make([]store.TargetGrant, 0, len(gs))
	for _, g := range gs {
		out = append(out, fromServerGrant(g))
	}
	return out, nil
}

// DeleteGrant removes an agent's grant; a person's is not the agent broker's.
func (s *Store) DeleteGrant(ctx context.Context, id int64) error {
	return mapErr(s.srv.DeleteAgentGrant(ctx, id))
}

// TouchGrant stamps a grant's last use.
func (s *Store) TouchGrant(ctx context.Context, id int64, at time.Time) error {
	return mapErr(s.srv.TouchTargetGrant(ctx, id, at))
}

// SweepExpiredGrants deletes the agents' grants expired at now and returns
// them. The server's sweep deletes expired grants too, the agents' included:
// each delete is conditional, so a grant is deleted, and audited, once, by
// whichever sweep reaches it first.
func (s *Store) SweepExpiredGrants(ctx context.Context, now time.Time) ([]store.TargetGrant, error) {
	gs, err := s.srv.ListAgentGrants(ctx, 0)
	if err != nil {
		return nil, err
	}
	var out []store.TargetGrant
	for _, g := range gs {
		if g.ExpiresAt == nil || g.ExpiresAt.After(now) {
			continue
		}
		switch err := s.srv.DeleteAgentGrant(ctx, g.ID); {
		case err == nil:
			out = append(out, fromServerGrant(g))
		case !errors.Is(err, serverstore.ErrNotFound):
			return out, err
		}
	}
	return out, nil
}

// DeleteGrantFor removes the agent's grant on the target.
func (s *Store) DeleteGrantFor(ctx context.Context, targetID int64, agent string) error {
	_, err := s.srv.DeleteAgentGrants(ctx, targetID, agent)
	return mapErr(err)
}

// --- agents' keys -------------------------------------------------------------

// DeleteAgentKey deletes the key and the agent's grants.
func (s *Store) DeleteAgentKey(ctx context.Context, id int64) error {
	k, err := s.Store.GetAgentKey(ctx, id)
	if err != nil {
		return err
	}
	if err := s.Store.DeleteAgentKey(ctx, id); err != nil {
		return err
	}
	_, err = s.srv.DeleteAgentGrants(ctx, 0, k.Name)
	return mapErr(err)
}

// RetireAgentKey retires the key, then removes the agent's grants. A retired
// key is disabled and its token replaced before its grants go, so the agent
// cannot act on them meanwhile.
func (s *Store) RetireAgentKey(ctx context.Context, id int64, at time.Time) (int, error) {
	k, err := s.Store.GetAgentKey(ctx, id)
	if err != nil {
		return 0, err
	}
	own, err := s.Store.RetireAgentKey(ctx, id, at)
	if err != nil {
		return own, err
	}
	n, err := s.srv.DeleteAgentGrants(ctx, 0, k.Name)
	return own + n, mapErr(err)
}

// --- the vault's tokens ---------------------------------------------------------

// Rewrap walks the agent broker's credentials in the server's table, then its
// own store's tokens, all or nothing: every replacement is computed first, the
// own store's walk is atomic, and the credentials are written only once both
// succeeded.
func (s *Store) Rewrap(ctx context.Context, fn func(item store.RewrapItem) (string, error)) error {
	creds, err := s.ListCredentials(ctx, 0)
	if err != nil {
		return err
	}
	type change struct {
		id  int64
		tok string
	}
	var changes []change
	for _, c := range creds {
		if c.SecretEnc == "" {
			continue
		}
		tok, err := fn(store.RewrapItem{Kind: store.RewrapCredential, TargetID: c.TargetID, ID: c.ID, Token: c.SecretEnc})
		if err != nil {
			return err
		}
		if tok != c.SecretEnc {
			changes = append(changes, change{c.ID, tok})
		}
	}
	if err := s.Store.Rewrap(ctx, fn); err != nil {
		return err
	}
	for _, ch := range changes {
		if err := s.srv.UpdateCredentialSecretEnc(ctx, ch.id, ch.tok); err != nil {
			return mapErr(err)
		}
	}
	return nil
}

// VaultTokens visits the same tokens read-only.
func (s *Store) VaultTokens(ctx context.Context, fn func(item store.RewrapItem) error) error {
	creds, err := s.ListCredentials(ctx, 0)
	if err != nil {
		return err
	}
	for _, c := range creds {
		if c.SecretEnc == "" {
			continue
		}
		if err := fn(store.RewrapItem{Kind: store.RewrapCredential, TargetID: c.TargetID, ID: c.ID, Token: c.SecretEnc}); err != nil {
			return err
		}
	}
	return s.Store.VaultTokens(ctx, fn)
}
