package memstore

import (
	"cmp"
	"context"
	"slices"
	"time"

	"github.com/morandeirachema/pamv2/internal/store"
)

// What was deleted and can come back (PAMv2's Phase 37).

// deletedItem is a kept item and its rows as they were. Their envelopes are in
// sealed, by a number of its own each, as pgstore keeps them in deleted_secrets.
type deletedItem struct {
	item     store.DeletedItem
	target   *store.Target
	account  *store.SharedAccount
	creds    []store.Credential
	versions []store.CredentialSecretVersion
	deps     []store.CredentialDependency
	history  map[int64][]pwHistoryEntry
	hostKey  *store.TargetHostKey
	probes   []store.ProbeRule
	homes    []int64
	sealed   map[sealedRef]*store.DeletedSecret
}

// sealedRef is the row an envelope came from.
type sealedRef struct {
	source string
	id     int64
}

// deleteCredentialLocked removes a credential and all that pgstore's foreign
// keys take with it. The caller holds m.mu.
func (m *Memstore) deleteCredentialLocked(id int64) {
	delete(m.creds, id)
	delete(m.pwHistory, id)
	for vid, v := range m.secretVersions {
		if v.CredentialID == id {
			delete(m.secretVersions, vid)
		}
	}
	for gid, g := range m.credGroups {
		if i := slices.Index(g.Members, id); i >= 0 {
			g.Members = slices.Delete(slices.Clone(g.Members), i, i+1)
			m.credGroups[gid] = g
		}
	}
	for coid, co := range m.checkouts {
		if co.CredentialID == id {
			delete(m.checkouts, coid)
		}
	}
	for did, d := range m.credDeps {
		if d.CredentialID == id {
			delete(m.credDeps, did)
		}
	}
	// ...and grants scoped to the credential (Phase 252): a grant on a
	// credential that no longer exists admits nothing and must not linger
	// as a row that still gates the target. The target it closed stays closed.
	for gid, g := range m.grants {
		if g.CredentialID != nil && *g.CredentialID == id {
			delete(m.grants, gid)
			if g.Gates() {
				m.keepClosedLocked(g.TargetID)
			}
		}
	}
	for gid, g := range m.appGrants {
		if g.CredentialID == id {
			delete(m.appGrants, gid)
		}
	}
}

// keepLocked keeps d's credentials ids, what hangs from them, who had them out
// and the ways in to them and to the target (0 for none). The caller holds m.mu.
func (m *Memstore) keepLocked(k *store.Keep, d *deletedItem, targetID int64, ids []int64) {
	now := time.Now().UTC()
	d.sealed = map[sealedRef]*store.DeletedSecret{}
	d.history = map[int64][]pwHistoryEntry{}
	seal := func(source string, id int64, s store.DeletedSecret) {
		if s.SecretEnc != "" {
			s.ID = m.id()
			d.sealed[sealedRef{source, id}] = &s
		}
	}
	users := map[int64]string{}
	kept := func(id int64) bool { _, ok := users[id]; return ok }
	for _, id := range ids {
		c := m.creds[id]
		users[id] = c.Username
		seal("credentials", id, store.DeletedSecret{TargetID: c.TargetID, CredentialID: id, SecretEnc: c.SecretEnc})
		c.SecretEnc = ""
		d.creds = append(d.creds, c)
		if h := m.pwHistory[id]; len(h) > 0 {
			d.history[id] = slices.Clone(h)
		}
	}
	for _, v := range m.secretVersions {
		if kept(v.CredentialID) {
			seal("credential_secret_versions", v.ID, store.DeletedSecret{TargetID: v.TargetID, CredentialID: v.CredentialID,
				SharedAccountID: cloneID(m.creds[v.CredentialID].SharedAccountID), SecretEnc: v.SecretEnc})
			v.SecretEnc = ""
			d.versions = append(d.versions, v)
		}
	}
	for _, x := range m.credDeps {
		if kept(x.CredentialID) {
			d.deps = append(d.deps, x)
		}
	}
	if d.account != nil {
		id := d.account.ID
		seal("shared_accounts", id, store.DeletedSecret{SharedAccountID: &id, SecretEnc: d.account.SecretEnc})
		d.account.SecretEnc = ""
	}

	it := &d.item
	it.Lost, it.CheckedOutBy = []store.LostAccess{}, []string{}
	for _, g := range m.grants {
		scoped := g.CredentialID != nil && kept(*g.CredentialID)
		if g.TargetID != targetID && !scoped || g.ExpiresAt != nil && !g.ExpiresAt.After(now) {
			continue
		}
		l := store.LostAccess{Kind: "grant", SubjectType: g.SubjectType, Subject: g.Subject, ExpiresAt: cloneTimePtr(g.ExpiresAt),
			TimeFrame: g.TimeFrame, Rights: g.Rights, Namespaces: slices.Clone(g.Namespaces)}
		if g.CredentialID != nil {
			l.Credential = m.creds[*g.CredentialID].Username
		}
		it.Lost = append(it.Lost, l)
	}
	for _, g := range m.appGrants {
		if kept(g.CredentialID) {
			it.Lost = append(it.Lost, store.LostAccess{Kind: "application", Subject: m.appKeys[g.AppID].Name, Credential: users[g.CredentialID]})
		}
	}
	for _, g := range m.vendorGrants {
		if g.TargetID == targetID && g.Status != "revoked" && g.NotAfter.After(now) {
			until := g.NotAfter
			it.Lost = append(it.Lost, store.LostAccess{Kind: "vendor", Subject: m.vendors[g.VendorID].Username, Credential: g.Principal, ExpiresAt: &until})
		}
	}
	for _, a := range m.endpointAgents {
		if a.TargetID == targetID && a.RevokedAt == nil {
			it.Lost = append(it.Lost, store.LostAccess{Kind: "endpoint-agent", Subject: a.Name})
		}
	}
	for _, s := range m.rotationSubs {
		if s.TargetID != nil && *s.TargetID == targetID {
			it.Lost = append(it.Lost, store.LostAccess{Kind: "rotation-subscription", Subject: s.Name})
		}
	}
	for _, g := range m.credGroups {
		for _, id := range g.Members {
			if kept(id) {
				it.Lost = append(it.Lost, store.LostAccess{Kind: "credential-group", Subject: g.Name, Credential: users[id]})
			}
		}
	}
	slices.SortFunc(it.Lost, func(a, b store.LostAccess) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.SubjectType, b.SubjectType), cmp.Compare(a.Subject, b.Subject), cmp.Compare(a.Credential, b.Credential))
	})
	for _, co := range m.checkouts {
		if kept(co.CredentialID) && co.ReturnedAt == nil && co.ExpiresAt.After(now) && !slices.Contains(it.CheckedOutBy, co.Holder) {
			it.CheckedOutBy = append(it.CheckedOutBy, co.Holder)
		}
	}
	slices.Sort(it.CheckedOutBy)
	it.ID, it.DeletedBy, it.DeletedAt, it.KeepUntil = m.id(), k.By, now, k.Until.UTC()
	m.deleted[it.ID] = d
	out := cloneDeletedItem(d.item)
	k.Item = &out
}

func (m *Memstore) keepTargetLocked(k *store.Keep, id int64) {
	t := m.targets[id]
	d := &deletedItem{target: &t, item: store.DeletedItem{Kind: store.DeletedTarget, RefID: id, Name: t.Name, SafeID: cloneID(t.SafeID)}}
	var ids []int64
	for _, c := range m.creds {
		if c.TargetID == id && c.Keepable() {
			ids = append(ids, c.ID)
		}
	}
	slices.Sort(ids)
	d.item.Credentials = len(ids)
	if h, ok := m.hostKeys[id]; ok {
		d.hostKey = &h
	}
	for _, p := range m.probeRules {
		if p.TargetID == id {
			d.probes = append(d.probes, p)
		}
	}
	for _, a := range m.sharedAccounts {
		if a.HomeTargetID != nil && *a.HomeTargetID == id {
			d.homes = append(d.homes, a.ID)
		}
	}
	m.keepLocked(k, d, id, ids)
}

func (m *Memstore) keepCredentialLocked(k *store.Keep, id int64) {
	c := m.creds[id]
	if !c.Keepable() {
		return
	}
	d := &deletedItem{item: store.DeletedItem{Kind: store.DeletedCredential, RefID: id, Name: c.Username, SecretType: c.SecretType,
		TargetID: c.TargetID, Target: m.targets[c.TargetID].Name}}
	m.keepLocked(k, d, 0, []int64{id})
}

func (m *Memstore) keepSharedAccountLocked(k *store.Keep, id int64) {
	a := m.sharedAccounts[id]
	if a.SecretEnc == "" {
		return
	}
	d := &deletedItem{account: &a, item: store.DeletedItem{Kind: store.DeletedSharedAccount, RefID: id, Name: a.Name, SecretType: a.SecretType}}
	m.keepLocked(k, d, 0, nil)
}

func cloneDeletedItem(d store.DeletedItem) store.DeletedItem {
	d.SafeID, d.RemovalAt = cloneID(d.SafeID), cloneTimePtr(d.RemovalAt)
	d.CheckedOutBy, d.Lost = slices.Clone(d.CheckedOutBy), slices.Clone(d.Lost)
	return d
}

// ListDeleted returns every kept item, the latest first.
func (m *Memstore) ListDeleted(_ context.Context) ([]store.DeletedItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]store.DeletedItem, 0, len(m.deleted))
	for _, d := range m.deleted {
		out = append(out, cloneDeletedItem(d.item))
	}
	slices.SortFunc(out, func(a, b store.DeletedItem) int { return cmp.Compare(b.ID, a.ID) })
	return out, nil
}

// GetDeleted returns one kept item.
func (m *Memstore) GetDeleted(_ context.Context, id int64) (*store.DeletedItem, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deleted[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	out := cloneDeletedItem(d.item)
	return &out, nil
}

// RestoreDeleted puts an item back under the ids it had.
func (m *Memstore) RestoreDeleted(_ context.Context, id int64, o store.RestoreOptions) (*store.Restored, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deleted[id]
	if !ok {
		return nil, store.ErrNotFound
	}
	it := d.item
	if !o.At.Before(it.KeepUntil) {
		return nil, store.ErrRestorePastDate
	}
	out := &store.Restored{Item: cloneDeletedItem(it), Name: it.Name}
	if o.Name != "" && it.Kind != store.DeletedCredential {
		out.Name = o.Name
	}
	// Everything that can refuse comes before the first change.
	switch it.Kind {
	case store.DeletedTarget:
		for _, t := range m.targets {
			if t.Name == out.Name {
				return nil, store.ErrRestoreNameTaken
			}
		}
	case store.DeletedSharedAccount:
		for _, a := range m.sharedAccounts {
			if a.Name == out.Name {
				return nil, store.ErrRestoreNameTaken
			}
		}
	case store.DeletedCredential:
		if _, ok := m.targets[it.TargetID]; !ok {
			return nil, store.ErrRestoreTargetGone
		}
		if acct := d.creds[0].SharedAccountID; acct != nil {
			if _, ok := m.sharedAccounts[*acct]; !ok {
				return nil, store.ErrRestoreAccountGone
			}
			for _, c := range m.creds {
				if c.TargetID == it.TargetID && c.SharedAccountID != nil && *c.SharedAccountID == *acct {
					return nil, store.ErrRestoreAttachedAgain
				}
			}
		}
	}
	at := o.At.UTC()
	unseal := func(source string, id int64) (string, *time.Time) {
		if s := d.sealed[sealedRef{source, id}]; s != nil {
			return s.SecretEnc, &at
		}
		return "", nil
	}
	if d.target != nil {
		t := *d.target
		t.Name, t.RequireGrant = out.Name, true
		if t.SafeID != nil {
			if _, ok := m.safes[*t.SafeID]; !ok {
				t.SafeID, out.SafeGone = nil, true
			}
		}
		m.targets[t.ID] = t
		if d.hostKey != nil {
			m.hostKeys[t.ID] = *d.hostKey
		}
		for _, p := range d.probes {
			m.probeRules[p.ID] = p
		}
		for _, aid := range d.homes {
			if a, ok := m.sharedAccounts[aid]; ok && a.HomeTargetID == nil {
				home := t.ID
				a.HomeTargetID = &home
				m.sharedAccounts[aid] = a
			}
		}
	}
	if d.account != nil {
		a := *d.account
		a.Name = out.Name
		a.SecretEnc, a.RestoredAt = unseal("shared_accounts", a.ID)
		if a.HomeTargetID != nil {
			if _, ok := m.targets[*a.HomeTargetID]; !ok {
				a.HomeTargetID, out.HomeGone = nil, true
			}
		}
		m.sharedAccounts[a.ID] = a
	}
	for _, c := range d.creds {
		if c.SharedAccountID != nil {
			if _, ok := m.sharedAccounts[*c.SharedAccountID]; !ok {
				out.NotBack = append(out.NotBack, c.Username)
				continue
			}
		}
		if enc, restored := unseal("credentials", c.ID); restored != nil {
			c.SecretEnc, c.RestoredAt = enc, restored
		}
		m.creds[c.ID] = c
		out.Credentials++
		if h := d.history[c.ID]; len(h) > 0 {
			m.pwHistory[c.ID] = h
		}
	}
	for _, v := range d.versions {
		if _, ok := m.creds[v.CredentialID]; ok {
			v.SecretEnc, _ = unseal("credential_secret_versions", v.ID)
			m.secretVersions[v.ID] = v
		}
	}
	for _, x := range d.deps {
		if _, ok := m.creds[x.CredentialID]; ok {
			m.credDeps[x.ID] = x
		}
	}
	delete(m.deleted, id)
	return out, nil
}

// changeDeleted runs fn on one item, or answers ErrNotFound.
func (m *Memstore) changeDeleted(id int64, fn func(d *deletedItem) error) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	d, ok := m.deleted[id]
	if !ok {
		return store.ErrNotFound
	}
	return fn(d)
}

// AskDeletedRemoval records who asks to remove an item before its date.
func (m *Memstore) AskDeletedRemoval(_ context.Context, id int64, by, reason string, at time.Time) error {
	return m.changeDeleted(id, func(d *deletedItem) error {
		if d.item.RemovalBy != "" {
			return store.ErrConflict
		}
		at := at.UTC()
		d.item.RemovalBy, d.item.RemovalReason, d.item.RemovalAt = by, reason, &at
		return nil
	})
}

// RefuseDeletedRemoval clears the request.
func (m *Memstore) RefuseDeletedRemoval(_ context.Context, id int64) error {
	return m.changeDeleted(id, func(d *deletedItem) error {
		if d.item.RemovalBy == "" {
			return store.ErrConflict
		}
		d.item.RemovalBy, d.item.RemovalReason, d.item.RemovalAt = "", "", nil
		return nil
	})
}

// RemoveDeletedAsked removes an item for good while askedBy's request stands.
func (m *Memstore) RemoveDeletedAsked(_ context.Context, id int64, askedBy string) error {
	return m.changeDeleted(id, func(d *deletedItem) error {
		if d.item.RemovalBy == "" || d.item.RemovalBy != askedBy {
			return store.ErrConflict
		}
		delete(m.deleted, id)
		return nil
	})
}

// RemoveDeletedPast removes an item whose date has passed.
func (m *Memstore) RemoveDeletedPast(_ context.Context, id int64, now time.Time) error {
	return m.changeDeleted(id, func(d *deletedItem) error {
		if d.item.KeepUntil.After(now) {
			return store.ErrConflict
		}
		delete(m.deleted, id)
		return nil
	})
}

// ListDeletedSecrets returns every envelope kept.
func (m *Memstore) ListDeletedSecrets(_ context.Context) ([]store.DeletedSecret, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []store.DeletedSecret
	for _, d := range m.deleted {
		for _, s := range d.sealed {
			out = append(out, *s)
		}
	}
	slices.SortFunc(out, func(a, b store.DeletedSecret) int { return cmp.Compare(a.ID, b.ID) })
	return out, nil
}

// UpdateDeletedSecretEnc replaces one envelope (KEK rotation).
func (m *Memstore) UpdateDeletedSecretEnc(_ context.Context, id int64, secretEnc string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, d := range m.deleted {
		for _, s := range d.sealed {
			if s.ID == id {
				s.SecretEnc = secretEnc
				return nil
			}
		}
	}
	return store.ErrNotFound
}

// ClearCredentialRestored forgets that a credential was not checked since it
// was restored; an attachment's account is what was.
func (m *Memstore) ClearCredentialRestored(_ context.Context, credentialID int64) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.creds[credentialID]
	if !ok {
		return store.ErrNotFound
	}
	if c.SharedAccountID != nil {
		a := m.sharedAccounts[*c.SharedAccountID]
		a.RestoredAt = nil
		m.sharedAccounts[a.ID] = a
		return nil
	}
	c.RestoredAt = nil
	m.creds[credentialID] = c
	return nil
}
