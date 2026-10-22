package memstore

import (
	"context"
	"maps"
	"slices"

	"github.com/morandeirachema/pamvmcp/internal/store"
)

// Rewrap walks every vault token under the lock and applies the replacements
// only once every call to fn has succeeded, so an error leaves the store as it
// was: the same all-or-nothing contract pgstore gets from a transaction.
func (m *Memstore) Rewrap(_ context.Context, fn func(item store.RewrapItem) (string, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	type change struct {
		item  store.RewrapItem
		token string
	}
	var changes []change
	visit := func(item store.RewrapItem) error {
		if item.Token == "" {
			return nil
		}
		tok, err := fn(item)
		if err != nil {
			return err
		}
		if tok != item.Token {
			changes = append(changes, change{item, tok})
		}
		return nil
	}
	for _, c := range sortedByID(m.creds, func(c store.Credential) int64 { return c.ID }) {
		if err := visit(store.RewrapItem{Kind: store.RewrapCredential, TargetID: c.TargetID, ID: c.ID, Token: c.SecretEnc}); err != nil {
			return err
		}
	}
	for _, name := range slices.Sorted(maps.Keys(m.keyMaterial)) {
		if err := visit(store.RewrapItem{Kind: store.RewrapKeyMaterial, Name: name, Token: m.keyMaterial[name]}); err != nil {
			return err
		}
	}
	for _, callID := range slices.Sorted(maps.Keys(m.outcomes)) {
		if err := visit(store.RewrapItem{Kind: store.RewrapCallOutcome, CallID: callID, Token: m.outcomes[callID].sealed}); err != nil {
			return err
		}
	}
	for _, ch := range changes {
		switch ch.item.Kind {
		case store.RewrapCredential:
			c := m.creds[ch.item.ID]
			c.SecretEnc = ch.token
			m.creds[ch.item.ID] = c
		case store.RewrapKeyMaterial:
			m.keyMaterial[ch.item.Name] = ch.token
		case store.RewrapCallOutcome:
			o := m.outcomes[ch.item.CallID]
			o.sealed = ch.token
			m.outcomes[ch.item.CallID] = o
		}
	}
	return nil
}
