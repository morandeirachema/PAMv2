package memstore

import (
	"context"
	"maps"
	"slices"

	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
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
	for _, callID := range slices.Sorted(maps.Keys(m.results)) {
		r := m.results[callID]
		if err := visit(store.RewrapItem{Kind: store.RewrapCallResult, CallID: callID, SessionID: r.SessionID, Token: r.Sealed}); err != nil {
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
		case store.RewrapCallResult:
			r := m.results[ch.item.CallID]
			r.Sealed = ch.token
			m.results[ch.item.CallID] = r
		}
	}
	return nil
}

// VaultTokens copies the tokens under the lock and visits them after it is
// released, so fn (a vault decryption per token) never holds the store.
func (m *Memstore) VaultTokens(_ context.Context, fn func(item store.RewrapItem) error) error {
	m.mu.Lock()
	var items []store.RewrapItem
	for _, c := range sortedByID(m.creds, func(c store.Credential) int64 { return c.ID }) {
		items = append(items, store.RewrapItem{Kind: store.RewrapCredential, TargetID: c.TargetID, ID: c.ID, Token: c.SecretEnc})
	}
	for _, name := range slices.Sorted(maps.Keys(m.keyMaterial)) {
		items = append(items, store.RewrapItem{Kind: store.RewrapKeyMaterial, Name: name, Token: m.keyMaterial[name]})
	}
	for _, callID := range slices.Sorted(maps.Keys(m.outcomes)) {
		items = append(items, store.RewrapItem{Kind: store.RewrapCallOutcome, CallID: callID, Token: m.outcomes[callID].sealed})
	}
	for _, callID := range slices.Sorted(maps.Keys(m.results)) {
		r := m.results[callID]
		items = append(items, store.RewrapItem{Kind: store.RewrapCallResult, CallID: callID, SessionID: r.SessionID, Token: r.Sealed})
	}
	m.mu.Unlock()
	for _, it := range items {
		if it.Token == "" {
			continue
		}
		if err := fn(it); err != nil {
			return err
		}
	}
	return nil
}
