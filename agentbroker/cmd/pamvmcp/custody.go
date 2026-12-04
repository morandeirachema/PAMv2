package main

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/morandeirachema/pamv2/agentbroker/internal/auditchain"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// Names of the long-lived keys held under custody in the store.
const (
	custodyHMACKey  = "audit_hmac_key"
	custodySignSeed = "audit_sign_seed"
)

// loadChainKeys returns the audit chain's HMAC key and head signer. Both are
// held under shared custody: sealed by the vault into the store's key material
// so every replica converges on the same chain key and signer, and a restart
// does not start a new, unverifiable chain. An explicit PAM_AUDIT_HMAC_KEY wins
// and is written through to custody; one that disagrees with custody refuses to
// start, because a key that forks the chain would make honest history read as
// tampering.
func loadChainKeys(ctx context.Context, st store.KeyMaterialStore, v *vault.Vault, explicitHMAC string) ([]byte, ed25519.PrivateKey, error) {
	hmacText, err := custody(ctx, st, v, custodyHMACKey, explicitHMAC, auditchain.GenerateKeyText)
	if err != nil {
		return nil, nil, err
	}
	key, err := auditchain.ParseKeyText(hmacText)
	if err != nil {
		return nil, nil, err
	}
	seedText, err := custody(ctx, st, v, custodySignSeed, "", auditchain.GenerateSignSeedText)
	if err != nil {
		return nil, nil, err
	}
	signKey, err := auditchain.ParseSignSeedText(seedText)
	if err != nil {
		return nil, nil, err
	}
	return key, signKey, nil
}

// custody returns the plaintext of the named key, creating it (from explicit
// or gen) when absent. The store's insert-if-absent makes a race between two
// replicas safe: the loser re-reads the winner's key.
func custody(ctx context.Context, st store.KeyMaterialStore, v *vault.Vault, name, explicit string, gen func() (string, error)) (string, error) {
	for attempt := 0; attempt < 2; attempt++ {
		sealed, err := st.GetKeyMaterial(ctx, name)
		switch {
		case err == nil:
			plain, err := v.Decrypt(ctx, sealed, store.KeyMaterialAAD(name))
			if err != nil {
				return "", fmt.Errorf("custody: cannot open %s (wrong PAM_MASTER_KEY?): %w", name, err)
			}
			if explicit != "" && subtle.ConstantTimeCompare([]byte(explicit), []byte(plain)) != 1 {
				return "", fmt.Errorf("custody: the explicit value for %s disagrees with the key under custody; refusing to fork the audit chain", name)
			}
			return plain, nil
		case errors.Is(err, store.ErrNotFound):
			val := explicit
			if val == "" {
				if val, err = gen(); err != nil {
					return "", err
				}
			}
			sealed, err := v.Encrypt(ctx, val, store.KeyMaterialAAD(name))
			if err != nil {
				return "", err
			}
			if err := st.PutKeyMaterial(ctx, name, sealed); err != nil {
				if errors.Is(err, store.ErrConflict) {
					continue // another replica won; read theirs
				}
				return "", err
			}
			return val, nil
		default:
			return "", fmt.Errorf("custody: %w", err)
		}
	}
	return "", errors.New("custody: could not converge on " + name)
}
