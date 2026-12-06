package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/morandeirachema/pamv2/agentbroker/internal/config"
	"github.com/morandeirachema/pamv2/agentbroker/internal/store"
	"github.com/morandeirachema/pamv2/agentbroker/internal/vault"
)

// Phase 29 — KEK re-wrap. PAM_MASTER_KEY is the root of every secret PAMvMCP
// holds; rotating it means re-sealing every vault token (credentials, the keys
// under custody, stored call outcomes, retained results) under the new key,
// and doing so without ever leaving the store half-converted. The walk is the
// store's Rewrap: one transaction on PostgreSQL, nothing applied on failure in
// memory.

// rewrapResult counts what a re-wrap did.
type rewrapResult struct {
	Rewrapped int
	Kept      int
}

// rewrapAAD derives the AAD a token of this kind was sealed under from the
// item's identifiers: the same helpers the api, the broker and the tools use.
func rewrapAAD(it store.RewrapItem) (string, error) {
	switch it.Kind {
	case store.RewrapCredential:
		return store.CredentialAAD(it.TargetID, it.ID), nil
	case store.RewrapKeyMaterial:
		return store.KeyMaterialAAD(it.Name), nil
	case store.RewrapCallOutcome:
		return store.CallOutcomeAAD(it.CallID), nil
	case store.RewrapCallResult:
		return store.CallResultAAD(it.CallID, it.SessionID), nil
	}
	return "", fmt.Errorf("rewrap: unknown token kind %q", it.Kind)
}

// rewrapLabel names a token for an error message without printing it.
func rewrapLabel(it store.RewrapItem) string {
	switch it.Kind {
	case store.RewrapCredential:
		return fmt.Sprintf("credential %d (target %d)", it.ID, it.TargetID)
	case store.RewrapKeyMaterial:
		return "key material " + it.Name
	case store.RewrapCallOutcome:
		return "call outcome " + it.CallID
	case store.RewrapCallResult:
		return "retained result " + it.CallID
	}
	return it.Kind
}

// rewrap re-seals every vault token under newV. A token that already opens
// under newV is kept (a repeated or interrupted run converges); one that opens
// under oldV is re-sealed; one that opens under neither aborts the whole walk,
// and the store applies nothing.
func rewrap(ctx context.Context, st store.RewrapStore, newV, oldV *vault.Vault) (rewrapResult, error) {
	var res rewrapResult
	err := st.Rewrap(ctx, func(it store.RewrapItem) (string, error) {
		aad, err := rewrapAAD(it)
		if err != nil {
			return "", err
		}
		if _, err := newV.Decrypt(ctx, it.Token, aad); err == nil {
			res.Kept++
			return it.Token, nil
		}
		plain, err := oldV.Decrypt(ctx, it.Token, aad)
		if err != nil {
			return "", fmt.Errorf("rewrap: %s opens under neither PAM_MASTER_KEY nor PAM_MASTER_KEY_OLD; nothing was changed", rewrapLabel(it))
		}
		tok, err := newV.Encrypt(ctx, plain, aad)
		if err != nil {
			return "", err
		}
		res.Rewrapped++
		return tok, nil
	})
	if err != nil {
		return rewrapResult{}, err
	}
	return res, nil
}

// checkVault counts the tokens that do NOT open under v. It walks with the
// store's Rewrap but returns every token unchanged, so nothing is written.
func checkVault(ctx context.Context, st store.RewrapStore, v *vault.Vault) (int, error) {
	bad := 0
	// Read-only (gap G48): the check takes no row lock and writes nothing, so
	// a replica restarting during a rolling deploy never blocks the live ones.
	err := st.VaultTokens(ctx, func(it store.RewrapItem) error {
		aad, err := rewrapAAD(it)
		if err != nil {
			return err
		}
		if _, err := v.Decrypt(ctx, it.Token, aad); err != nil {
			bad++
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return bad, nil
}

// startupVaultCheck refuses to start a server whose store holds a token the
// configured master key cannot open: a credential that fails the moment an
// agent needs it is the quiet failure PAMvMCP does not have.
func startupVaultCheck(ctx context.Context, st store.RewrapStore, v *vault.Vault) error {
	bad, err := checkVault(ctx, st, v)
	if err != nil {
		return fmt.Errorf("vault check: %w", err)
	}
	if bad > 0 {
		return fmt.Errorf("vault: %d tokens do not open under PAM_MASTER_KEY; run -rewrap with PAM_MASTER_KEY_OLD", bad)
	}
	return nil
}

// runRewrap is `pam-broker -rewrap`: the same environment as the server, with
// PAM_MASTER_KEY set to the NEW key and PAM_MASTER_KEY_OLD to the one the
// tokens are sealed under today. Only this command reads PAM_MASTER_KEY_OLD.
func runRewrap() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	old := strings.TrimSpace(os.Getenv("PAM_MASTER_KEY_OLD"))
	if old == "" {
		return errors.New("PAM_MASTER_KEY_OLD is required by -rewrap: the key the tokens are sealed under today (PAM_MASTER_KEY is the new one)")
	}
	if old == cfg.MasterKey {
		return errors.New("PAM_MASTER_KEY_OLD equals PAM_MASTER_KEY; nothing to re-wrap")
	}
	newV, err := vault.New(cfg.MasterKey)
	if err != nil {
		return err
	}
	oldV, err := vault.New(old)
	if err != nil {
		return fmt.Errorf("PAM_MASTER_KEY_OLD: %w", err)
	}
	ctx := context.Background()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	res, err := rewrap(ctx, st, newV, oldV)
	if err != nil {
		return err
	}
	fmt.Printf("rewrapped: %d kept: %d\n", res.Rewrapped, res.Kept)
	return nil
}
