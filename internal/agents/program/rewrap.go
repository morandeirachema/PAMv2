package program

import (
	"context"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/agents/store/pgstore"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// Re-wrap (Phase 29; PAMv2's Phase 2). Every secret this program holds is a
// vault token: credentials, the keys under custody, stored call outcomes and
// retained results. -rewrap re-seals them without ever leaving the store half
// converted: the walk is the store's Rewrap, one transaction on PostgreSQL,
// nothing applied on failure in memory. It does two jobs, as pam-server's
// -rotate-kek does the second for the server:
//
//   - it converts the v1: tokens this program sealed before PAMv2's Phase 2 into
//     v2:, under the KEK in use;
//   - with PAM_NEW_KEK_PROVIDER or PAM_NEW_MASTER_KEY set, it moves every token to
//     that new KEK, any provider to any provider.

// rewrapResult counts what a re-wrap did.
type rewrapResult struct {
	Converted int // v1: tokens re-sealed as v2:
	Rewrapped int // v2: tokens moved to the new KEK
	Kept      int // v2: tokens that already open under it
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

// rewrap re-seals every vault token under to. A v2: token that already opens
// under to is kept, so a repeated or interrupted run converges; any other token
// that opens under from (a v1: one, or a v2: one under the KEK being retired) is
// sealed again as v2: under to; one that opens under neither aborts the whole
// walk, and the store applies nothing. to and from may be the same vault: that
// converts v1: tokens and moves nothing.
func rewrap(ctx context.Context, st store.RewrapStore, to, from *vault.Vault) (rewrapResult, error) {
	var res rewrapResult
	err := st.Rewrap(ctx, func(it store.RewrapItem) (string, error) {
		aad, err := rewrapAAD(it)
		if err != nil {
			return "", err
		}
		current := vault.IsCurrent(it.Token)
		if current {
			if _, err := to.Decrypt(ctx, it.Token, aad); err == nil {
				res.Kept++
				return it.Token, nil
			}
		}
		plain, err := from.Decrypt(ctx, it.Token, aad)
		if err != nil {
			return "", fmt.Errorf("rewrap: %s opens under neither the KEK in use nor the new one; nothing was changed", rewrapLabel(it))
		}
		tok, err := to.Encrypt(ctx, plain, aad)
		if err != nil {
			return "", err
		}
		if current {
			res.Rewrapped++
		} else {
			res.Converted++
		}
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
// configured KEK cannot open: a credential that fails the moment an agent
// needs it is the quiet failure this program does not have.
func startupVaultCheck(ctx context.Context, st store.RewrapStore, v *vault.Vault) error {
	bad, err := checkVault(ctx, st, v)
	if err != nil {
		return fmt.Errorf("vault check: %w", err)
	}
	if bad > 0 {
		return fmt.Errorf("vault: %d tokens do not open under the configured KEK; set PAM_KEK_* and PAM_MASTER_KEY to the KEK they are sealed under (a v1: token needs the PAM_MASTER_KEY it was sealed with), or finish a rotation with -rewrap. In a database shared with the server both programs hold key material in one table, so they use one KEK", bad)
	}
	return nil
}

// RunRewrap is `pam-server -rewrap` (pam-broker's until PAMv2's Phase 7), in
// the same environment as the server.
// Alone, it converts v1: tokens under the KEK in use. With PAM_NEW_KEK_PROVIDER
// or PAM_NEW_MASTER_KEY it rotates to that KEK, read as pam-server -rotate-kek
// reads it; then point PAM_KEK_* and PAM_MASTER_KEY at the new KEK and restart.
func RunRewrap() error {
	if os.Getenv("PAM_MASTER_KEY_OLD") != "" {
		return errors.New("PAM_MASTER_KEY_OLD is no longer read: -rewrap moves from the KEK in use (PAM_KEK_*, PAM_MASTER_KEY) to the one in PAM_NEW_KEK_* and PAM_NEW_MASTER_KEY, as pam-server -rotate-kek does (deploy/UPGRADING.md)")
	}
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	from, err := BuildVault(cfg)
	if err != nil {
		return err
	}
	to := from
	newOpts := vault.KEKOptionsFromEnv("NEW_")
	rotating := os.Getenv("PAM_NEW_KEK_PROVIDER") != "" || newOpts.MasterKey != ""
	if rotating {
		if newOpts.Provider == "local" && newOpts.MasterKey == "" {
			return errors.New("PAM_NEW_MASTER_KEY is required for a local new KEK (generate one with -genkey), or set PAM_NEW_KEK_PROVIDER")
		}
		kek, err := vault.NewKEK(newOpts)
		if err != nil {
			return fmt.Errorf("new KEK: %w", err)
		}
		to = vault.NewWithKEK(kek)
	}
	ctx := context.Background()
	st, err := OpenStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	res, err := rewrap(ctx, st, to, from)
	if err != nil {
		return err
	}
	fmt.Printf("converted: %d rewrapped: %d kept: %d\n", res.Converted, res.Rewrapped, res.Kept)
	if rotating {
		fmt.Printf("now point PAM_KEK_* and PAM_MASTER_KEY at the new KEK (%s) and restart\n", to.KEKID())
	}
	return nil
}

// RotationWalk is the agent broker's half of pam-server -rotate-kek (PAMv2's
// Phase 14, finding DN): -rewrap's walk over this program's tables in schema
// (its call outcomes, retained results, any credential and key it holds), from
// the KEK in use (from, which reads v1: tokens when it was built with
// ReadsV1) to the new one, in one transaction; then every token is checked
// under the new KEK, and a token that does not open there is an error, so the
// rotation is not reported finished while this half holds one. It changes
// nothing in a database where this program has no tables: the caller asks
// first (pgstore.HasTables).
func RotationWalk(ctx context.Context, dbURL, schema string, to, from *vault.Vault) (converted, rewrapped, kept int, err error) {
	octx, cancel := context.WithTimeout(ctx, 30*time.Second)
	st, err := pgstore.OpenIn(octx, dbURL, schema)
	cancel()
	if err != nil {
		return 0, 0, 0, fmt.Errorf("the agent broker's store: %w", err)
	}
	defer st.Close()
	res, err := rewrap(ctx, st, to, from)
	if err != nil {
		return 0, 0, 0, err
	}
	bad, err := checkVault(ctx, st, to)
	if err != nil {
		return 0, 0, 0, fmt.Errorf("the agent broker's tokens, checked: %w", err)
	}
	if bad > 0 {
		return res.Converted, res.Rewrapped, res.Kept, fmt.Errorf("%d of the agent broker's tokens still do not open under the new KEK", bad)
	}
	return res.Converted, res.Rewrapped, res.Kept, nil
}
