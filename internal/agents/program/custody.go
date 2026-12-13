package program

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/agents/config"
	"github.com/morandeirachema/pamv2/internal/agents/store"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"github.com/morandeirachema/pamv2/internal/vault"
)

// Names of the long-lived keys held under custody in the store.
const (
	custodyHMACKey  = "audit_hmac_key"
	custodySignSeed = "audit_sign_seed"
	// custodyHMACKeyBefore is this program's chain key carried into a
	// server's database (PAMv2's Phase 15): there the server's trail keeps its
	// own key under custodyHMACKey, so the chain this program wrote before it
	// joined is verified under this one. Absent, it is the key in custody.
	custodyHMACKeyBefore = "audit_hmac_key_before"
)

// beforeChainKey is the key the chain this program kept until the join is
// verified under: the carried key when one is in custody
// (custodyHMACKeyBefore, put there by -carry-chain-key before a move into a
// server's database), and current otherwise.
func beforeChainKey(ctx context.Context, st store.KeyMaterialStore, v *vault.Vault, current []byte) ([]byte, error) {
	sealed, err := st.GetKeyMaterial(ctx, custodyHMACKeyBefore)
	if errors.Is(err, store.ErrNotFound) {
		return current, nil
	}
	if err != nil {
		return nil, fmt.Errorf("custody: %w", err)
	}
	plain, err := v.Decrypt(ctx, sealed, store.KeyMaterialAAD(custodyHMACKeyBefore))
	if err != nil {
		return nil, fmt.Errorf("custody: cannot open %s (wrong KEK, or run -rewrap?): %w", custodyHMACKeyBefore, err)
	}
	return auditchain.ParseKeyText(plain)
}

// CarryChainKey is pam-server -carry-chain-key (PAMv2's Phase 15), run in the
// agent broker's environment on its own database before it moves beside a
// server's (deploy/UPGRADING.md, Phase 7, step 4): it seals this program's
// chain key a second time, under custodyHMACKeyBefore, a name the server's
// database does not hold, so the row can be copied across and the chain from
// before the move verified there. It reads and writes the key table alone
// (public.key_material, where the agent broker's keys are since PAMv2's
// Phase 3) and migrates nothing, so it runs on a database whose people have
// not merged. A second run changes nothing.
func CarryChainKey() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	if cfg.DatabaseURL == "" || cfg.DatabaseURL == "memory" {
		return errors.New("-carry-chain-key needs PAM_DATABASE_URL to name the agent broker's PostgreSQL database")
	}
	v, err := BuildVault(cfg)
	if err != nil {
		return err
	}
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer conn.Close(ctx)
	msg, err := carryChainKey(ctx, keyTable{conn}, v)
	if err != nil {
		return err
	}
	fmt.Println(msg)
	return nil
}

// keyTable is public.key_material over one connection, for CarryChainKey.
type keyTable struct{ conn *pgx.Conn }

func (k keyTable) GetKeyMaterial(ctx context.Context, name string) (string, error) {
	var v string
	err := k.conn.QueryRow(ctx, `SELECT value FROM public.key_material WHERE name = $1`, name).Scan(&v)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", store.ErrNotFound
	}
	return v, err
}

func (k keyTable) PutKeyMaterial(ctx context.Context, name, value string) error {
	tag, err := k.conn.Exec(ctx, `INSERT INTO public.key_material (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`, name, value)
	if err == nil && tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return err
}

// chainKeyStore is what carrying the chain key reads and writes.
type chainKeyStore interface {
	GetKeyMaterial(ctx context.Context, name string) (string, error)
	PutKeyMaterial(ctx context.Context, name, value string) error
}

// carryChainKey is CarryChainKey over a store and a vault.
func carryChainKey(ctx context.Context, st chainKeyStore, v *vault.Vault) (string, error) {
	sealed, err := st.GetKeyMaterial(ctx, custodyHMACKey)
	if errors.Is(err, store.ErrNotFound) {
		return "", errors.New("this database holds no chain key (" + custodyHMACKey + "): nothing to carry")
	}
	if err != nil {
		return "", err
	}
	plain, err := v.Decrypt(ctx, sealed, store.KeyMaterialAAD(custodyHMACKey))
	if err != nil {
		return "", fmt.Errorf("custody: cannot open %s (wrong KEK or PAM_MASTER_KEY?): %w", custodyHMACKey, err)
	}
	if prev, err := st.GetKeyMaterial(ctx, custodyHMACKeyBefore); err == nil {
		got, err := v.Decrypt(ctx, prev, store.KeyMaterialAAD(custodyHMACKeyBefore))
		if err != nil || subtle.ConstantTimeCompare([]byte(got), []byte(plain)) != 1 {
			return "", fmt.Errorf("%s is already in custody and is not this chain's key: refusing to replace it", custodyHMACKeyBefore)
		}
		return "kept: " + custodyHMACKeyBefore + " already holds this chain's key", nil
	}
	carried, err := v.Encrypt(ctx, plain, store.KeyMaterialAAD(custodyHMACKeyBefore))
	if err != nil {
		return "", err
	}
	if err := st.PutKeyMaterial(ctx, custodyHMACKeyBefore, carried); err != nil {
		return "", err
	}
	return "carried: the chain key is also " + custodyHMACKeyBefore + "; copy that row of key_material with the agent broker's schema (deploy/UPGRADING.md, Phase 7, step 4)", nil
}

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
				return "", fmt.Errorf("custody: cannot open %s (wrong KEK or PAM_MASTER_KEY?): %w", name, err)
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
