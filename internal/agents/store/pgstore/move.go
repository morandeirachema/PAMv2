package pgstore

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/agents/store"
	serverpg "github.com/morandeirachema/pamv2/internal/store/pgstore"
)

// Sealer opens a vault token under one AAD and seals its plaintext under
// another: what the move needs of the vault, and only that.
type Sealer interface {
	Decrypt(ctx context.Context, token, aad string) (string, error)
	Encrypt(ctx context.Context, plaintext, aad string) (string, error)
}

// inventoryMoved reports whether this schema's inventory went to the server's
// tables (MoveInventory): its targets table is gone.
func (s *Store) inventoryMoved(ctx context.Context) (bool, error) {
	var present bool
	err := s.pool.QueryRow(ctx, `SELECT to_regclass($1) IS NOT NULL`, pgx.Identifier{s.schema, "targets"}.Sanitize()).Scan(&present)
	return !present, err
}

// InventoryMoved reports whether the inventory is the server's on this
// database (PAMv2's Phase 5). Until Phase 7, pam-broker alone refused such a
// database.
func (s *Store) InventoryMoved() bool { return s.elsewhere.Load() }

// InventoryElsewhere is inventory.Over telling this store its inventory is
// the server's.
func (s *Store) InventoryElsewhere() { s.elsewhere.Store(true) }

// MoveInventory moves this program's targets, credentials and grants into the
// server's tables, once, at the agent broker's first start in pam-server
// (PAMv2's Phase 5, step 5c): one transaction, under both programs' migration
// locks. A target keeps its id where the server's table has none by that
// number, else takes a new one; a credential keeps its id where it is free
// and its target kept its own, else takes a new one and its secret is opened
// under the old ids and sealed under the new, because the AAD binds both. A
// name both inventories hold, whatever its case, stops the move, naming it.
// A token still in this program's old v1: format is sealed again as v2:,
// which is all the server's vault opens.
// The agent broker's other tables follow the ids (upstream pins, pending
// OAuth logins, pending drops), their foreign keys point at the server's
// tables, and this schema's three tables go. A database whose inventory has
// moved, or never had one, is left as it is.
func (s *Store) MoveInventory(ctx context.Context, v Sealer) error {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	for _, key := range []int64{migrationLock, serverpg.MigrationLock} {
		if _, err := conn.Exec(ctx, `SELECT pg_advisory_lock($1)`, key); err != nil {
			return err
		}
		defer func(key int64) { _, _ = conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key) }(key)
	}
	if moved, err := s.inventoryMoved(ctx); err != nil || moved {
		if moved {
			s.elsewhere.Store(true)
		}
		return err
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := moveInventory(ctx, tx, v); err != nil {
		return fmt.Errorf("pgstore: the agent broker's inventory cannot join the server's: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.elsewhere.Store(true)
	return nil
}

func moveInventory(ctx context.Context, tx pgx.Tx, v Sealer) error {
	// A name both hold stops the move.
	rows, err := tx.Query(ctx, `SELECT b.name FROM targets b
		WHERE EXISTS (SELECT 1 FROM public.targets p WHERE lower(p.name) = lower(b.name)) ORDER BY b.name`)
	if err != nil {
		return err
	}
	both, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(both) > 0 {
		return fmt.Errorf("the server already holds targets named %s: rename one of each, then start again (deploy/UPGRADING.md, Phase 5)", strings.Join(both, ", "))
	}

	// A new id comes from the server's sequence, moved first past every id
	// either table holds and past any it already handed out, so that it can
	// meet neither a server row nor an id kept from this schema.
	for _, table := range []string{"targets", "credentials"} {
		seq := `pg_get_serial_sequence('public.` + table + `', 'id')`
		if _, err := tx.Exec(ctx, `SELECT setval(`+seq+`, GREATEST(
				(SELECT COALESCE(max(id), 0) FROM public.`+table+`), (SELECT COALESCE(max(id), 0) FROM `+table+`),
				COALESCE(pg_sequence_last_value(`+seq+`::regclass), 0), 1))`); err != nil {
			return err
		}
	}

	// Targets: the server's protocol for the agent broker's kind, and the
	// operating system an ssh or winrm target implies.
	targetIDs := map[int64]int64{}
	rows, err = tx.Query(ctx, `SELECT id FROM targets ORDER BY id`)
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range ids {
		var newID int64
		if err := tx.QueryRow(ctx, `SELECT CASE WHEN EXISTS (SELECT 1 FROM public.targets WHERE id = $1)
			THEN nextval(pg_get_serial_sequence('public.targets', 'id')) ELSE $1 END`, id).Scan(&newID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.targets (id, name, host, port, os_type, protocol, database, url, allow, ca,
				user_login, created_at, disabled_at, disabled_by, disabled_reason)
			SELECT $2, name, host, port,
			       CASE kind WHEN 'ssh' THEN 'linux' WHEN 'winrm' THEN 'windows' ELSE '' END,
			       CASE kind WHEN 'k8s' THEN 'kubernetes' ELSE kind END,
			       database, url, allow, ca, user_login, created_at, disabled_at, disabled_by, disabled_reason
			  FROM targets WHERE id = $1`, id, newID); err != nil {
			return err
		}
		targetIDs[id] = newID
	}

	// Credentials, re-sealed where an id their AAD binds changed.
	type cred struct {
		id, target int64
		enc        string
	}
	rows, err = tx.Query(ctx, `SELECT id, target_id, secret_enc FROM credentials ORDER BY id`)
	if err != nil {
		return err
	}
	creds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (cred, error) {
		var c cred
		err := r.Scan(&c.id, &c.target, &c.enc)
		return c, err
	})
	if err != nil {
		return err
	}
	credIDs := map[int64]int64{}
	for _, c := range creds {
		newT := targetIDs[c.target]
		var newC int64
		if err := tx.QueryRow(ctx, `SELECT CASE WHEN $2 OR EXISTS (SELECT 1 FROM public.credentials WHERE id = $1)
			THEN nextval(pg_get_serial_sequence('public.credentials', 'id')) ELSE $1 END`, c.id, newT != c.target).Scan(&newC); err != nil {
			return err
		}
		// Sealed again where an id the AAD binds changed, and where the token
		// is still this program's old v1: format, which only its vault opens:
		// the server's opens v2: only.
		enc := c.enc
		if enc != "" && (newT != c.target || newC != c.id || strings.HasPrefix(enc, "v1:")) {
			if v == nil {
				return errors.New("a credential's ids change, and its secret cannot be re-sealed without the vault")
			}
			plain, err := v.Decrypt(ctx, c.enc, store.CredentialAAD(c.target, c.id))
			if err != nil {
				return fmt.Errorf("credential %d does not open under its ids: %w", c.id, err)
			}
			if enc, err = v.Encrypt(ctx, plain, store.CredentialAAD(newT, newC)); err != nil {
				return err
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO public.credentials (id, target_id, username, secret_type, secret_enc, created_at, rotated_at,
				header_name, token_url, client_id, scope, public_key, template, revoke_url, oauth_resource,
				for_user, for_user_issuer, connected_at, auth_issuer, registration, scope_challenge, client_auth)
			SELECT $2, $3, username, kind, $4, created_at, rotated_at,
			       header_name, token_url, client_id, scope, public_key, template, revoke_url, oauth_resource,
			       for_user, for_user_issuer, connected_at, auth_issuer, registration, scope_challenge, client_auth
			  FROM credentials WHERE id = $1`, c.id, newC, newT, enc); err != nil {
			return err
		}
		credIDs[c.id] = newC
	}

	// Grants, as grants to agents.
	rows, err = tx.Query(ctx, `SELECT id, target_id FROM target_grants ORDER BY id`)
	if err != nil {
		return err
	}
	grants, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([2]int64, error) {
		var g [2]int64
		err := r.Scan(&g[0], &g[1])
		return g, err
	})
	if err != nil {
		return err
	}
	for _, g := range grants {
		if _, err := tx.Exec(ctx, `INSERT INTO public.target_grants (target_id, subject_type, subject, expires_at, created_by,
				justification, namespaces, last_used_at, created_at)
			SELECT $2, 'agent', agent, expires_at, granted_by, justification, namespaces, last_used_at, created_at
			  FROM target_grants WHERE id = $1`, g[0], targetIDs[g[1]]); err != nil {
			return err
		}
	}

	// The agent broker's other tables point at the server's tables: their
	// foreign keys go first, they follow the ids that changed, and the keys
	// come back on the server's tables.
	rows, err = tx.Query(ctx, `SELECT c.conrelid::regclass::text, c.conname, pg_get_constraintdef(c.oid), c.confrelid::regclass::text
		  FROM pg_constraint c
		 WHERE c.contype = 'f' AND c.confrelid IN ('targets'::regclass, 'credentials'::regclass)
		   AND c.conrelid NOT IN ('targets'::regclass, 'credentials'::regclass, 'target_grants'::regclass)`)
	if err != nil {
		return err
	}
	fks, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) ([4]string, error) {
		var f [4]string
		err := r.Scan(&f[0], &f[1], &f[2], &f[3])
		return f, err
	})
	if err != nil {
		return err
	}
	for _, f := range fks {
		if _, err := tx.Exec(ctx, `ALTER TABLE `+f[0]+` DROP CONSTRAINT `+pgx.Identifier{f[1]}.Sanitize()); err != nil {
			return err
		}
	}
	for old, id := range targetIDs {
		if old == id {
			continue
		}
		for _, q := range []string{`UPDATE upstream_pins SET target_id = $2 WHERE target_id = $1`, `UPDATE pending_drops SET target_id = $2 WHERE target_id = $1`} {
			if _, err := tx.Exec(ctx, q, old, id); err != nil {
				return err
			}
		}
	}
	for old, id := range credIDs {
		if old == id {
			continue
		}
		for _, q := range []string{`UPDATE oauth_logins SET credential_id = $2 WHERE credential_id = $1`, `UPDATE pending_drops SET credential_id = $2 WHERE credential_id = $1`} {
			if _, err := tx.Exec(ctx, q, old, id); err != nil {
				return err
			}
		}
	}
	for _, f := range fks {
		table, name, def, refers := f[0], f[1], f[2], f[3]
		def = strings.Replace(def, "REFERENCES "+refers+"(", "REFERENCES public."+refers+"(", 1)
		if _, err := tx.Exec(ctx, `ALTER TABLE `+table+` ADD CONSTRAINT `+pgx.Identifier{name}.Sanitize()+` `+def); err != nil {
			return err
		}
	}
	_, err = tx.Exec(ctx, `DROP TABLE target_grants, credentials, targets`)
	return err
}
