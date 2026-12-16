package pgstore

import (
	"context"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// ReplaceSSHKeyScan stores a target's scan and keys in place of the old, in
// one transaction.
func (s *PGStore) ReplaceSSHKeyScan(ctx context.Context, scan store.SSHKeyScan, keys []store.DiscoveredSSHKey) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	unreadable := scan.Unreadable
	if unreadable == nil {
		unreadable = []string{}
	}
	_, err = tx.Exec(ctx, `INSERT INTO ssh_key_scans (target_id, scanned_at, credential_id, unreadable, partial, bad_lines)
		VALUES ($1, $2, $3, $4, $5, $6)
		ON CONFLICT (target_id) DO UPDATE SET scanned_at = EXCLUDED.scanned_at, credential_id = EXCLUDED.credential_id,
		  unreadable = EXCLUDED.unreadable, partial = EXCLUDED.partial, bad_lines = EXCLUDED.bad_lines`,
		scan.TargetID, scan.ScannedAt.UTC(), scan.CredentialID, unreadable, scan.Partial, scan.BadLines)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM discovered_ssh_keys WHERE target_id = $1`, scan.TargetID); err != nil {
		return err
	}
	for _, k := range keys {
		if _, err := tx.Exec(ctx, `INSERT INTO discovered_ssh_keys
			(target_id, account, privileged, file, fingerprint, key_type, bits, options, comment, from_limited, command_limited, cert_authority, managed)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)`,
			scan.TargetID, k.Account, k.Privileged, k.File, k.Fingerprint, k.KeyType, k.Bits, k.Options, k.Comment,
			k.From, k.Command, k.CertAuthority, k.Managed); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ListSSHKeyScans returns every target's latest scan, by target id.
func (s *PGStore) ListSSHKeyScans(ctx context.Context) ([]store.SSHKeyScan, error) {
	rows, err := s.pool.Query(ctx, `SELECT s.target_id, t.name, s.scanned_at, s.credential_id, s.unreadable, s.partial, s.bad_lines
		FROM ssh_key_scans s JOIN targets t ON t.id = s.target_id ORDER BY s.target_id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.SSHKeyScan, error) {
		var sc store.SSHKeyScan
		err := row.Scan(&sc.TargetID, &sc.Target, &sc.ScannedAt, &sc.CredentialID, &sc.Unreadable, &sc.Partial, &sc.BadLines)
		return sc, err
	})
}

// ListDiscoveredSSHKeys returns one target's keys, or all, by target then id.
func (s *PGStore) ListDiscoveredSSHKeys(ctx context.Context, targetID int64) ([]store.DiscoveredSSHKey, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, target_id, account, privileged, file, fingerprint, key_type, bits, options, comment,
		from_limited, command_limited, cert_authority, managed FROM discovered_ssh_keys
		WHERE $1 <= 0 OR target_id = $1 ORDER BY target_id, id`, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.DiscoveredSSHKey, error) {
		var k store.DiscoveredSSHKey
		err := row.Scan(&k.ID, &k.TargetID, &k.Account, &k.Privileged, &k.File, &k.Fingerprint, &k.KeyType, &k.Bits, &k.Options,
			&k.Comment, &k.From, &k.Command, &k.CertAuthority, &k.Managed)
		return k, err
	})
}
