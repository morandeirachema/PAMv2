package pgstore

import (
	"context"
	"errors"
	"time"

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

const sshKeyRemovalCols = `r.id, r.target_id, t.name, r.account, r.file, r.fingerprint, r.reason, r.requested_by, r.requested_at,
	r.decided_by, r.decided_at, r.state, r.result, r.finished_at`

func scanSSHKeyRemoval(row pgx.Row) (store.SSHKeyRemoval, error) {
	var r store.SSHKeyRemoval
	err := row.Scan(&r.ID, &r.TargetID, &r.Target, &r.Account, &r.File, &r.Fingerprint, &r.Reason, &r.RequestedBy, &r.RequestedAt,
		&r.DecidedBy, &r.DecidedAt, &r.State, &r.Result, &r.FinishedAt)
	return r, err
}

// CreateSSHKeyRemoval inserts a pending removal; the open index makes a
// second open removal of the same key from the same file ErrConflict.
func (s *PGStore) CreateSSHKeyRemoval(ctx context.Context, r *store.SSHKeyRemoval) error {
	err := s.pool.QueryRow(ctx, `WITH r AS (
		INSERT INTO ssh_key_removals (target_id, account, file, fingerprint, reason, requested_by)
		VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, requested_at, target_id)
		SELECT r.id, r.requested_at, t.name FROM r JOIN targets t ON t.id = r.target_id`,
		r.TargetID, r.Account, r.File, r.Fingerprint, r.Reason, r.RequestedBy).Scan(&r.ID, &r.RequestedAt, &r.Target)
	switch pgCode(err) {
	case pgForeignKeyViolation:
		return store.ErrNotFound
	case pgUniqueViolation:
		return store.ErrConflict
	}
	if err != nil {
		return err
	}
	r.State, r.DecidedBy, r.DecidedAt, r.Result, r.FinishedAt = store.SSHKeyRemovalPending, "", nil, "", nil
	return nil
}

// GetSSHKeyRemoval returns one removal.
func (s *PGStore) GetSSHKeyRemoval(ctx context.Context, id int64) (*store.SSHKeyRemoval, error) {
	r, err := scanSSHKeyRemoval(s.pool.QueryRow(ctx, `SELECT `+sshKeyRemovalCols+`
		FROM ssh_key_removals r JOIN targets t ON t.id = r.target_id WHERE r.id = $1`, id))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &r, nil
}

// ListSSHKeyRemovals returns every removal, newest first.
func (s *PGStore) ListSSHKeyRemovals(ctx context.Context) ([]store.SSHKeyRemoval, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sshKeyRemovalCols+`
		FROM ssh_key_removals r JOIN targets t ON t.id = r.target_id ORDER BY r.id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.SSHKeyRemoval, error) { return scanSSHKeyRemoval(row) })
}

// DecideSSHKeyRemoval approves or refuses a pending removal, in one
// conditional update.
func (s *PGStore) DecideSSHKeyRemoval(ctx context.Context, id int64, decider string, approve bool, now time.Time) error {
	state := store.SSHKeyRemovalRefused
	if approve {
		state = store.SSHKeyRemovalApproved
	}
	tag, err := s.pool.Exec(ctx, `UPDATE ssh_key_removals SET state = $2, decided_by = $3, decided_at = $4
		WHERE id = $1 AND state = 'pending'`, id, state, decider, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return s.sshKeyRemovalMissing(ctx, id)
	}
	return nil
}

// FinishSSHKeyRemoval records what an approved removal did.
func (s *PGStore) FinishSSHKeyRemoval(ctx context.Context, id int64, state, result string, now time.Time) error {
	if state != store.SSHKeyRemovalRemoved && state != store.SSHKeyRemovalFailed {
		return store.ErrConflict
	}
	tag, err := s.pool.Exec(ctx, `UPDATE ssh_key_removals SET state = $2, result = $3, finished_at = $4
		WHERE id = $1 AND state = 'approved'`, id, state, result, now.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return s.sshKeyRemovalMissing(ctx, id)
	}
	return nil
}

// sshKeyRemovalMissing is ErrNotFound for a removal that is not there and
// ErrConflict for one in another state.
func (s *PGStore) sshKeyRemovalMissing(ctx context.Context, id int64) error {
	var one int
	err := s.pool.QueryRow(ctx, `SELECT 1 FROM ssh_key_removals WHERE id = $1`, id).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return store.ErrConflict
}
