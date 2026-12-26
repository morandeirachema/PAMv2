package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// RotateCredentialSecret replaces the encrypted secret, stamps rotated_at, and
// clears any DoubleLock — the password-derived DoubleLockEnc now seals a
// stale secret and the password to reseal a new one isn't available here;
// ErrNotFound if absent. In the same transaction it writes the notices the
// rotation owes (PAMv2's Phase 26).
func (s *PGStore) RotateCredentialSecret(ctx context.Context, id int64, secretEnc string, rotatedAt time.Time) error {
	return s.inRotation(ctx, id, rotatedAt, func(tx pgx.Tx, acct *int64) error {
		// A rotation through any attachment rotates the account, once for
		// every target that holds it (PAMv2's Phase 18).
		if acct != nil {
			_, err := tx.Exec(ctx, `UPDATE shared_accounts SET secret_enc = $1, rotated_at = $2, restored_at = NULL WHERE id = $3`, secretEnc, rotatedAt.UTC(), *acct)
			return err
		}
		_, err := tx.Exec(ctx,
			`UPDATE credentials SET secret_enc = $1, rotated_at = $2, restored_at = NULL, double_lock_holder = '', double_lock_verifier = '', double_lock_enc = '' WHERE id = $3`,
			secretEnc, rotatedAt.UTC(), id)
		return err
	})
}

// SwapCredentialSecret is RotateCredentialSecret as a compare-and-swap on the
// envelope the rotation opened: ErrConflict when it is no longer the one
// stored, so a rotation on the target that never reached the vault is never
// written over a newer one. The notices are written with it, as above.
func (s *PGStore) SwapCredentialSecret(ctx context.Context, id int64, oldEnc, newEnc string, at time.Time) error {
	return s.inRotation(ctx, id, at, func(tx pgx.Tx, acct *int64) error {
		var err error
		var n int64
		if acct != nil {
			// An attachment swaps its account's envelope, once for every
			// target that holds it (PAMv2's Phase 18).
			tag, xerr := tx.Exec(ctx, `UPDATE shared_accounts SET secret_enc = $3, rotated_at = $4, restored_at = NULL WHERE id = $1 AND secret_enc = $2`,
				*acct, oldEnc, newEnc, at.UTC())
			n, err = tag.RowsAffected(), xerr
		} else {
			tag, xerr := tx.Exec(ctx,
				`UPDATE credentials SET secret_enc = $3, rotated_at = $4, restored_at = NULL, double_lock_holder = '', double_lock_verifier = '', double_lock_enc = ''
				  WHERE id = $1 AND secret_enc = $2`, id, oldEnc, newEnc, at.UTC())
			n, err = tag.RowsAffected(), xerr
		}
		if err != nil {
			return err
		}
		if n == 0 {
			return store.ErrConflict // the credential exists: inRotation read it
		}
		return nil
	})
}

// inRotation runs a rotation's write and the notices it owes in one
// transaction: either the vault holds the new secret and the notices are
// there to be sent, or neither. write is given the shared account the
// credential attaches, or nil.
func (s *PGStore) inRotation(ctx context.Context, id int64, at time.Time, write func(tx pgx.Tx, acct *int64) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	var acct *int64
	err = tx.QueryRow(ctx, `SELECT shared_account_id FROM credentials WHERE id = $1 FOR UPDATE`, id).Scan(&acct)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if err := write(tx, acct); err != nil {
		return err
	}
	if err := noteRotation(ctx, tx, id, acct, at); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// noteRotation writes one notice for each subscription that covers the target
// of the rotated credential and, for a shared account, the same for every
// target that attaches it. A deployment with no subscription writes nothing
// and reads one empty table.
func noteRotation(ctx context.Context, tx pgx.Tx, id int64, acct *int64, at time.Time) error {
	if store.RotationUntold(ctx) {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT `+rotationSubCols+` FROM rotation_subscriptions ORDER BY id`)
	if err != nil {
		return err
	}
	subs, err := pgx.CollectRows(rows, scanRotationSub)
	if err != nil || len(subs) == 0 {
		return err
	}
	type rotated struct {
		credID, targetID                int64
		username, target, labels, share string
	}
	const cols = `c.id, c.username, t.id, t.name, t.labels`
	var q pgx.Rows
	if acct != nil {
		q, err = tx.Query(ctx, `SELECT `+cols+`, a.name FROM credentials c JOIN targets t ON t.id = c.target_id
			JOIN shared_accounts a ON a.id = c.shared_account_id WHERE c.shared_account_id = $1 ORDER BY c.id`, *acct)
	} else {
		q, err = tx.Query(ctx, `SELECT `+cols+`, '' FROM credentials c JOIN targets t ON t.id = c.target_id WHERE c.id = $1`, id)
	}
	if err != nil {
		return err
	}
	list, err := pgx.CollectRows(q, func(row pgx.CollectableRow) (rotated, error) {
		var r rotated
		err := row.Scan(&r.credID, &r.username, &r.targetID, &r.target, &r.labels, &r.share)
		return r, err
	})
	if err != nil {
		return err
	}
	cause := store.RotationCause(ctx)
	for _, r := range list {
		for _, sub := range subs {
			if !sub.Covers(r.targetID, r.labels) {
				continue
			}
			if _, err := tx.Exec(ctx, `INSERT INTO rotation_notices
				(subscription_id, credential_id, target_id, target, username, shared_account, rotated_at, cause)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				sub.ID, r.credID, r.targetID, r.target, r.username, r.share, at.UTC(), cause); err != nil {
				return err
			}
		}
	}
	return nil
}

const rotationSubCols = `id, name, url, target_id, selector, secret_enc, created_by, created_at`

func scanRotationSub(row pgx.CollectableRow) (store.RotationSubscription, error) {
	var s store.RotationSubscription
	err := row.Scan(&s.ID, &s.Name, &s.URL, &s.TargetID, &s.Selector, &s.SecretEnc, &s.CreatedBy, &s.CreatedAt)
	return s, err
}

const rotationNoticeCols = `id, subscription_id, credential_id, target_id, target, username, shared_account, rotated_at, cause, attempts, next_attempt, delivered_at, gave_up_at, last_error`

func scanRotationNotice(row pgx.CollectableRow) (store.RotationNotice, error) {
	var n store.RotationNotice
	err := row.Scan(&n.ID, &n.SubscriptionID, &n.CredentialID, &n.TargetID, &n.Target, &n.Username, &n.SharedAccount, &n.RotatedAt,
		&n.Cause, &n.Attempts, &n.NextAttempt, &n.DeliveredAt, &n.GaveUpAt, &n.LastError)
	return n, err
}

// CreateRotationSubscription inserts a subscription; ErrConflict when its
// name is taken, ErrNotFound when its target does not exist.
func (s *PGStore) CreateRotationSubscription(ctx context.Context, sub *store.RotationSubscription) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO rotation_subscriptions (name, url, target_id, selector, secret_enc, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at`,
		sub.Name, sub.URL, sub.TargetID, sub.Selector, sub.SecretEnc, sub.CreatedBy).Scan(&sub.ID, &sub.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

// SetRotationSubscriptionSecret stores the sealed shared secret.
func (s *PGStore) SetRotationSubscriptionSecret(ctx context.Context, id int64, secretEnc string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE rotation_subscriptions SET secret_enc = $1 WHERE id = $2`, secretEnc, id)
}

// GetRotationSubscription returns one subscription, or ErrNotFound.
func (s *PGStore) GetRotationSubscription(ctx context.Context, id int64) (*store.RotationSubscription, error) {
	return getOne(ctx, s.pool, scanRotationSub, `SELECT `+rotationSubCols+` FROM rotation_subscriptions WHERE id = $1`, id)
}

// ListRotationSubscriptions returns every subscription, by ID.
func (s *PGStore) ListRotationSubscriptions(ctx context.Context) ([]store.RotationSubscription, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+rotationSubCols+` FROM rotation_subscriptions ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRotationSub)
}

// DeleteRotationSubscription removes a subscription; its notices go with it.
func (s *PGStore) DeleteRotationSubscription(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM rotation_subscriptions WHERE id = $1`, id)
}

// ListRotationNotices returns the newest notices first.
func (s *PGStore) ListRotationNotices(ctx context.Context, limit int) ([]store.RotationNotice, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+rotationNoticeCols+` FROM rotation_notices ORDER BY id DESC LIMIT $1`, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRotationNotice)
}

// DueRotationNotices returns the open notices due at now, oldest first.
func (s *PGStore) DueRotationNotices(ctx context.Context, now time.Time, limit int) ([]store.RotationNotice, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+rotationNoticeCols+` FROM rotation_notices
		WHERE delivered_at IS NULL AND gave_up_at IS NULL AND next_attempt <= $1 ORDER BY id LIMIT $2`, now.UTC(), limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRotationNotice)
}

// SaveRotationNoticeAttempt records the outcome of a delivery attempt.
func (s *PGStore) SaveRotationNoticeAttempt(ctx context.Context, n *store.RotationNotice) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE rotation_notices SET attempts = $1, next_attempt = $2, delivered_at = $3, gave_up_at = $4, last_error = $5 WHERE id = $6`,
		n.Attempts, n.NextAttempt.UTC(), n.DeliveredAt, n.GaveUpAt, n.LastError, n.ID)
}
