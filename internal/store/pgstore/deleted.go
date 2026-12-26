package pgstore

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// What was deleted and can come back (PAMv2's Phase 37, migration 0108).

// inTx runs fn in one transaction, committed when it returns nil.
func (s *PGStore) inTx(ctx context.Context, fn func(tx pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := fn(tx); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// keepableCredentials locks the credentials that where names and returns the
// ids of those worth keeping.
func keepableCredentials(ctx context.Context, tx pgx.Tx, where string, id int64) ([]int64, *store.Credential, error) {
	rows, err := tx.Query(ctx, `SELECT id, target_id, username, secret_type, secret_enc, shared_account_id
		FROM credentials WHERE `+where+` = $1 ORDER BY id FOR UPDATE`, id)
	if err != nil {
		return nil, nil, err
	}
	creds, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Credential, error) {
		var c store.Credential
		err := r.Scan(&c.ID, &c.TargetID, &c.Username, &c.SecretType, &c.SecretEnc, &c.SharedAccountID)
		return c, err
	})
	if err != nil || len(creds) == 0 {
		return []int64{}, nil, err
	}
	ids := []int64{}
	for i := range creds {
		if creds[i].Keepable() {
			ids = append(ids, creds[i].ID)
		}
	}
	return ids, &creds[0], nil
}

// keepItem writes it and the rows it stands for: a target's (targetID), those
// of the credentials ids, or a shared account's (accountID). The caller holds
// their locks and deletes them after, in the same transaction.
func keepItem(ctx context.Context, tx pgx.Tx, k *store.Keep, it *store.DeletedItem, targetID int64, ids []int64, accountID int64) error {
	rows, err := tx.Query(ctx, `
		SELECT 'grant', g.subject_type, g.subject, COALESCE(c.username, ''), g.expires_at, g.time_frame, g.rights, g.namespaces
		  FROM target_grants g LEFT JOIN credentials c ON c.id = g.credential_id
		 WHERE (g.target_id = $1 OR g.credential_id = ANY($2)) AND (g.expires_at IS NULL OR g.expires_at > now())
		UNION ALL
		SELECT 'application', '', a.name, c.username, NULL, '', '', '{}'
		  FROM app_secret_grants g JOIN app_keys a ON a.id = g.app_id JOIN credentials c ON c.id = g.credential_id
		 WHERE g.credential_id = ANY($2)
		UNION ALL
		SELECT 'vendor', '', v.username, g.principal, g.not_after, '', '', '{}'
		  FROM vendor_grants g JOIN vendors v ON v.id = g.vendor_id
		 WHERE g.target_id = $1 AND g.status <> 'revoked' AND g.not_after > now()
		UNION ALL
		SELECT 'endpoint-agent', '', name, '', NULL, '', '', '{}' FROM endpoint_agents WHERE target_id = $1 AND revoked_at IS NULL
		UNION ALL
		SELECT 'rotation-subscription', '', name, '', NULL, '', '', '{}' FROM rotation_subscriptions WHERE target_id = $1
		UNION ALL
		SELECT 'credential-group', '', g.name, c.username, NULL, '', '', '{}'
		  FROM credential_group_members m JOIN credential_groups g ON g.id = m.group_id JOIN credentials c ON c.id = m.credential_id
		 WHERE m.credential_id = ANY($2)
		ORDER BY 1, 2, 3, 4`, targetID, ids)
	if err != nil {
		return err
	}
	if it.Lost, err = pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.LostAccess, error) {
		var l store.LostAccess
		err := r.Scan(&l.Kind, &l.SubjectType, &l.Subject, &l.Credential, &l.ExpiresAt, &l.TimeFrame, &l.Rights, &l.Namespaces)
		return l, err
	}); err != nil {
		return err
	}
	if rows, err = tx.Query(ctx, `SELECT DISTINCT holder FROM checkouts
		WHERE credential_id = ANY($1) AND returned_at IS NULL AND expires_at > now() ORDER BY 1`, ids); err != nil {
		return err
	}
	if it.CheckedOutBy, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	if it.Lost == nil {
		it.Lost = []store.LostAccess{}
	}
	if it.CheckedOutBy == nil {
		it.CheckedOutBy = []string{}
	}
	it.DeletedBy, it.KeepUntil = k.By, k.Until.UTC()
	if it.Kind == store.DeletedTarget {
		it.Credentials = len(ids)
	}
	// The rows as they are, without their envelopes.
	err = tx.QueryRow(ctx, `INSERT INTO deleted_items
		(kind, ref_id, name, target_id, target, safe_id, secret_type, credentials, deleted_by, keep_until, checked_out_by, lost, body)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, jsonb_build_object(
			'targets', (SELECT jsonb_agg(to_jsonb(x)) FROM targets x WHERE x.id = $13),
			'target_host_keys', (SELECT jsonb_agg(to_jsonb(x)) FROM target_host_keys x WHERE x.target_id = $13),
			'probe_rules', (SELECT jsonb_agg(to_jsonb(x) ORDER BY x.id) FROM probe_rules x WHERE x.target_id = $13),
			'homes', (SELECT jsonb_agg(x.id ORDER BY x.id) FROM shared_accounts x WHERE x.home_target_id = $13),
			'credentials', (SELECT jsonb_agg(to_jsonb(x) - 'secret_enc' ORDER BY x.id) FROM credentials x WHERE x.id = ANY($14)),
			'credential_secret_versions', (SELECT jsonb_agg(to_jsonb(x) - 'secret_enc' ORDER BY x.id) FROM credential_secret_versions x WHERE x.credential_id = ANY($14)),
			'credential_dependencies', (SELECT jsonb_agg(to_jsonb(x) ORDER BY x.id) FROM credential_dependencies x WHERE x.credential_id = ANY($14)),
			'password_history', (SELECT jsonb_agg(to_jsonb(x) ORDER BY x.id) FROM password_history x WHERE x.credential_id = ANY($14)),
			'shared_accounts', (SELECT jsonb_agg(to_jsonb(x) - 'secret_enc') FROM shared_accounts x WHERE x.id = $15)))
		RETURNING id, deleted_at`,
		it.Kind, it.RefID, it.Name, it.TargetID, it.Target, it.SafeID, it.SecretType, it.Credentials, it.DeletedBy, it.KeepUntil,
		it.CheckedOutBy, it.Lost, targetID, ids, accountID).Scan(&it.ID, &it.DeletedAt)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO deleted_secrets (item_id, source, ref_id, target_id, credential_id, shared_account_id, secret_enc)
		SELECT $1::bigint, 'credentials', id, target_id, id, NULL, secret_enc
		  FROM credentials WHERE id = ANY($2) AND shared_account_id IS NULL AND secret_enc <> ''
		UNION ALL
		SELECT $1, 'credential_secret_versions', v.id, v.target_id, v.credential_id, c.shared_account_id, v.secret_enc
		  FROM credential_secret_versions v JOIN credentials c ON c.id = v.credential_id WHERE v.credential_id = ANY($2)
		UNION ALL
		SELECT $1, 'shared_accounts', id, 0, 0, id, secret_enc FROM shared_accounts WHERE id = $3 AND secret_enc <> ''`,
		it.ID, ids, accountID)
	return err
}

// keepTarget keeps a target and its credentials, before they are deleted.
func keepTarget(ctx context.Context, tx pgx.Tx, k *store.Keep, id int64) (*store.DeletedItem, error) {
	it := &store.DeletedItem{Kind: store.DeletedTarget, RefID: id}
	err := tx.QueryRow(ctx, `SELECT name, safe_id FROM targets WHERE id = $1 FOR UPDATE`, id).Scan(&it.Name, &it.SafeID)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ids, _, err := keepableCredentials(ctx, tx, "target_id", id)
	if err != nil {
		return nil, err
	}
	return it, keepItem(ctx, tx, k, it, id, ids, 0)
}

// keepCredential keeps a credential before it is deleted, or answers nil for
// one that is never kept. The target is locked first, as a target's own
// deletion does, so that the two cannot wait for each other.
func keepCredential(ctx context.Context, tx pgx.Tx, k *store.Keep, id int64) (*store.DeletedItem, error) {
	it := &store.DeletedItem{Kind: store.DeletedCredential, RefID: id}
	err := tx.QueryRow(ctx, `SELECT id, name FROM targets WHERE id = (SELECT target_id FROM credentials WHERE id = $1) FOR NO KEY UPDATE`, id).
		Scan(&it.TargetID, &it.Target)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	ids, c, err := keepableCredentials(ctx, tx, "id", id)
	if err != nil {
		return nil, err
	}
	if c == nil {
		return nil, store.ErrNotFound
	}
	if len(ids) == 0 {
		return nil, nil
	}
	it.Name, it.SecretType = c.Username, c.SecretType
	return it, keepItem(ctx, tx, k, it, 0, ids, 0)
}

// keepSharedAccount keeps an account before it is deleted, or answers nil for
// one that never held a secret.
func keepSharedAccount(ctx context.Context, tx pgx.Tx, k *store.Keep, id int64) (*store.DeletedItem, error) {
	it := &store.DeletedItem{Kind: store.DeletedSharedAccount, RefID: id}
	var sealed bool
	err := tx.QueryRow(ctx, `SELECT name, secret_type, secret_enc <> '' FROM shared_accounts WHERE id = $1 FOR UPDATE`, id).
		Scan(&it.Name, &it.SecretType, &sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil || !sealed {
		return nil, err
	}
	return it, keepItem(ctx, tx, k, it, 0, []int64{}, id)
}

const deletedItemCols = `id, kind, ref_id, name, target_id, target, safe_id, secret_type, credentials, deleted_by, deleted_at, keep_until,
	checked_out_by, lost, removal_by, removal_reason, removal_at`

func scanDeletedItem(row pgx.CollectableRow) (store.DeletedItem, error) {
	var d store.DeletedItem
	err := row.Scan(&d.ID, &d.Kind, &d.RefID, &d.Name, &d.TargetID, &d.Target, &d.SafeID, &d.SecretType, &d.Credentials, &d.DeletedBy,
		&d.DeletedAt, &d.KeepUntil, &d.CheckedOutBy, &d.Lost, &d.RemovalBy, &d.RemovalReason, &d.RemovalAt)
	return d, err
}

// ListDeleted returns every kept item, the latest first.
func (s *PGStore) ListDeleted(ctx context.Context) ([]store.DeletedItem, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+deletedItemCols+` FROM deleted_items ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanDeletedItem)
}

// GetDeleted returns one kept item.
func (s *PGStore) GetDeleted(ctx context.Context, id int64) (*store.DeletedItem, error) {
	return getOne(ctx, s.pool, scanDeletedItem, `SELECT `+deletedItemCols+` FROM deleted_items WHERE id = $1`, id)
}

// sealedTables are the tables whose envelopes deleted_secrets holds.
var sealedTables = map[string]bool{"credentials": true, "credential_secret_versions": true, "shared_accounts": true}

// putBack inserts the rows of table that item holds and where admits (over r),
// with the columns in set changed. Only the columns the table still has are
// written, and one added since the row was kept takes its default: what is
// kept outlives migrations.
func putBack(ctx context.Context, tx pgx.Tx, item int64, table string, set map[string]any, where string) error {
	rows, err := tx.Query(ctx, `SELECT a.attname::text FROM pg_attribute a
		WHERE a.attrelid = $2::text::regclass AND a.attnum > 0 AND NOT a.attisdropped AND a.attname::text IN (
			SELECT jsonb_object_keys(e) FROM deleted_items d, jsonb_array_elements(NULLIF(d.body -> $2::text, 'null')) e WHERE d.id = $1)
		ORDER BY a.attnum`, item, table)
	if err != nil {
		return err
	}
	cols, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(cols) == 0 {
		return err // no row of this table
	}
	for i, c := range cols {
		cols[i] = pgx.Identifier{c}.Sanitize()
	}
	into, from := strings.Join(cols, ", "), "r."+strings.Join(cols, ", r.")
	if sealedTables[table] {
		into += ", secret_enc"
		from += `, COALESCE((SELECT s.secret_enc FROM deleted_secrets s WHERE s.item_id = $1 AND s.source = '` + table + `' AND s.ref_id = r.id), '')`
	}
	if set == nil {
		set = map[string]any{}
	}
	_, err = tx.Exec(ctx, `INSERT INTO `+table+` (`+into+`) SELECT `+from+`
		FROM jsonb_populate_recordset(NULL::`+table+`, (SELECT jsonb_agg(e || $2::jsonb)
			FROM deleted_items d, jsonb_array_elements(d.body -> '`+table+`') e WHERE d.id = $1)) r WHERE `+where, item, set)
	return err
}

// RestoreDeleted puts an item back under the ids it had.
func (s *PGStore) RestoreDeleted(ctx context.Context, id int64, o store.RestoreOptions) (*store.Restored, error) {
	out := &store.Restored{}
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT `+deletedItemCols+` FROM deleted_items WHERE id = $1 FOR UPDATE`, id)
		if err != nil {
			return err
		}
		it, err := pgx.CollectExactlyOneRow(rows, scanDeletedItem)
		if errors.Is(err, pgx.ErrNoRows) {
			return store.ErrNotFound
		}
		if err != nil {
			return err
		}
		if !o.At.Before(it.KeepUntil) {
			return store.ErrRestorePastDate
		}
		out.Item, out.Name = it, it.Name
		if o.Name != "" && it.Kind != store.DeletedCredential {
			out.Name = o.Name
		}
		switch it.Kind {
		case store.DeletedTarget:
			err = restoreTarget(ctx, tx, &it, out)
		case store.DeletedCredential:
			err = restoreCredential(ctx, tx, &it, out)
		case store.DeletedSharedAccount:
			err = restoreSharedAccount(ctx, tx, &it, out)
		}
		if err != nil {
			return err
		}
		// Not checked since it came back: what it holds may be an old secret.
		for _, table := range []string{"credentials", "shared_accounts"} {
			if _, err := tx.Exec(ctx, `UPDATE `+table+` SET restored_at = $2
				WHERE id IN (SELECT ref_id FROM deleted_secrets WHERE item_id = $1 AND source = '`+table+`')`, id, o.At.UTC()); err != nil {
				return err
			}
		}
		_, err = tx.Exec(ctx, `DELETE FROM deleted_items WHERE id = $1`, id)
		return err
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

func restoreTarget(ctx context.Context, tx pgx.Tx, it *store.DeletedItem, out *store.Restored) error {
	safe := it.SafeID
	if safe != nil {
		var one int
		err := tx.QueryRow(ctx, `SELECT 1 FROM safes WHERE id = $1 FOR KEY SHARE`, *safe).Scan(&one)
		if errors.Is(err, pgx.ErrNoRows) {
			safe, out.SafeGone = nil, true
		} else if err != nil {
			return err
		}
	}
	// It requires a grant, whatever closed or opened it before: its grants do
	// not come back, and a target without one may be open to everybody.
	err := putBack(ctx, tx, it.ID, "targets", map[string]any{"name": out.Name, "safe_id": safe, "require_grant": true}, "TRUE")
	if pgCode(err) == pgUniqueViolation {
		return store.ErrRestoreNameTaken
	}
	if err != nil {
		return err
	}
	for _, table := range []string{"target_host_keys", "probe_rules"} {
		if err := putBack(ctx, tx, it.ID, table, nil, "TRUE"); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE shared_accounts SET home_target_id = $2 WHERE home_target_id IS NULL AND id IN (
		SELECT e::bigint FROM deleted_items d, jsonb_array_elements_text(NULLIF(d.body -> 'homes', 'null')) e WHERE d.id = $1)`, it.ID, it.RefID); err != nil {
		return err
	}
	if err := putBackCredentials(ctx, tx, it.ID); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT e ->> 'username' FROM deleted_items d, jsonb_array_elements(NULLIF(d.body -> 'credentials', 'null')) e
		WHERE d.id = $1 AND (e ->> 'id')::bigint NOT IN (SELECT id FROM credentials WHERE target_id = $2) ORDER BY (e ->> 'id')::bigint`, it.ID, it.RefID)
	if err != nil {
		return err
	}
	if out.NotBack, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	out.Credentials = it.Credentials - len(out.NotBack)
	return nil
}

// putBackCredentials inserts an item's credentials, but for the attachments of
// an account that is gone, and what hangs from those inserted.
func putBackCredentials(ctx context.Context, tx pgx.Tx, item int64) error {
	if err := putBack(ctx, tx, item, "credentials", nil,
		`(r.shared_account_id IS NULL OR EXISTS (SELECT 1 FROM shared_accounts a WHERE a.id = r.shared_account_id))`); err != nil {
		return err
	}
	for _, table := range []string{"credential_secret_versions", "credential_dependencies", "password_history"} {
		if err := putBack(ctx, tx, item, table, nil, `r.credential_id IN (SELECT id FROM credentials)`); err != nil {
			return err
		}
	}
	return nil
}

func restoreCredential(ctx context.Context, tx pgx.Tx, it *store.DeletedItem, out *store.Restored) error {
	var one int
	err := tx.QueryRow(ctx, `SELECT 1 FROM targets WHERE id = $1 FOR KEY SHARE`, it.TargetID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrRestoreTargetGone
	}
	if err != nil {
		return err
	}
	switch err := putBackCredentials(ctx, tx, it.ID); pgCode(err) {
	case pgUniqueViolation:
		return store.ErrRestoreAttachedAgain
	case pgForeignKeyViolation:
		return store.ErrRestoreAccountGone
	default:
		if err != nil {
			return err
		}
	}
	err = tx.QueryRow(ctx, `SELECT 1 FROM credentials WHERE id = $1`, it.RefID).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrRestoreAccountGone
	}
	out.Credentials = 1
	return err
}

func restoreSharedAccount(ctx context.Context, tx pgx.Tx, it *store.DeletedItem, out *store.Restored) error {
	var home, live *int64
	if err := tx.QueryRow(ctx, `SELECT (body #>> '{shared_accounts,0,home_target_id}')::bigint FROM deleted_items WHERE id = $1`, it.ID).Scan(&home); err != nil {
		return err
	}
	if home != nil {
		err := tx.QueryRow(ctx, `SELECT id FROM targets WHERE id = $1 FOR KEY SHARE`, *home).Scan(&live)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		out.HomeGone = live == nil
	}
	err := putBack(ctx, tx, it.ID, "shared_accounts", map[string]any{"name": out.Name, "home_target_id": live}, "TRUE")
	if pgCode(err) == pgUniqueViolation {
		return store.ErrRestoreNameTaken
	}
	return err
}

// changeDeleted runs a conditional write on one item: ErrConflict when the
// item is there and the condition does not hold, ErrNotFound when it is not.
func (s *PGStore) changeDeleted(ctx context.Context, id int64, sql string, args ...any) error {
	err := execExpectingRow(ctx, s.pool, sql, append([]any{id}, args...)...)
	if errors.Is(err, store.ErrNotFound) {
		if _, gerr := s.GetDeleted(ctx, id); gerr != nil {
			return gerr
		}
		return store.ErrConflict
	}
	return err
}

// AskDeletedRemoval records who asks to remove an item before its date.
func (s *PGStore) AskDeletedRemoval(ctx context.Context, id int64, by, reason string, at time.Time) error {
	return s.changeDeleted(ctx, id, `UPDATE deleted_items SET removal_by = $2, removal_reason = $3, removal_at = $4
		WHERE id = $1 AND removal_by = ''`, by, reason, at.UTC())
}

// RefuseDeletedRemoval clears the request.
func (s *PGStore) RefuseDeletedRemoval(ctx context.Context, id int64) error {
	return s.changeDeleted(ctx, id, `UPDATE deleted_items SET removal_by = '', removal_reason = '', removal_at = NULL
		WHERE id = $1 AND removal_by <> ''`)
}

// RemoveDeletedAsked removes an item for good while askedBy's request stands.
func (s *PGStore) RemoveDeletedAsked(ctx context.Context, id int64, askedBy string) error {
	return s.changeDeleted(ctx, id, `DELETE FROM deleted_items WHERE id = $1 AND removal_by <> '' AND removal_by = $2`, askedBy)
}

// RemoveDeletedPast removes an item whose date has passed.
func (s *PGStore) RemoveDeletedPast(ctx context.Context, id int64, now time.Time) error {
	return s.changeDeleted(ctx, id, `DELETE FROM deleted_items WHERE id = $1 AND keep_until <= $2`, now.UTC())
}

// ListDeletedSecrets returns every envelope kept.
func (s *PGStore) ListDeletedSecrets(ctx context.Context) ([]store.DeletedSecret, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, target_id, credential_id, shared_account_id, secret_enc FROM deleted_secrets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.DeletedSecret, error) {
		var d store.DeletedSecret
		err := r.Scan(&d.ID, &d.TargetID, &d.CredentialID, &d.SharedAccountID, &d.SecretEnc)
		return d, err
	})
}

// UpdateDeletedSecretEnc replaces one envelope (KEK rotation).
func (s *PGStore) UpdateDeletedSecretEnc(ctx context.Context, id int64, secretEnc string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE deleted_secrets SET secret_enc = $2 WHERE id = $1`, id, secretEnc)
}

// ClearCredentialRestored forgets that a credential was not checked since it
// was restored; an attachment's account is what was.
func (s *PGStore) ClearCredentialRestored(ctx context.Context, credentialID int64) error {
	acct, err := s.sharedAccountOf(ctx, credentialID)
	if err != nil {
		return err
	}
	if acct != nil {
		return execExpectingRow(ctx, s.pool, `UPDATE shared_accounts SET restored_at = NULL WHERE id = $1`, *acct)
	}
	return execExpectingRow(ctx, s.pool, `UPDATE credentials SET restored_at = NULL WHERE id = $1`, credentialID)
}
