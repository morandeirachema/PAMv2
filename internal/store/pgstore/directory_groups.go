package pgstore

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/morandeirachema/pamv2/internal/store"
)

// PAMv2's Phase 33: the directory side of a request for a group, on the
// request's own row (migration 0105). The due rule is store.DirectoryGroupDue,
// written here as SQL.

// DueDirectoryGroupRequests returns the requests for a group that owe the
// directory a change at now, oldest first.
func (s *PGStore) DueDirectoryGroupRequests(ctx context.Context, now time.Time, limit int) ([]store.AccessRequest, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+accessRequestCols+` FROM access_requests
		WHERE directory_group <> '' AND group_removed_at IS NULL
		  AND (group_next_attempt IS NULL OR group_next_attempt <= $1)
		  AND (
		    (group_added_at IS NOT NULL AND (group_end_reason <> '' OR expires_at <= $1 OR status <> 'approved'))
		    OR (group_added_at IS NULL AND status = 'approved'
		        AND ((not_before IS NULL OR not_before <= $1) OR group_end_reason <> '' OR expires_at <= $1))
		    OR (group_added_at IS NULL AND status = 'cancelled')
		  )
		ORDER BY id LIMIT $2`, now.UTC(), limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccessRequest)
}

// groupRequestOutcome maps an UPDATE that changed no row: no request for a
// group with that id is ErrNotFound, one in another state ErrConflict.
func (s *PGStore) groupRequestOutcome(ctx context.Context, id int64) error {
	var n int
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM access_requests WHERE id = $1 AND directory_group <> ''`, id).Scan(&n); err != nil {
		return err
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

// MarkDirectoryGroupAdded records the account put in the group.
func (s *PGStore) MarkDirectoryGroupAdded(ctx context.Context, id int64, groupDN, memberDN string, at time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE access_requests
		SET group_dn = $2, group_member_dn = $3, group_added_at = $4,
		    group_attempts = 0, group_next_attempt = NULL, group_last_error = ''
		WHERE id = $1 AND directory_group <> '' AND group_added_at IS NULL AND group_removed_at IS NULL`,
		id, groupDN, memberDN, at.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return s.groupRequestOutcome(ctx, id)
	}
	return nil
}

// MarkDirectoryGroupAdding records the account an addition is about to put
// in the group.
func (s *PGStore) MarkDirectoryGroupAdding(ctx context.Context, id int64, groupDN, memberDN string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE access_requests SET group_dn = $2, group_member_dn = $3
		WHERE id = $1 AND directory_group <> '' AND group_added_at IS NULL AND group_removed_at IS NULL`,
		id, groupDN, memberDN)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return s.groupRequestOutcome(ctx, id)
	}
	return nil
}

// MarkDirectoryGroupRemoved records the membership ended.
func (s *PGStore) MarkDirectoryGroupRemoved(ctx context.Context, id int64, at time.Time, reason string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE access_requests
		SET group_removed_at = $2, group_next_attempt = NULL,
		    group_end_reason = CASE WHEN group_end_reason = '' THEN $3 ELSE group_end_reason END
		WHERE id = $1 AND directory_group <> '' AND group_removed_at IS NULL`,
		id, at.UTC(), reason)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return s.groupRequestOutcome(ctx, id)
	}
	return nil
}

// DeferDirectoryGroupChange records a change the directory did not take.
func (s *PGStore) DeferDirectoryGroupChange(ctx context.Context, id int64, next time.Time, lastError string) (int, error) {
	var attempts int
	err := s.pool.QueryRow(ctx, `UPDATE access_requests
		SET group_attempts = group_attempts + 1, group_next_attempt = $2, group_last_error = $3
		WHERE id = $1 AND directory_group <> '' AND group_removed_at IS NULL
		RETURNING group_attempts`, id, next.UTC(), lastError).Scan(&attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, store.ErrNotFound
	}
	return attempts, err
}

// EndDirectoryGroupRequests ends the memberships requester holds or may yet
// hold.
func (s *PGStore) EndDirectoryGroupRequests(ctx context.Context, requester, reason string) (int, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE access_requests
		SET group_end_reason = $2, group_next_attempt = NULL
		WHERE directory_group <> '' AND group_removed_at IS NULL AND group_end_reason = ''
		  AND status IN ('pending', 'approved') AND lower(requester) = lower($1::text)`, requester, reason)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// ListDirectoryGroupRequests returns the requests for a group, newest first.
func (s *PGStore) ListDirectoryGroupRequests(ctx context.Context, open bool, limit int) ([]store.AccessRequest, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+accessRequestCols+` FROM access_requests
		WHERE directory_group <> ''
		  AND (NOT $1 OR (group_removed_at IS NULL AND status IN ('pending', 'approved', 'cancelled')))
		ORDER BY id DESC LIMIT $2`, open, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccessRequest)
}

// PutDirectoryGroupReconcile stores a group's reading in place of the old.
func (s *PGStore) PutDirectoryGroupReconcile(ctx context.Context, r store.DirectoryGroupReconcile) error {
	outside, unseen := r.Outside, r.Unseen
	if outside == nil {
		outside = []string{}
	}
	if unseen == nil {
		unseen = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO directory_group_reconciles (group_name, group_dn, reconciled_at, members, held, outside, unseen, error)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (group_name) DO UPDATE SET group_dn = EXCLUDED.group_dn, reconciled_at = EXCLUDED.reconciled_at,
		  members = EXCLUDED.members, held = EXCLUDED.held, outside = EXCLUDED.outside, unseen = EXCLUDED.unseen, error = EXCLUDED.error`,
		r.Group, r.GroupDN, r.ReconciledAt.UTC(), r.Members, r.Held, outside, unseen, r.Error)
	return err
}

// ListDirectoryGroupReconciles returns each group's latest reading, by name.
func (s *PGStore) ListDirectoryGroupReconciles(ctx context.Context) ([]store.DirectoryGroupReconcile, error) {
	rows, err := s.pool.Query(ctx, `SELECT group_name, group_dn, reconciled_at, members, held, outside, unseen, error
		FROM directory_group_reconciles ORDER BY group_name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.DirectoryGroupReconcile, error) {
		var r store.DirectoryGroupReconcile
		err := row.Scan(&r.Group, &r.GroupDN, &r.ReconciledAt, &r.Members, &r.Held, &r.Outside, &r.Unseen, &r.Error)
		return r, err
	})
}
