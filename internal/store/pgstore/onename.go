package pgstore

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// NameClash is one group of rows that one name per person (PAMv2's Phase 9,
// migrations 0082 and 0083) would make one: in Table, within Scope (a target
// and credential, a safe, a collection, …; empty for a table of people), the
// Names spelled differently whose canonical form is Canon.
type NameClash struct {
	Table string   `json:"table"`
	Scope string   `json:"scope,omitempty"`
	Canon string   `json:"canonical"`
	Names []string `json:"names"`
}

// ErrNoClashFunction is NameClashes on a database migration 0082 has not
// reached: start pam-server once (it applies 0082, then 0083 refuses while
// there are clashes), and run the tool again.
var ErrNoClashFunction = errors.New("the database has no pam_name_clashes() (migration 0082): start pam-server once against it first")

// oneNameKeep deletes, for one table, the rows spelled otherwise than keep
// whose canonical form is keep's, where a row spelled keep holds the same
// scope: the operator chose keep's row, and the others would become it.
var oneNameKeep = map[string]string{
	"users":                        `DELETE FROM users a WHERE lower(btrim(a.username)) = lower(btrim($1)) AND a.username <> $1 AND EXISTS (SELECT 1 FROM users b WHERE b.username = $1)`,
	"mfa_enrollments":              `DELETE FROM mfa_enrollments a WHERE lower(btrim(a.username)) = lower(btrim($1)) AND a.username <> $1 AND EXISTS (SELECT 1 FROM mfa_enrollments b WHERE b.username = $1)`,
	"vendors":                      `DELETE FROM vendors a WHERE lower(btrim(a.username)) = lower(btrim($1)) AND a.username <> $1 AND EXISTS (SELECT 1 FROM vendors b WHERE b.username = $1)`,
	"sso_subjects":                 `DELETE FROM sso_subjects a WHERE lower(btrim(a.username)) = lower(btrim($1)) AND a.username <> $1 AND EXISTS (SELECT 1 FROM sso_subjects b WHERE b.username = $1)`,
	"target_grants":                `DELETE FROM target_grants a WHERE a.subject_type = 'user' AND lower(btrim(a.subject)) = lower(btrim($1)) AND a.subject <> $1 AND EXISTS (SELECT 1 FROM target_grants b WHERE b.subject_type = 'user' AND b.subject = $1 AND b.target_id = a.target_id AND COALESCE(b.credential_id, 0) = COALESCE(a.credential_id, 0))`,
	"safe_members":                 `DELETE FROM safe_members a WHERE a.subject_type = 'user' AND lower(btrim(a.subject)) = lower(btrim($1)) AND a.subject <> $1 AND EXISTS (SELECT 1 FROM safe_members b WHERE b.subject_type = 'user' AND b.subject = $1 AND b.safe_id = a.safe_id)`,
	"label_rules":                  `DELETE FROM label_rules a WHERE a.subject_type = 'user' AND lower(btrim(a.subject)) = lower(btrim($1)) AND a.subject <> $1 AND EXISTS (SELECT 1 FROM label_rules b WHERE b.subject_type = 'user' AND b.subject = $1 AND b.selector = a.selector AND b.effect = a.effect)`,
	"recording_collection_members": `DELETE FROM recording_collection_members a WHERE lower(btrim(a.username)) = lower(btrim($1)) AND a.username <> $1 AND EXISTS (SELECT 1 FROM recording_collection_members b WHERE b.username = $1 AND b.collection_id = a.collection_id)`,
	"mfa_recovery_codes":           `DELETE FROM mfa_recovery_codes a WHERE lower(btrim(a.username)) = lower(btrim($1)) AND a.username <> $1 AND EXISTS (SELECT 1 FROM mfa_recovery_codes b WHERE b.username = $1 AND b.code_hash = a.code_hash)`,
}

// oneNameDropped deletes, for one table, what a dropped account held: where
// -keep deleted a users row, the row was an account of its own (its own key,
// sign-ins, factors and access), and none of that becomes the kept person's
// when migration 0083 renames it. Without this the kept person inherited the
// other's live sign-ins, security keys and grants (audit of 2026-12-10).
// $1 is the dropped spelling, exactly.
var oneNameDropped = map[string]string{
	"sessions":                     `DELETE FROM sessions WHERE username = $1`,
	"mfa_enrollments":              `DELETE FROM mfa_enrollments WHERE username = $1`,
	"mfa_recovery_codes":           `DELETE FROM mfa_recovery_codes WHERE username = $1`,
	"webauthn_credentials":         `DELETE FROM webauthn_credentials WHERE username = $1`,
	"sso_subjects":                 `DELETE FROM sso_subjects WHERE username = $1`,
	"recording_collection_members": `DELETE FROM recording_collection_members WHERE username = $1`,
	"target_grants":                `DELETE FROM target_grants WHERE subject_type = 'user' AND subject = $1`,
	"safe_members":                 `DELETE FROM safe_members WHERE subject_type = 'user' AND subject = $1`,
	"label_rules":                  `DELETE FROM label_rules WHERE subject_type = 'user' AND subject = $1`,
	"restriction_rules":            `DELETE FROM restriction_rules WHERE subject_type = 'user' AND subject = $1`,
}

// NameClashes lists what pam_name_clashes() lists on the database at url.
func NameClashes(ctx context.Context, url string) ([]NameClash, error) {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return nil, err
	}
	defer conn.Close(ctx)
	return nameClashes(ctx, conn)
}

func nameClashes(ctx context.Context, q interface {
	QueryRow(context.Context, string, ...any) pgx.Row
	Query(context.Context, string, ...any) (pgx.Rows, error)
}) ([]NameClash, error) {
	var exists bool
	if err := q.QueryRow(ctx, `SELECT to_regprocedure('pam_name_clashes()') IS NOT NULL`).Scan(&exists); err != nil {
		return nil, err
	}
	if !exists {
		return nil, ErrNoClashFunction
	}
	rows, err := q.Query(ctx, `SELECT tbl, scope, canon, names FROM pam_name_clashes() ORDER BY tbl, canon, scope`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (NameClash, error) {
		var c NameClash
		err := r.Scan(&c.Table, &c.Scope, &c.Canon, &c.Names)
		return c, err
	})
}

// KeepNames resolves clashes the operator chose: for each spelling in keep,
// every row of another spelling that would become one of keep's is deleted,
// table by table, in one transaction. Where the row deleted is an account (a
// users row), everything that account held goes with it (oneNameDropped):
// its sign-ins, factors and access are not the kept person's. A name spelled
// two ways in a grant or a membership alone, with one account behind it, is
// one person, and their other rows become one name as before. It reports how
// many rows each table lost and the clashes left, which a spelling nobody
// kept leaves standing.
func KeepNames(ctx context.Context, url string, keep []string) (deleted map[string]int64, left []NameClash, err error) {
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return nil, nil, err
	}
	defer conn.Close(ctx)
	tx, err := conn.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := nameClashes(ctx, tx); err != nil {
		return nil, nil, err
	}
	deleted = map[string]int64{}
	for _, k := range keep {
		if k == "" {
			continue
		}
		// The accounts first: what each dropped one held goes with it.
		rows, err := tx.Query(ctx, oneNameKeep["users"]+` RETURNING a.username`, k)
		if err != nil {
			return nil, nil, fmt.Errorf("users: %w", err)
		}
		dropped, err := pgx.CollectRows(rows, pgx.RowTo[string])
		if err != nil {
			return nil, nil, fmt.Errorf("users: %w", err)
		}
		deleted["users"] += int64(len(dropped))
		for _, gone := range dropped {
			for table, stmt := range oneNameDropped {
				tag, err := tx.Exec(ctx, stmt, gone)
				if err != nil {
					return nil, nil, fmt.Errorf("%s of the dropped %q: %w", table, gone, err)
				}
				deleted[table] += tag.RowsAffected()
			}
		}
		for table, stmt := range oneNameKeep {
			if table == "users" {
				continue
			}
			tag, err := tx.Exec(ctx, stmt, k)
			if err != nil {
				return nil, nil, fmt.Errorf("%s: %w", table, err)
			}
			deleted[table] += tag.RowsAffected()
		}
	}
	if left, err = nameClashes(ctx, tx); err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	return deleted, left, nil
}
