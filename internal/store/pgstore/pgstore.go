// Package pgstore implements store.Store on PostgreSQL via pgx. Embedded,
// versioned migrations (migrations/*.sql, tracked in schema_migrations) are
// applied in order on startup.
package pgstore

import (
	"bytes"
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
	"github.com/morandeirachema/pamv2/internal/auditchain"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/morandeirachema/pamv2/internal/logging"
	"github.com/morandeirachema/pamv2/internal/store"
)

const (
	pgUniqueViolation     = "23505"
	pgForeignKeyViolation = "23503"
)

type PGStore struct {
	pool *pgxpool.Pool
	// locks holds the connections WithLeaderLock keeps its locks on, apart
	// from pool: see there.
	locks    *pgxpool.Pool
	log      *slog.Logger
	auditKey []byte // the server's keyed chain from before PAMv2's Phase 6 (EnableAuditChain)
	// trail, once set (SetTrail), chains every AppendAudit into the one
	// trail (PAMv2's Phase 6).
	trail atomic.Pointer[auditchain.Chain]
}

// Open connects to the Postgres database at url, verifies connectivity, applies
// pending migrations, and returns a ready PGStore.
func Open(ctx context.Context, url string) (*PGStore, error) {
	log := logging.Component("store")
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, err
	}
	// Trace every query at debug level (SQL text + duration + rows, never
	// arguments — those could carry ciphertext or token hashes).
	cfg.ConnConfig.Tracer = queryTracer{log: log}

	// HA resilience: after a CloudNativePG (or managed-Postgres) failover the
	// read-write endpoint re-points to a new primary, so recycle connections and
	// health-check idle ones — otherwise the pool would keep handing out
	// connections stapled to the demoted/dead primary. Callers only override
	// these by putting pool_* params in the URL (ParseConfig already applied them).
	if cfg.MaxConnLifetime == 0 {
		cfg.MaxConnLifetime = 30 * time.Minute
	}
	if cfg.MaxConnIdleTime == 0 {
		cfg.MaxConnIdleTime = 5 * time.Minute
	}
	if cfg.HealthCheckPeriod == 0 {
		cfg.HealthCheckPeriod = time.Minute
	}

	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, err
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, err
	}
	if err := migrate(ctx, pool); err != nil {
		pool.Close()
		return nil, err
	}
	log.Info("connected to postgres", "host", cfg.ConnConfig.Host, "db", cfg.ConnConfig.Database)
	lockCfg := cfg.Copy()
	lockCfg.MinConns, lockCfg.MinIdleConns, lockCfg.MaxConns = 0, 0, lockConns
	locks, err := pgxpool.NewWithConfig(ctx, lockCfg)
	if err != nil {
		pool.Close()
		return nil, err
	}
	st := &PGStore{pool: pool, locks: locks, log: log}
	// The index of sessions and runs takes every trail row written while it
	// was not there: the whole trail, on the first start after migration
	// 0093 (PAMv2's Phase 17).
	if err := st.catchUpIndex(ctx); err != nil {
		st.Close()
		return nil, fmt.Errorf("the session index: %w", err)
	}
	return st, nil
}

// queryTracer logs each SQL statement's outcome. It implements pgx.QueryTracer.
type queryTracer struct{ log *slog.Logger }

type qtCtxKey struct{}

type qtState struct {
	start time.Time
	sql   string
}

// TraceQueryStart stashes the query text and start time in the context for
// TraceQueryEnd to log.
func (t queryTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	return context.WithValue(ctx, qtCtxKey{}, qtState{start: time.Now(), sql: d.SQL})
}

// TraceQueryEnd logs the completed query's collapsed SQL, rows affected, and
// duration (errors other than no-rows are logged at error level).
func (t queryTracer) TraceQueryEnd(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryEndData) {
	st, _ := ctx.Value(qtCtxKey{}).(qtState)
	sql := strings.Join(strings.Fields(st.sql), " ") // collapse whitespace to one line
	if len(sql) > 120 {
		sql = sql[:120] + "…"
	}
	if d.Err != nil && !errors.Is(d.Err, pgx.ErrNoRows) {
		t.log.Error("query failed", "sql", sql, "err", d.Err)
		return
	}
	t.log.Debug("query", "sql", sql, "rows", d.CommandTag.RowsAffected(),
		"dur_ms", time.Since(st.start).Milliseconds())
}

// pgCode returns the PostgreSQL SQLSTATE code of err, or "" if err is not a pg error.
func pgCode(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

// getOne runs a single-row query, scanning with scan, and maps pgx.ErrNoRows to
// store.ErrNotFound — the shared shape of every Get* lookup.
func getOne[T any](ctx context.Context, pool *pgxpool.Pool, scan func(pgx.CollectableRow) (T, error), sql string, args ...any) (*T, error) {
	rows, err := pool.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	v, err := pgx.CollectExactlyOneRow(rows, scan)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &v, nil
}

// execExpectingRow runs an Exec that must affect a row, returning
// store.ErrNotFound when it affects none — the shared shape of Delete* and
// single-row Update* methods.
func execExpectingRow(ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) error {
	tag, err := pool.Exec(ctx, sql, args...)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// limitArg maps the shared list-window limit to a SQL LIMIT argument: NULL
// (no cap) when limit <= 0, so one query serves both the bounded HTTP reads
// and the unbounded in-process sweeps (Phase 44).
func limitArg(limit int) any {
	if limit <= 0 {
		return nil
	}
	return limit
}

// CreateTarget inserts a target, populating its ID and CreatedAt; ErrConflict if the name is taken.
func (s *PGStore) CreateTarget(ctx context.Context, t *store.Target) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO targets (name, host, port, os_type, protocol, require_approval, rdp_clipboard, rdp_clipboard_audit, require_session_mfa, labels, approval_tiers, rights, critical, scenario, require_reason,
		                      database, url, allow, ca, user_login, web_login, require_grant)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22) RETURNING id, created_at`,
		t.Name, t.Host, t.Port, t.OSType, t.Protocol, t.RequireApproval, t.RDPClipboard, t.RDPClipboardAudit, t.RequireSessionMFA, t.Labels, t.ApprovalTiers, t.Rights, t.Critical, t.Scenario, t.RequireReason,
		t.Database, t.URL, nonNilStrings(t.Allow), t.CA, t.UserLogin, t.WebLogin, t.RequireGrant,
	).Scan(&t.ID, &t.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// ListTargets returns targets in the (limit, afterID) window, ordered by ID.
func (s *PGStore) ListTargets(ctx context.Context, limit int, afterID int64) ([]store.Target, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+targetCols+`
		 FROM targets WHERE id > $1 ORDER BY id LIMIT $2`, afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanTarget)
}

// UpdateTarget replaces a target's editable fields, refreshing t's SafeID,
// CreatedAt and RequireGrant from the stored row; ErrNotFound if absent, ErrConflict if the new
// name belongs to another target.
func (s *PGStore) UpdateTarget(ctx context.Context, t *store.Target) error {
	err := s.pool.QueryRow(ctx,
		`UPDATE targets SET name = $1, host = $2, port = $3, os_type = $4, protocol = $5, require_approval = $6,
		        rdp_clipboard = $7, rdp_clipboard_audit = $8, require_session_mfa = $9, labels = $10, approval_tiers = $11, rights = $12, critical = $13, scenario = $14, require_reason = $15,
		        web_login = $17
		 WHERE id = $16 RETURNING safe_id, created_at, require_grant`,
		t.Name, t.Host, t.Port, t.OSType, t.Protocol, t.RequireApproval, t.RDPClipboard, t.RDPClipboardAudit, t.RequireSessionMFA, t.Labels, t.ApprovalTiers, t.Rights, t.Critical, t.Scenario, t.RequireReason, t.ID, t.WebLogin,
	).Scan(&t.SafeID, &t.CreatedAt, &t.RequireGrant)
	switch {
	case pgCode(err) == pgUniqueViolation:
		return store.ErrConflict
	case errors.Is(err, pgx.ErrNoRows):
		return store.ErrNotFound
	}
	return err
}

// GetTarget returns the target with the given ID, or ErrNotFound.
func (s *PGStore) GetTarget(ctx context.Context, id int64) (*store.Target, error) {
	return getOne(ctx, s.pool, scanTarget,
		`SELECT `+targetCols+`
		 FROM targets WHERE id = $1`, id)
}

// SetTargetRequireGrant sets or clears a target's RequireGrant; ErrNotFound if absent.
func (s *PGStore) SetTargetRequireGrant(ctx context.Context, id int64, require bool) error {
	return execExpectingRow(ctx, s.pool, `UPDATE targets SET require_grant = $2 WHERE id = $1`, id, require)
}

// gatingGrant is TargetGrant.Gates in SQL, over target_grants (whose rows
// only ever allow): not a grant only an agent can hold.
const gatingGrant = `NOT (subject_type = 'agent' OR (subject_type = 'role' AND subject = 'agent'))`

// keepClosed leaves targets requiring a grant, in the transaction that deletes
// what closed them (finding FZ).
func keepClosed(ctx context.Context, tx pgx.Tx, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := tx.Exec(ctx, `UPDATE targets SET require_grant = TRUE WHERE id = ANY($1) AND NOT require_grant`, ids)
	return err
}

// DeleteTarget removes a target by ID (cascading via FK constraints); ErrNotFound if absent.
// With store.KeepDeleted, what it takes away is kept (PAMv2's Phase 37).
func (s *PGStore) DeleteTarget(ctx context.Context, id int64) error {
	k := store.KeepOf(ctx)
	if k == nil {
		return execExpectingRow(ctx, s.pool, `DELETE FROM targets WHERE id = $1`, id)
	}
	var it *store.DeletedItem
	err := s.inTx(ctx, func(tx pgx.Tx) error {
		var err error
		if it, err = keepTarget(ctx, tx, k, id); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM targets WHERE id = $1`, id)
		return err
	})
	if err == nil {
		k.Item = it
	}
	return err
}

// CreateCredential inserts a credential, populating its ID and CreatedAt;
// ErrNotFound if the target does not exist.
func (s *PGStore) CreateCredential(ctx context.Context, c *store.Credential) error {
	// An ID reserved with ReserveCredentialID is kept (COALESCE of NULLIF:
	// zero takes the sequence's next value, as every server caller does).
	err := s.pool.QueryRow(ctx,
		`INSERT INTO credentials (id, target_id, username, secret_type, secret_enc, is_provisioner,
		                          header_name, token_url, client_id, scope, public_key, template, revoke_url, oauth_resource,
		                          for_user, for_user_issuer, connected_at, auth_issuer, registration, scope_challenge, client_auth)
		 VALUES (COALESCE(NULLIF($1::bigint, 0), nextval(pg_get_serial_sequence('credentials', 'id'))), $2, $3, $4, $5, $6,
		         $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21) RETURNING id, created_at`,
		c.ID, c.TargetID, c.Username, c.SecretType, c.SecretEnc, c.Provisioner,
		c.HeaderName, c.TokenURL, c.ClientID, c.Scope, c.PublicKey, c.Template, c.RevokeURL, c.Resource,
		c.ForUser, c.ForUserIssuer, c.ConnectedAt, c.AuthIssuer, c.Registration, c.ScopeChallenge, c.ClientAuth,
	).Scan(&c.ID, &c.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// ListCredentials returns credentials for one target (or all when targetID is
// 0) in the (limit, afterID) window, ordered by ID, WITH secret_enc — see the
// interface doc comment (store.Store) for why this must stay full-fidelity.
func (s *PGStore) ListCredentials(ctx context.Context, targetID int64, limit int, afterID int64) ([]store.Credential, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+credentialCols+`
		 FROM credentials WHERE ($1 = 0 OR target_id = $1) AND id > $2 ORDER BY id LIMIT $3`,
		targetID, afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCredential)
}

// ListCredentialsMeta is ListCredentials without secret_enc, double_lock_verifier
// or double_lock_enc (Phase 145) — see the interface doc comment for which
// callers this is, and is not, safe for.
func (s *PGStore) ListCredentialsMeta(ctx context.Context, targetID int64, limit int, afterID int64) ([]store.Credential, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+credentialMetaCols+`
		 FROM credentials WHERE ($1 = 0 OR target_id = $1) AND id > $2 ORDER BY id LIMIT $3`,
		targetID, afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCredentialMeta)
}

// GetCredential returns the credential with the given ID, or ErrNotFound.
func (s *PGStore) GetCredential(ctx context.Context, id int64) (*store.Credential, error) {
	return getOne(ctx, s.pool, scanCredential,
		`SELECT `+credentialCols+`
		 FROM credentials WHERE id = $1`, id)
}

// UpdateCredentialSecretEnc replaces a credential's encrypted secret without
// touching rotated_at or DoubleLock; ErrNotFound if absent. Used only by the
// KEK re-wrap path (-rotate-kek): the plaintext is unchanged, only which KEK
// wraps it, so any DoubleLock (independent of the KEK entirely) stays valid.
func (s *PGStore) UpdateCredentialSecretEnc(ctx context.Context, id int64, secretEnc string) error {
	// An attachment to a shared account writes the account (PAMv2's Phase 18).
	if acct, err := s.sharedAccountOf(ctx, id); err != nil {
		return err
	} else if acct != nil {
		return s.SetSharedAccountSecret(ctx, *acct, secretEnc)
	}
	return execExpectingRow(ctx, s.pool, `UPDATE credentials SET secret_enc = $1 WHERE id = $2`, secretEnc, id)
}

// sharedAccountOf is the shared account credential id is attached to, or nil.
func (s *PGStore) sharedAccountOf(ctx context.Context, id int64) (*int64, error) {
	var acct *int64
	err := s.pool.QueryRow(ctx, `SELECT shared_account_id FROM credentials WHERE id = $1`, id).Scan(&acct)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return acct, err
}

// SetCredentialDoubleLock enables DoubleLock on a credential; ErrNotFound if absent.
func (s *PGStore) SetCredentialDoubleLock(ctx context.Context, id int64, holder, verifier, enc string) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE credentials SET double_lock_holder = $1, double_lock_verifier = $2, double_lock_enc = $3 WHERE id = $4`,
		holder, verifier, enc, id)
}

// ClearCredentialDoubleLock disables DoubleLock on a credential; ErrNotFound if absent.
func (s *PGStore) ClearCredentialDoubleLock(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE credentials SET double_lock_holder = '', double_lock_verifier = '', double_lock_enc = '' WHERE id = $1`, id)
}

// CreateTargetGrant adds a grant, populating its ID; ErrConflict if an identical
// grant exists, ErrNotFound if the target is missing.
func (s *PGStore) CreateTargetGrant(ctx context.Context, g *store.TargetGrant) error {
	if g.CredentialID != nil {
		// A scoped grant names a credential on ITS target (Phase 252): one
		// pointing at another target's credential would gate this target and
		// admit nothing. The FK alone cannot say which target the credential
		// belongs to, so it is checked here, matching memstore.
		var n int
		if err := s.pool.QueryRow(ctx, `SELECT count(*) FROM credentials WHERE id = $1 AND target_id = $2`, *g.CredentialID, g.TargetID).Scan(&n); err != nil {
			return err
		}
		if n == 0 {
			return store.ErrNotFound
		}
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO target_grants (target_id, subject_type, subject, created_by, expires_at, time_frame, credential_id, rights, justification, namespaces)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) RETURNING id, created_at`,
		g.TargetID, g.SubjectType, g.Subject, g.CreatedBy, g.ExpiresAt, g.TimeFrame, g.CredentialID, g.Rights, g.Justification, nonNilStrings(g.Namespaces),
	).Scan(&g.ID, &g.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

// ListTargetGrants returns the grants for a target, ordered by ID.
func (s *PGStore) ListTargetGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, target_id, subject_type, subject, created_by, expires_at, time_frame, credential_id, rights,
		        justification, namespaces, last_used_at, created_at FROM target_grants WHERE target_id = $1 ORDER BY id`, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.TargetGrant, error) {
		var g store.TargetGrant
		err := row.Scan(&g.ID, &g.TargetID, &g.SubjectType, &g.Subject, &g.CreatedBy, &g.ExpiresAt, &g.TimeFrame, &g.CredentialID, &g.Rights,
			&g.Justification, &g.Namespaces, &g.LastUsedAt, &g.CreatedAt)
		if len(g.Namespaces) == 0 {
			g.Namespaces = nil
		}
		return g, err
	})
}

// DeleteTargetGrant removes a grant by ID; ErrNotFound if absent.
func (s *PGStore) DeleteTargetGrant(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM target_grants WHERE id = $1`, id)
}

// EffectiveTargetGrants unions a target's direct grants with grants derived from
// its safe's membership, so a target placed in a safe is reachable by the safe's
// members (Phase 17).
func (s *PGStore) EffectiveTargetGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, target_id, subject_type, subject, expires_at, time_frame, NULL::text, credential_id, rights, namespaces FROM target_grants
		  WHERE target_id = $1
		 UNION
		 SELECT sm.id, $1::bigint, sm.subject_type, sm.subject, sm.expires_at, sm.time_frame, sm.permissions, NULL::bigint, ''::text, '{}'::text[]
		   FROM safe_members sm JOIN targets t ON t.safe_id = sm.safe_id
		  WHERE t.id = $1
		 ORDER BY id`, targetID)
	if err != nil {
		return nil, err
	}
	// Every row, bounds included (Phase 240): the DECISION filters expired and
	// out-of-frame rows (auth.CanConnectTargetAt), because whether a target
	// is gated at all must still count them.
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.TargetGrant, error) {
		var g store.TargetGrant
		var perms *string
		err := row.Scan(&g.ID, &g.TargetID, &g.SubjectType, &g.Subject, &g.ExpiresAt, &g.TimeFrame, &perms, &g.CredentialID, &g.Rights, &g.Namespaces)
		if perms != nil {
			g.Permissions = store.ParseSafePermissions(*perms)
		}
		if len(g.Namespaces) == 0 {
			g.Namespaces = nil
		}
		return g, err
	})
	if err != nil {
		return nil, err
	}
	// Label rules (Phase 250). The selector is matched in Go, not SQL: it is a
	// conjunction over a parsed set, which SQL would have to express as a LIKE
	// chain that reads nothing like the one function every other caller uses —
	// and a selector that means two different things in two places is exactly
	// the failure this vocabulary exists to prevent. Only a LABELLED target can
	// match, so an unlabelled one (every target before this phase) costs one
	// cheap read and no rule scan.
	var labels string
	if err := s.pool.QueryRow(ctx, `SELECT labels FROM targets WHERE id = $1`, targetID).Scan(&labels); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, nil // no target, so no labels to match
		}
		return nil, err
	}
	if labels == "" {
		return out, nil
	}
	rules, err := s.ListLabelRules(ctx)
	if err != nil {
		return nil, err
	}
	for _, r := range rules {
		if !r.Matches(labels) {
			continue
		}
		out = append(out, store.TargetGrant{ID: r.ID, TargetID: targetID, SubjectType: r.SubjectType,
			Subject: r.Subject, ExpiresAt: r.ExpiresAt, TimeFrame: r.TimeFrame,
			Permissions: append([]string{}, r.Permissions...), Effect: r.Effect})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

// CreateLabelRule adds a label rule (Phase 250).
func (s *PGStore) CreateLabelRule(ctx context.Context, r *store.LabelRule) error {
	if r.Permissions == nil {
		r.Permissions = store.DefaultSafePermissions()
	}
	if r.Effect == "" {
		r.Effect = store.GrantAllow
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO label_rules (selector, subject_type, subject, effect, permissions, expires_at, time_frame, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, created_at`,
		r.Selector, r.SubjectType, r.Subject, r.Effect, store.JoinSafePermissions(r.Permissions), r.ExpiresAt, r.TimeFrame, r.CreatedBy,
	).Scan(&r.ID, &r.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

const labelRuleCols = `id, selector, subject_type, subject, effect, permissions, expires_at, time_frame, created_by, created_at`

// scanLabelRule scans one label_rules row (labelRuleCols).
func scanLabelRule(row pgx.CollectableRow) (store.LabelRule, error) {
	var r store.LabelRule
	var perms string
	err := row.Scan(&r.ID, &r.Selector, &r.SubjectType, &r.Subject, &r.Effect, &perms, &r.ExpiresAt, &r.TimeFrame, &r.CreatedBy, &r.CreatedAt)
	r.Permissions = store.ParseSafePermissions(perms)
	return r, err
}

// ListLabelRules returns every label rule, ordered by id.
func (s *PGStore) ListLabelRules(ctx context.Context) ([]store.LabelRule, error) {
	return labelRulesFor(ctx, s.pool, nil, nil)
}

// DeleteLabelRule removes a label rule by id.
// The targets an allow rule closed stay closed, in the same transaction.
func (s *PGStore) DeleteLabelRule(ctx context.Context, id int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var r store.LabelRule
	err = tx.QueryRow(ctx, `DELETE FROM label_rules WHERE id = $1 RETURNING selector, subject_type, subject, effect`, id).
		Scan(&r.Selector, &r.SubjectType, &r.Subject, &r.Effect)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if r.Gates() {
		labelled, err := labelledTargets(ctx, tx)
		if err != nil {
			return err
		}
		var closed []int64
		for _, t := range labelled {
			if r.Matches(t.Labels) {
				closed = append(closed, t.ID)
			}
		}
		if err := keepClosed(ctx, tx, closed); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// SweepExpiredGrants deletes every expired grant and safe membership (Phase
// 240), returning the deleted rows.
func (s *PGStore) SweepExpiredGrants(ctx context.Context, now time.Time) ([]store.TargetGrant, []store.SafeMember, error) {
	// Both deletes ride ONE transaction (Phase 248): the caller audits what
	// comes back, so a second statement that fails after the first committed
	// would leave authorization rows deleted with no `grant.expired` event
	// behind them. Either both are gone and both are audited, or neither is.
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	rows, err := tx.Query(ctx,
		`DELETE FROM target_grants WHERE expires_at IS NOT NULL AND expires_at <= $1
		 RETURNING id, target_id, subject_type, subject, created_by, expires_at, time_frame, credential_id, justification, namespaces`, now)
	if err != nil {
		return nil, nil, err
	}
	gs, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.TargetGrant, error) {
		var g store.TargetGrant
		err := row.Scan(&g.ID, &g.TargetID, &g.SubjectType, &g.Subject, &g.CreatedBy, &g.ExpiresAt, &g.TimeFrame, &g.CredentialID, &g.Justification, &g.Namespaces)
		if len(g.Namespaces) == 0 {
			g.Namespaces = nil
		}
		return g, err
	})
	if err != nil {
		return nil, nil, err
	}
	// A grant gone by itself does not open the target it closed. (An expired
	// membership needs nothing: a safe keeps its targets closed by itself.)
	var closed []int64
	for _, g := range gs {
		if g.Gates() {
			closed = append(closed, g.TargetID)
		}
	}
	if err := keepClosed(ctx, tx, closed); err != nil {
		return nil, nil, err
	}
	rows, err = tx.Query(ctx,
		`DELETE FROM safe_members WHERE expires_at IS NOT NULL AND expires_at <= $1
		 RETURNING `+safeMemberCols, now)
	if err != nil {
		return nil, nil, err
	}
	ms, err := pgx.CollectRows(rows, scanSafeMember)
	if err != nil {
		return nil, nil, err
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	sort.Slice(gs, func(i, j int) bool { return gs[i].ID < gs[j].ID })
	sort.Slice(ms, func(i, j int) bool { return ms[i].ID < ms[j].ID })
	return gs, ms, nil
}

// GrantsForSubjects returns every grant naming any of the given subjects, from
// both paths, in one round trip: the subject pairs are sent as two parallel
// text arrays and unnested into a join, so the query cost is one index scan per
// path rather than one query per target. See store.GrantStore for why the
// question is asked from the subject's side.
func (s *PGStore) GrantsForSubjects(ctx context.Context, subjects []store.GrantSubject) ([]store.SubjectGrant, error) {
	return grantsForSubjects(ctx, s.pool, subjects)
}

// reachQuerier is the sliver of pgxpool.Pool and pgx.Tx that the two
// subject-indexed grant reads need, so one implementation serves both.
type reachQuerier interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
}

// ReachGrantSnapshot runs both grant reads inside one read-only REPEATABLE READ
// transaction, so the gated set and the subject's grants describe the same
// instant. READ COMMITTED would not do: it gives each STATEMENT its own
// snapshot, which is exactly the split this method exists to remove.
func (s *PGStore) ReachGrantSnapshot(ctx context.Context, subjects []store.GrantSubject) ([]store.SubjectGrant, []int64, error) {
	tx, err := s.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tx.Rollback(ctx) }() // read-only: nothing to commit
	grants, err := grantsForSubjects(ctx, tx, subjects)
	if err != nil {
		return nil, nil, err
	}
	gated, err := gatedTargetIDs(ctx, tx)
	if err != nil {
		return nil, nil, err
	}
	return grants, gated, nil
}

// grantsForSubjects is GrantsForSubjects' body, taking the querier so the same
// SQL can run on the pool or inside ReachGrantSnapshot's transaction.
func grantsForSubjects(ctx context.Context, q reachQuerier, subjects []store.GrantSubject) ([]store.SubjectGrant, error) {
	if len(subjects) == 0 {
		return []store.SubjectGrant{}, nil
	}
	types := make([]string, len(subjects))
	names := make([]string, len(subjects))
	for i, sub := range subjects {
		types[i], names[i] = sub.Type, sub.Name
	}
	rows, err := q.Query(ctx,
		`WITH subs AS (SELECT * FROM unnest($1::text[], $2::text[]) AS s(subject_type, subject))
		 SELECT g.target_id, t.name, g.subject_type, g.subject, 'grant'::text, NULL::bigint, g.expires_at, g.time_frame, NULL::text, g.credential_id
		   FROM target_grants g
		   JOIN targets t ON t.id = g.target_id
		   JOIN subs ON subs.subject_type = g.subject_type AND subs.subject = g.subject
		 UNION ALL
		 SELECT t.id, t.name, sm.subject_type, sm.subject, 'safe'::text, sm.safe_id, sm.expires_at, sm.time_frame, sm.permissions, NULL::bigint
		   FROM safe_members sm
		   JOIN targets t ON t.safe_id = sm.safe_id
		   JOIN subs ON subs.subject_type = sm.subject_type AND subs.subject = sm.subject
		 ORDER BY 1, 5, 4`, types, names)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.SubjectGrant, error) {
		var g store.SubjectGrant
		var perms *string
		err := row.Scan(&g.TargetID, &g.TargetName, &g.SubjectType, &g.Subject, &g.Via, &g.SafeID, &g.ExpiresAt, &g.TimeFrame, &perms, &g.CredentialID)
		if perms != nil {
			g.Permissions = store.ParseSafePermissions(*perms)
		}
		return g, err
	})
	if err != nil {
		return nil, err
	}
	// The label path (Phase 250), matched in Go against the same selector
	// function every other caller uses — see EffectiveTargetGrants for why it
	// is not expressed in SQL. Both reads go through the SAME querier, so
	// inside ReachGrantSnapshot's transaction they are part of the one
	// snapshot the reach view depends on.
	rules, err := labelRulesFor(ctx, q, types, names)
	if err != nil {
		return nil, err
	}
	if len(rules) > 0 {
		labelled, lerr := labelledTargets(ctx, q)
		if lerr != nil {
			return nil, lerr
		}
		for _, r := range rules {
			for _, t := range labelled {
				if !r.Matches(t.Labels) {
					continue
				}
				out = append(out, store.SubjectGrant{
					TargetID: t.ID, TargetName: t.Name, SubjectType: r.SubjectType, Subject: r.Subject,
					Via: store.GrantViaLabel, ExpiresAt: r.ExpiresAt, TimeFrame: r.TimeFrame,
					Permissions: append([]string{}, r.Permissions...), Effect: r.Effect, Selector: r.Selector,
				})
			}
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].TargetID != out[j].TargetID {
				return out[i].TargetID < out[j].TargetID
			}
			if out[i].Via != out[j].Via {
				return out[i].Via < out[j].Via
			}
			return out[i].Subject < out[j].Subject
		})
	}
	return out, nil
}

// labelledTarget is the sliver of a target the selector matcher needs.
type labelledTarget struct {
	ID     int64
	Name   string
	Labels string
}

// labelledTargets returns every target carrying at least one label. Unlabelled
// targets cannot match any selector, so they are excluded in SQL rather than
// walked in Go.
func labelledTargets(ctx context.Context, q reachQuerier) ([]labelledTarget, error) {
	rows, err := q.Query(ctx, `SELECT id, name, labels FROM targets WHERE labels <> '' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (labelledTarget, error) {
		var t labelledTarget
		err := row.Scan(&t.ID, &t.Name, &t.Labels)
		return t, err
	})
}

// labelRulesFor returns the label rules naming any of the given subjects. With
// nil subject arrays it returns every rule, which is what the gated-set read
// needs (that question is about the target, not a subject).
func labelRulesFor(ctx context.Context, q reachQuerier, types, names []string) ([]store.LabelRule, error) {
	sql := `SELECT ` + labelRuleCols + ` FROM label_rules ORDER BY id`
	args := []any{}
	if types != nil {
		sql = `WITH subs AS (SELECT * FROM unnest($1::text[], $2::text[]) AS s(subject_type, subject))
		       SELECT ` + prefixed(labelRuleCols, "r.") + `
		         FROM label_rules r
		         JOIN subs ON subs.subject_type = r.subject_type AND subs.subject = r.subject
		        ORDER BY r.id`
		args = []any{types, names}
	}
	rows, err := q.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanLabelRule)
}

// GatedTargetIDs returns the ids of targets holding at least one effective
// grant, ascending — the targets that are NOT open to every connect-capable
// principal.
func (s *PGStore) GatedTargetIDs(ctx context.Context) ([]int64, error) {
	return gatedTargetIDs(ctx, s.pool)
}

// gatedTargetIDs is GatedTargetIDs' body, taking the querier for the same
// reason grantsForSubjects does.
func gatedTargetIDs(ctx context.Context, q reachQuerier) ([]int64, error) {
	rows, err := q.Query(ctx,
		`SELECT t.id FROM targets t
		  WHERE EXISTS (SELECT 1 FROM target_grants g WHERE g.target_id = t.id
		                   AND NOT (g.subject_type = 'agent' OR (g.subject_type = 'role' AND g.subject = 'agent')))
		     OR EXISTS (SELECT 1 FROM safe_members sm WHERE sm.safe_id = t.safe_id)
		  ORDER BY t.id`)
	if err != nil {
		return nil, err
	}
	ids, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (int64, error) {
		var id int64
		err := row.Scan(&id)
		return id, err
	})
	if err != nil {
		return nil, err
	}
	// An ALLOW label rule gates its matching targets the way a direct grant
	// does. A DENY rule never gates (Phase 250): subtracting one subject's
	// access must not close the target to everyone else, which is the
	// difference between "the DBAs are excluded from prod" and "nobody can
	// reach prod any more".
	rules, err := labelRulesFor(ctx, q, nil, nil)
	if err != nil {
		return nil, err
	}
	var allow []store.LabelRule
	for _, r := range rules {
		if !r.IsDeny() {
			allow = append(allow, r)
		}
	}
	if len(allow) == 0 {
		return ids, nil
	}
	labelled, err := labelledTargets(ctx, q)
	if err != nil {
		return nil, err
	}
	have := make(map[int64]struct{}, len(ids))
	for _, id := range ids {
		have[id] = struct{}{}
	}
	for _, t := range labelled {
		if _, seen := have[t.ID]; seen {
			continue
		}
		for _, r := range allow {
			if r.Matches(t.Labels) {
				ids = append(ids, t.ID)
				have[t.ID] = struct{}{}
				break
			}
		}
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	return ids, nil
}

// CreateSafe inserts a safe, populating its ID and CreatedAt. Personal is
// set here and only here — see store.Safe.Personal.
func (s *PGStore) CreateSafe(ctx context.Context, sf *store.Safe) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO safes (name, description, require_approval, min_approvers, personal, require_session_mfa, approval_tiers)
		 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, created_at`,
		sf.Name, sf.Description, sf.RequireApproval, sf.MinApprovers, sf.Personal, sf.RequireSessionMFA, sf.ApprovalTiers,
	).Scan(&sf.ID, &sf.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// ListSafes returns safes in the (limit, afterID) window, ordered by ID
// (creation order — the stable order a cursor needs).
func (s *PGStore) ListSafes(ctx context.Context, limit int, afterID int64) ([]store.Safe, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, description, created_at, require_approval, min_approvers, personal, require_session_mfa, approval_tiers
		 FROM safes WHERE id > $1 ORDER BY id LIMIT $2`,
		afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSafe)
}

// UpdateSafe replaces a safe's name, description and approval policy,
// refreshing s.CreatedAt and s.Personal from the stored row; ErrNotFound if
// absent, ErrConflict if the new name belongs to another safe. Personal is
// deliberately NOT in the SET list — see store.Safe.Personal — so whatever
// the caller's struct happened to carry in that field is discarded in favor
// of the true stored value the RETURNING clause reads back.
func (s *PGStore) UpdateSafe(ctx context.Context, sf *store.Safe) error {
	err := s.pool.QueryRow(ctx,
		`UPDATE safes SET name = $1, description = $2, require_approval = $3, min_approvers = $4, require_session_mfa = $5, approval_tiers = $6
		 WHERE id = $7 RETURNING created_at, personal`,
		sf.Name, sf.Description, sf.RequireApproval, sf.MinApprovers, sf.RequireSessionMFA, sf.ApprovalTiers, sf.ID,
	).Scan(&sf.CreatedAt, &sf.Personal)
	switch {
	case pgCode(err) == pgUniqueViolation:
		return store.ErrConflict
	case errors.Is(err, pgx.ErrNoRows):
		return store.ErrNotFound
	}
	return err
}

// GetSafe returns a safe by ID, or ErrNotFound.
func (s *PGStore) GetSafe(ctx context.Context, id int64) (*store.Safe, error) {
	return getOne(ctx, s.pool, scanSafe,
		`SELECT id, name, description, created_at, require_approval, min_approvers, personal, require_session_mfa, approval_tiers FROM safes WHERE id = $1`, id)
}

// DeleteSafe removes a safe by ID (members cascade; targets are unassigned).
// The targets in it stay closed: the safe is what kept them so.
func (s *PGStore) DeleteSafe(ctx context.Context, id int64) error {
	return s.deleteKeepingClosed(ctx, "safes", id, `SELECT id FROM targets WHERE safe_id = $1`, nil)
}

// deleteKeepingClosed deletes the row id of table and leaves the targets that
// closing names requiring a grant, in one transaction. The row is locked
// first, so that nothing new can refer to it between the two: a target placed
// in the safe, or a grant scoped to the credential, waits and then fails.
// first, if any, runs before that, in the same transaction.
func (s *PGStore) deleteKeepingClosed(ctx context.Context, table string, id int64, closing string, first func(tx pgx.Tx) error) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if first != nil {
		if err := first(tx); err != nil {
			return err
		}
	}
	var one int
	err = tx.QueryRow(ctx, `SELECT 1 FROM `+table+` WHERE id = $1 FOR UPDATE`, id).Scan(&one)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, closing, id)
	if err != nil {
		return err
	}
	closed, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if err := keepClosed(ctx, tx, closed); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `DELETE FROM `+table+` WHERE id = $1`, id); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// AddSafeMember adds a member to a safe.
func (s *PGStore) AddSafeMember(ctx context.Context, m *store.SafeMember) error {
	if m.Permissions == nil {
		m.Permissions = store.DefaultSafePermissions()
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO safe_members (safe_id, subject_type, subject, can_manage, created_by, expires_at, time_frame, permissions) VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		m.SafeID, m.SubjectType, m.Subject, m.CanManage, m.CreatedBy, m.ExpiresAt, m.TimeFrame, store.JoinSafePermissions(m.Permissions),
	).Scan(&m.ID)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

const safeMemberCols = `id, safe_id, subject_type, subject, can_manage, created_by, expires_at, time_frame, permissions`

// scanSafeMember scans one safe_members row (safeMemberCols).
func scanSafeMember(row pgx.CollectableRow) (store.SafeMember, error) {
	var m store.SafeMember
	var perms string
	err := row.Scan(&m.ID, &m.SafeID, &m.SubjectType, &m.Subject, &m.CanManage, &m.CreatedBy, &m.ExpiresAt, &m.TimeFrame, &perms)
	m.Permissions = store.ParseSafePermissions(perms)
	return m, err
}

// ListSafeMembers returns a safe's members ordered by id.
func (s *PGStore) ListSafeMembers(ctx context.Context, safeID int64) ([]store.SafeMember, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+safeMemberCols+` FROM safe_members WHERE safe_id = $1 ORDER BY id`, safeID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSafeMember)
}

// DeleteSafeMember removes a safe member by ID, or ErrNotFound.
func (s *PGStore) DeleteSafeMember(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM safe_members WHERE id = $1`, id)
}

// AssignTargetSafe sets (or clears, when safeID is nil) a target's safe.
func (s *PGStore) AssignTargetSafe(ctx context.Context, targetID int64, safeID *int64) error {
	return execExpectingRow(ctx, s.pool, `UPDATE targets SET safe_id = $2 WHERE id = $1`, targetID, safeID)
}

// CreateCredentialDependency declares a consumer of a credential.
func (s *PGStore) CreateCredentialDependency(ctx context.Context, d *store.CredentialDependency) error {
	if d.Port == 0 {
		d.Port = 5985
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO credential_dependencies (credential_id, kind, host, port, name, management_credential_id)
		 VALUES ($1, $2, $3, $4, $5, NULLIF($6, 0)::BIGINT) RETURNING id`,
		d.CredentialID, d.Kind, d.Host, d.Port, d.Name, d.ManagementCredentialID,
	).Scan(&d.ID)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// ListCredentialDependencies returns a credential's declared consumers.
func (s *PGStore) ListCredentialDependencies(ctx context.Context, credentialID int64) ([]store.CredentialDependency, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, credential_id, kind, host, port, name, COALESCE(management_credential_id, 0)
		 FROM credential_dependencies WHERE credential_id = $1 ORDER BY id`, credentialID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.CredentialDependency, error) {
		var d store.CredentialDependency
		err := row.Scan(&d.ID, &d.CredentialID, &d.Kind, &d.Host, &d.Port, &d.Name, &d.ManagementCredentialID)
		return d, err
	})
}

// DeleteCredentialDependency removes a dependency by ID, or ErrNotFound.
func (s *PGStore) DeleteCredentialDependency(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM credential_dependencies WHERE id = $1`, id)
}

// CreateCampaign inserts a certification campaign, populating ID and CreatedAt.
func (s *PGStore) CreateCampaign(ctx context.Context, c *store.Campaign) error {
	if c.Status == "" {
		c.Status = "open"
	}
	return s.pool.QueryRow(ctx,
		`INSERT INTO campaigns (name, created_by, due_at, status, scope_kind, scope_safe_id, scope_subject, recur_days, next_run_at, reviewer, remind_at)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id, created_at`,
		c.Name, c.CreatedBy, c.DueAt, c.Status,
		string(c.ScopeKind), c.ScopeSafeID, c.ScopeSubject, c.RecurDays, c.NextRunAt, c.Reviewer, c.RemindAt,
	).Scan(&c.ID, &c.CreatedAt)
}

// campaignCols is the one column list every campaign read uses, so a field
// cannot reach some reads and quietly miss others.
const campaignCols = `id, name, created_by, created_at, due_at, status, closed_at,
	scope_kind, scope_safe_id, scope_subject, recur_days, next_run_at, reviewer, remind_at`

// ListCampaigns returns all campaigns, newest first.
func (s *PGStore) ListCampaigns(ctx context.Context) ([]store.Campaign, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+campaignCols+` FROM campaigns ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCampaign)
}

// GetCampaign returns a campaign by ID, or ErrNotFound.
func (s *PGStore) GetCampaign(ctx context.Context, id int64) (*store.Campaign, error) {
	return getOne(ctx, s.pool, scanCampaign, `SELECT `+campaignCols+` FROM campaigns WHERE id = $1`, id)
}

// CloseCampaign marks a campaign closed at the given time.
func (s *PGStore) CloseCampaign(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE campaigns SET status = 'closed', closed_at = $2 WHERE id = $1`, id, at)
}

// ListDueCampaigns returns the open recurring anchors whose next run has
// arrived, oldest first. The predicate matches the partial index in migration
// 0029, so this stays a lookup rather than a scan of every campaign ever run.
func (s *PGStore) ListDueCampaigns(ctx context.Context, now time.Time) ([]store.Campaign, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+campaignCols+` FROM campaigns
		WHERE status = 'open' AND recur_days > 0 AND next_run_at IS NOT NULL AND next_run_at <= $1
		ORDER BY next_run_at, id`, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCampaign)
}

// ListCampaignsToRemind returns the open campaigns whose reminder has come due.
func (s *PGStore) ListCampaignsToRemind(ctx context.Context, now time.Time) ([]store.Campaign, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+campaignCols+` FROM campaigns
		WHERE status = 'open' AND remind_at IS NOT NULL AND remind_at <= $1
		ORDER BY remind_at, id`, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCampaign)
}

// SetCampaignRemindAt schedules or cancels a campaign's next reminder.
func (s *PGStore) SetCampaignRemindAt(ctx context.Context, id int64, at *time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE campaigns SET remind_at = $2 WHERE id = $1`, id, at)
}

// SetCampaignNextRun moves an anchor's next occurrence.
func (s *PGStore) SetCampaignNextRun(ctx context.Context, id int64, next time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE campaigns SET next_run_at = $2 WHERE id = $1`, id, next)
}

// AddCampaignItem adds one access item to a campaign.
func (s *PGStore) AddCampaignItem(ctx context.Context, item *store.CampaignItem) error {
	if item.Decision == "" {
		item.Decision = "pending"
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO campaign_items (campaign_id, kind, ref_id, subject_type, subject, detail, granted_by, decision, reviewer)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		item.CampaignID, item.Kind, item.RefID, item.SubjectType, item.Subject, item.Detail, item.GrantedBy, item.Decision, item.Reviewer,
	).Scan(&item.ID)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// ListCampaignItems returns a campaign's items ordered by id.
func (s *PGStore) ListCampaignItems(ctx context.Context, campaignID int64) ([]store.CampaignItem, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+campaignItemCols+` FROM campaign_items WHERE campaign_id = $1 ORDER BY id`, campaignID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCampaignItem)
}

// GetCampaignItem returns one item by ID, or ErrNotFound.
func (s *PGStore) GetCampaignItem(ctx context.Context, id int64) (*store.CampaignItem, error) {
	return getOne(ctx, s.pool, scanCampaignItem, `SELECT `+campaignItemCols+` FROM campaign_items WHERE id = $1`, id)
}

// DecideCampaignItem records a certify/revoke decision on an item.
func (s *PGStore) DecideCampaignItem(ctx context.Context, id int64, decision, decidedBy string, at time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE campaign_items SET decision = $2, decided_by = $3, decided_at = $4 WHERE id = $1`, id, decision, decidedBy, at)
}

// SetCampaignItemReviewer reassigns one item.
func (s *PGStore) SetCampaignItemReviewer(ctx context.Context, itemID int64, reviewer string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE campaign_items SET reviewer = $2 WHERE id = $1`, itemID, reviewer)
}

// ListItemsForReviewer returns the pending items assigned to reviewer across
// every open campaign, oldest first. The join is what makes it a queue: a closed
// campaign's leftovers are not work anybody should still be shown.
func (s *PGStore) ListItemsForReviewer(ctx context.Context, reviewer string) ([]store.CampaignItem, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+prefixed(campaignItemCols, "i.")+`
		FROM campaign_items i JOIN campaigns c ON c.id = i.campaign_id
		WHERE i.reviewer = $1 AND i.decision = 'pending' AND c.status = 'open'
		ORDER BY i.id`, reviewer)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCampaignItem)
}

// prefixed qualifies a comma-separated column list with a table alias, so the
// one column list stays the single source of truth even in a join.
func prefixed(cols, alias string) string {
	parts := strings.Split(cols, ",")
	for i, c := range parts {
		parts[i] = alias + strings.TrimSpace(c)
	}
	return strings.Join(parts, ", ")
}

const campaignItemCols = `id, campaign_id, kind, ref_id, subject_type, subject, detail, granted_by, decision, decided_by, decided_at, reviewer`

// scanCampaign scans one campaign row.
func scanCampaign(row pgx.CollectableRow) (store.Campaign, error) {
	var c store.Campaign
	var scope string
	err := row.Scan(&c.ID, &c.Name, &c.CreatedBy, &c.CreatedAt, &c.DueAt, &c.Status, &c.ClosedAt,
		&scope, &c.ScopeSafeID, &c.ScopeSubject, &c.RecurDays, &c.NextRunAt, &c.Reviewer, &c.RemindAt)
	c.ScopeKind = store.CampaignScope(scope)
	return c, err
}

// scanCampaignItem scans one campaign-item row.
func scanCampaignItem(row pgx.CollectableRow) (store.CampaignItem, error) {
	var it store.CampaignItem
	err := row.Scan(&it.ID, &it.CampaignID, &it.Kind, &it.RefID, &it.SubjectType, &it.Subject, &it.Detail, &it.GrantedBy, &it.Decision, &it.DecidedBy, &it.DecidedAt, &it.Reviewer)
	return it, err
}

// scanSafe scans one safe row.
func scanSafe(row pgx.CollectableRow) (store.Safe, error) {
	var sf store.Safe
	err := row.Scan(&sf.ID, &sf.Name, &sf.Description, &sf.CreatedAt, &sf.RequireApproval, &sf.MinApprovers, &sf.Personal, &sf.RequireSessionMFA, &sf.ApprovalTiers)
	return sf, err
}

// DeleteCredential removes a credential by ID; ErrNotFound if absent.
// The grants scoped to it go with it (ON DELETE CASCADE), and the target they
// closed stays closed. With store.KeepDeleted, what it takes away is kept
// (PAMv2's Phase 37).
func (s *PGStore) DeleteCredential(ctx context.Context, id int64) error {
	k := store.KeepOf(ctx)
	var it *store.DeletedItem
	var keep func(tx pgx.Tx) error
	if k != nil {
		keep = func(tx pgx.Tx) (err error) {
			it, err = keepCredential(ctx, tx, k, id)
			return err
		}
	}
	err := s.deleteKeepingClosed(ctx, "credentials", id,
		`SELECT DISTINCT target_id FROM target_grants WHERE credential_id = $1 AND `+gatingGrant, keep)
	if err == nil && k != nil {
		k.Item = it
	}
	return err
}

// accessRequestCols is the one column list every access-request read uses, so
// a field cannot reach some reads and quietly miss others.
// A request for a directory group (PAMv2's Phase 33) has no target: its
// target_id is NULL, read as 0.
const accessRequestCols = `id, requester, COALESCE(target_id, 0), reason, status, approver, created_at, decided_at,
	expires_at, ticket, required_approvals, approved_by, not_before, one_time, consumed_at, recur_days, next_run_at, approved_as, notes,
	directory_group, group_dn, group_member_dn, group_added_at, group_removed_at, group_end_reason,
	group_attempts, group_next_attempt, group_last_error, group_person_row`

// CreateAccessRequest inserts a request (defaulting status to pending),
// populating its ID and CreatedAt; ErrNotFound if the target is missing.
func (s *PGStore) CreateAccessRequest(ctx context.Context, ar *store.AccessRequest) error {
	if ar.Status == "" {
		ar.Status = "pending"
	}
	if ar.RequiredApprovals < 1 {
		ar.RequiredApprovals = 1
	}
	// One subject: a target, or a directory group (PAMv2's Phase 33), whose
	// row has no target (access_requests_one_subject holds it).
	var target *int64
	if ar.DirectoryGroup == "" || ar.TargetID != 0 {
		target = &ar.TargetID
	}
	// What the directory holds is the worker's to record, never the filer's.
	ar.GroupDN, ar.GroupMemberDN, ar.GroupEndReason, ar.GroupLastError = "", "", "", ""
	ar.GroupAddedAt, ar.GroupRemovedAt, ar.GroupNextAttempt, ar.GroupAttempts = nil, nil, nil, 0
	err := s.pool.QueryRow(ctx,
		`INSERT INTO access_requests (requester, target_id, reason, status, expires_at, ticket, required_approvals, not_before, one_time, recur_days, directory_group, group_person_row)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12) RETURNING id, created_at`,
		ar.Requester, target, ar.Reason, ar.Status, ar.ExpiresAt, ar.Ticket, ar.RequiredApprovals, ar.NotBefore, ar.OneTime, ar.RecurDays, ar.DirectoryGroup, ar.GroupPersonRow,
	).Scan(&ar.ID, &ar.CreatedAt)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// GetAccessRequest returns the access request with the given ID, or ErrNotFound.
func (s *PGStore) GetAccessRequest(ctx context.Context, id int64) (*store.AccessRequest, error) {
	return getOne(ctx, s.pool, scanAccessRequest,
		`SELECT `+accessRequestCols+`
		 FROM access_requests WHERE id = $1`, id)
}

// ListAccessRequests returns requests with the given status (all when status is
// "") in the (limit, afterID) window, ordered by ID.
func (s *PGStore) ListAccessRequests(ctx context.Context, status string, limit int, afterID int64) ([]store.AccessRequest, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+accessRequestCols+`
		 FROM access_requests WHERE ($1 = '' OR status = $1) AND id > $2 ORDER BY id LIMIT $3`,
		status, afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccessRequest)
}

// DecideAccessRequest records an approve/deny decision, approver, and decision
// time; ErrNotFound if the request is missing.
func (s *PGStore) DecideAccessRequest(ctx context.Context, id int64, status, approver string, decidedAt time.Time) error {
	// Compare-and-set on the pending state, not a bare UPDATE by id (2026-08-26
	// audit, M-4). The handler reads status=pending and then writes, so two
	// deciders — one denying, one approving — could both pass the read and the
	// second UPDATE would silently overwrite the first: a deny the operator was
	// told was "final" replaced by an approve. The `status='pending'` predicate
	// makes exactly one of them land; the loser affects no row.
	tag, err := s.pool.Exec(ctx,
		`UPDATE access_requests SET status = $1, approver = $2, decided_at = $3
		 WHERE id = $4 AND status = 'pending'`,
		status, approver, decidedAt.UTC(), id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// The row is either gone or already decided. It existed and was pending
		// when the handler read it a moment ago, so the live cause is a
		// concurrent decision: report a conflict, which the handler maps to 409.
		if _, gerr := s.GetAccessRequest(ctx, id); gerr != nil {
			return gerr // genuinely not found
		}
		return store.ErrConflict
	}
	return nil
}

// ListDueAccessRequests returns the approved recurring anchors whose next run
// has arrived, oldest first.
func (s *PGStore) ListDueAccessRequests(ctx context.Context, now time.Time) ([]store.AccessRequest, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+accessRequestCols+` FROM access_requests
		WHERE status = 'approved' AND recur_days > 0 AND next_run_at IS NOT NULL AND next_run_at <= $1
		ORDER BY next_run_at, id`, now)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccessRequest)
}

// SetAccessRequestNextRun moves an anchor's next occurrence.
func (s *PGStore) SetAccessRequestNextRun(ctx context.Context, id int64, next time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE access_requests SET next_run_at = $2 WHERE id = $1`, id, next)
}

// StopAccessRequestRecurrence ends a recurring anchor's series.
func (s *PGStore) StopAccessRequestRecurrence(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE access_requests SET recur_days = 0, next_run_at = NULL WHERE id = $1`, id)
}

// HasActiveApproval reports whether requester has an approved, unexpired request
// for targetID as of now. A consumed single-use approval is not active.
func (s *PGStore) HasActiveApproval(ctx context.Context, requester string, targetID int64, now time.Time) (bool, error) {
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM access_requests
			WHERE requester = $1 AND target_id = $2 AND status = 'approved'
			  AND expires_at > $3 AND (not_before IS NULL OR not_before <= $3)
			  AND (NOT one_time OR consumed_at IS NULL))`,
		requester, targetID, now.UTC()).Scan(&exists)
	return exists, err
}

// ActiveApprovals returns every approval that could admit requester to targetID
// as of now, without consuming any of them. The ORDER BY mirrors
// ConsumeApproval's selection — standing approvals first (`one_time` sorts
// false before true), then the oldest — so the caller walks them in the order
// the store would have picked them.
func (s *PGStore) ActiveApprovals(ctx context.Context, requester string, targetID int64, now time.Time, limit int) ([]store.AccessRequest, error) {
	if limit <= 0 {
		limit = 1
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+accessRequestCols+`
		 FROM access_requests
		 WHERE requester = $1 AND target_id = $2 AND status = 'approved'
		   AND expires_at > $3 AND (not_before IS NULL OR not_before <= $3)
		   AND (NOT one_time OR consumed_at IS NULL)
		 ORDER BY one_time, id LIMIT $4`,
		requester, targetID, now.UTC(), limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccessRequest)
}

// ConsumeApproval reports whether requester holds an active approval for
// targetID and, when the only active approval is single-use, atomically burns
// it (stamps consumed_at) so it cannot admit a second use. A standing
// approval, when present, is preferred and left untouched. The UPDATE takes
// the row lock, so of two racing consumers exactly one burns the approval —
// the other sees no eligible row and is refused.
func (s *PGStore) ConsumeApproval(ctx context.Context, requester string, targetID int64, now time.Time) (bool, int64, error) {
	var standing bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM access_requests
			WHERE requester = $1 AND target_id = $2 AND status = 'approved'
			  AND expires_at > $3 AND (not_before IS NULL OR not_before <= $3)
			  AND NOT one_time)`,
		requester, targetID, now.UTC()).Scan(&standing)
	if err != nil {
		return false, 0, err
	}
	if standing {
		return true, 0, nil
	}
	var id int64
	err = s.pool.QueryRow(ctx,
		`UPDATE access_requests SET consumed_at = $3
		 WHERE id = (
			SELECT id FROM access_requests
			WHERE requester = $1 AND target_id = $2 AND status = 'approved'
			  AND expires_at > $3 AND (not_before IS NULL OR not_before <= $3)
			  AND one_time AND consumed_at IS NULL
			ORDER BY id LIMIT 1
			FOR UPDATE SKIP LOCKED)
		 RETURNING id`,
		requester, targetID, now.UTC()).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, 0, nil
	}
	if err != nil {
		return false, 0, err
	}
	return true, id, nil
}

// ConsumeApprovalByID claims the one approval the caller named. The active
// predicate is repeated in the UPDATE's WHERE — not taken from the read — so
// the burn is a compare-and-set: two connections racing for the same
// single-use approval both see `consumed_at IS NULL`, the row lock serializes
// them, and the loser's UPDATE matches nothing and returns ok=false. That is
// the caller's cue to try its next candidate, not an error.
//
// A standing approval is never burned, so it takes the cheap path: confirming
// it is active is the whole job, and writing to it on every connect would
// churn the row for nothing.
func (s *PGStore) ConsumeApprovalByID(ctx context.Context, id int64, requester string, targetID int64, now time.Time) (bool, error) {
	var oneTime bool
	err := s.pool.QueryRow(ctx,
		`SELECT one_time FROM access_requests
		 WHERE id = $1 AND requester = $2 AND target_id = $3 AND status = 'approved'
		   AND expires_at > $4 AND (not_before IS NULL OR not_before <= $4)
		   AND (NOT one_time OR consumed_at IS NULL)`,
		id, requester, targetID, now.UTC()).Scan(&oneTime)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !oneTime {
		return true, nil
	}
	var burned int64
	err = s.pool.QueryRow(ctx,
		`UPDATE access_requests SET consumed_at = $4
		 WHERE id = $1 AND requester = $2 AND target_id = $3 AND status = 'approved'
		   AND expires_at > $4 AND (not_before IS NULL OR not_before <= $4)
		   AND one_time AND consumed_at IS NULL
		 RETURNING id`,
		id, requester, targetID, now.UTC()).Scan(&burned)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil // a concurrent use burned it first
	}
	if err != nil {
		return false, err
	}
	return true, nil
}

// SetApprovalState records a multi-approver decision (Phase 21).
// NoteAccessRequest appends an approver's comment to notes; ErrNotFound if absent.
func (s *PGStore) NoteAccessRequest(ctx context.Context, id int64, approver, note string) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE access_requests SET notes = CASE WHEN notes = '' THEN $2 ELSE notes || E'\n' || $2 END WHERE id = $1`,
		id, approver+": "+note)
}

// ShortenAccessRequest moves expires_at earlier, never later; ErrNotFound if absent.
func (s *PGStore) ShortenAccessRequest(ctx context.Context, id int64, expiresAt time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE access_requests SET expires_at = LEAST(expires_at, $2) WHERE id = $1`, id, expiresAt.UTC())
}

// CancelAccessRequest moves an approved request to cancelled (CAS on approved).
func (s *PGStore) CancelAccessRequest(ctx context.Context, id int64, approver string, at time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE access_requests SET status = 'cancelled', approver = $2, decided_at = $3 WHERE id = $1 AND status = 'approved'`,
		id, approver, at.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if _, gerr := s.GetAccessRequest(ctx, id); gerr != nil {
			return gerr
		}
		return store.ErrConflict
	}
	return nil
}

// ExpirePendingAccessRequests moves stale pending requests to expired and returns them.
func (s *PGStore) ExpirePendingAccessRequests(ctx context.Context, olderThan time.Time) ([]store.AccessRequest, error) {
	rows, err := s.pool.Query(ctx,
		`UPDATE access_requests SET status = 'expired', decided_at = now() WHERE status = 'pending' AND created_at < $1
		 RETURNING `+accessRequestCols, olderThan.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAccessRequest)
}

func (s *PGStore) SetApprovalState(ctx context.Context, id int64, approvedBy, approvedAs, status, approver string, decidedAt *time.Time) error {
	// Compare-and-set on pending (2026-08-26 audit, M-4). Both transitions this
	// serves — accumulating another approver (pending->pending) and the final
	// grant (pending->approved) — start from pending, so a request a concurrent
	// deny already moved to "denied" affects no row and reports a conflict
	// rather than silently reviving an approve over the deny.
	tag, err := s.pool.Exec(ctx,
		`UPDATE access_requests SET approved_by = $2, status = $3, approver = $4, decided_at = $5, approved_as = $6
		 WHERE id = $1 AND status = 'pending'`,
		id, approvedBy, status, approver, decidedAt, approvedAs)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		if _, gerr := s.GetAccessRequest(ctx, id); gerr != nil {
			return gerr
		}
		return store.ErrConflict
	}
	return nil
}

// auditChainLockKey serializes chained audit appends across every process sharing
// this database, so the hash chain over audit_events cannot fork. Distinct from
// the migration/broker/leader lock keys.
const auditChainLockKey = int64(0x70616d5f61756463) // "pam_audc"

// EnableAuditChain turns on tamper-evident chaining of the primary audit trail.
func (s *PGStore) EnableAuditChain(key []byte) { s.auditKey = key }

// AppendAudit inserts an audit event, populating its ID and TS. With an audit key
// configured it links the event into the tamper-evident chain in the same
// transaction, under an advisory lock so concurrent writers can't fork the chain.
func (s *PGStore) AppendAudit(ctx context.Context, e *store.AuditEvent) error {
	if c := s.trail.Load(); c != nil {
		out, err := c.Append(ctx, auditchain.Event{Actor: e.Actor, OnBehalfOf: e.OnBehalfOf, Action: e.Action, Detail: e.Detail,
			Scope: e.Scope, SessionID: e.SessionID, Client: e.Client})
		if err != nil {
			return err
		}
		e.ID, e.TS, e.PrevHash, e.HMAC, e.Chain = out.ID, out.TS, out.PrevHash, out.HMAC, store.ChainTrail
		return nil
	}
	if len(s.auditKey) == 0 {
		tx, err := s.pool.Begin(ctx)
		if err != nil {
			return err
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx,
			`INSERT INTO audit_events (actor, action, detail)
			 VALUES ($1, $2, $3) RETURNING id, ts`,
			e.Actor, e.Action, e.Detail,
		).Scan(&e.ID, &e.TS); err != nil {
			return err
		}
		if err := applyIndex(ctx, tx, *e); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, auditChainLockKey); err != nil {
		return err
	}
	var prev []byte
	if err := tx.QueryRow(ctx,
		`SELECT hmac FROM audit_events WHERE chain = 1 ORDER BY id DESC LIMIT 1`).Scan(&prev); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	e.PrevHash = prev
	e.HMAC = store.AuditMAC(s.auditKey, prev, e)
	e.Chain = store.ChainKeyed
	if err := tx.QueryRow(ctx,
		`INSERT INTO audit_events (actor, action, detail, prev_hash, hmac, chain)
		 VALUES ($1, $2, $3, $4, $5, 1) RETURNING id, ts`,
		e.Actor, e.Action, e.Detail, e.PrevHash, e.HMAC,
	).Scan(&e.ID, &e.TS); err != nil {
		return err
	}
	if err := applyIndex(ctx, tx, *e); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// GetAuditHead returns the most recent chained audit event, or (nil, nil) if none.
func (s *PGStore) GetAuditHead(ctx context.Context) (*store.AuditEvent, error) {
	var e store.AuditEvent
	err := s.pool.QueryRow(ctx,
		`SELECT `+auditReadCols+`, prev_hash, hmac
		 FROM audit_events WHERE chain = 1 ORDER BY id DESC LIMIT 1`).
		Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Detail, &e.OnBehalfOf, &e.Scope, &e.SessionID, &e.Client, &e.Chain, &e.PrevHash, &e.HMAC)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// VerifyAuditChain recomputes the chain over every chained audit event in id
// order and reports the first id whose HMAC does not match (0 when intact).
func (s *PGStore) VerifyAuditChain(ctx context.Context) (bool, int64, error) {
	if len(s.auditKey) == 0 {
		return false, 0, errors.New("pgstore: audit chain not enabled")
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, actor, action, detail, prev_hash, hmac
		 FROM audit_events WHERE chain = 1 ORDER BY id ASC`)
	if err != nil {
		return false, 0, err
	}
	defer rows.Close()
	var prev []byte
	for rows.Next() {
		var e store.AuditEvent
		if err := rows.Scan(&e.ID, &e.Actor, &e.Action, &e.Detail, &e.PrevHash, &e.HMAC); err != nil {
			return false, 0, err
		}
		want := store.AuditMAC(s.auditKey, prev, &e)
		if !hmac.Equal(want, e.HMAC) || !bytes.Equal(prev, e.PrevHash) {
			return false, e.ID, nil
		}
		prev = e.HMAC
	}
	return true, 0, rows.Err()
}

// ListAudit returns the most recent audit events, newest first, applying the
// limit semantics defined on store.Store: non-positive means the default page,
// and an oversized limit is CAPPED at store.MaxAuditPage rather than collapsed
// back to the default (which is what this function used to do, so a caller
// asking for 2000 silently received 100 here while receiving all 2000 from
// memstore).
func (s *PGStore) ListAudit(ctx context.Context, limit int) ([]store.AuditEvent, error) {
	limit = store.ClampAuditLimit(limit)
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditReadCols+`
		 FROM audit_events ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}

// CreateCheckout leases a credential within a transaction; ErrConflict if it
// already has an active checkout as of now, ErrNotFound if the credential is missing.
func (s *PGStore) CreateCheckout(ctx context.Context, co *store.Checkout, now time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)

	// Auto-close expired-but-unreturned leases so an expired lease does not block
	// a new checkout (and does not collide with the partial unique index below).
	if _, err := tx.Exec(ctx,
		`UPDATE checkouts SET returned_at = $2
		 WHERE credential_id = $1 AND returned_at IS NULL AND expires_at <= $2`,
		co.CredentialID, now.UTC()); err != nil {
		return err
	}
	// Exclusivity is enforced atomically by the checkouts_one_active_idx partial
	// unique index: a concurrent second insert fails with a unique violation
	// rather than both check-then-inserts racing to success.
	err = tx.QueryRow(ctx,
		`INSERT INTO checkouts (credential_id, target_id, holder, reason, expires_at)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, checked_out_at`,
		co.CredentialID, co.TargetID, co.Holder, co.Reason, co.ExpiresAt,
	).Scan(&co.ID, &co.CheckedOutAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// checkoutCols is the one column list every checkout read uses, so a field
// cannot reach some reads and quietly miss others.
const checkoutCols = `id, credential_id, target_id, holder, reason, checked_out_at, expires_at, returned_at`

// GetActiveCheckout returns the credential's active (unreturned, unexpired)
// checkout as of now, or ErrNotFound.
func (s *PGStore) GetActiveCheckout(ctx context.Context, credentialID int64, now time.Time) (*store.Checkout, error) {
	return getOne(ctx, s.pool, scanCheckout,
		`SELECT `+checkoutCols+`
		 FROM checkouts
		 WHERE credential_id = $1 AND returned_at IS NULL AND expires_at > $2
		 ORDER BY id DESC LIMIT 1`, credentialID, now.UTC())
}

// CheckinCheckout marks a checkout returned; ErrNotFound if missing or already returned.
func (s *PGStore) CheckinCheckout(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE checkouts SET returned_at = $1 WHERE id = $2 AND returned_at IS NULL`, at.UTC(), id)
}

// ReopenCheckout makes a returned checkout unreturned again; ErrNotFound if it
// is missing or was not returned. checkouts_one_active_idx allows one
// unreturned checkout per credential, so a credential that has gained another
// one answers with a unique violation, reported as ErrConflict.
func (s *PGStore) ReopenCheckout(ctx context.Context, id int64) error {
	err := execExpectingRow(ctx, s.pool,
		`UPDATE checkouts SET returned_at = NULL WHERE id = $1 AND returned_at IS NOT NULL`, id)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// ListCheckouts returns checkouts in the (limit, afterID) window, ordered by
// ID; activeOnly limits to unreturned, unexpired ones as of now.
func (s *PGStore) ListCheckouts(ctx context.Context, activeOnly bool, now time.Time, limit int, afterID int64) ([]store.Checkout, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+checkoutCols+`
		 FROM checkouts
		 WHERE ((NOT $1) OR (returned_at IS NULL AND expires_at > $2)) AND id > $3
		 ORDER BY id LIMIT $4`, activeOnly, now.UTC(), afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCheckout)
}

// GetCheckout returns one checkout by ID, or ErrNotFound.
func (s *PGStore) GetCheckout(ctx context.Context, id int64) (*store.Checkout, error) {
	return getOne(ctx, s.pool, scanCheckout, `SELECT `+checkoutCols+` FROM checkouts WHERE id = $1`, id)
}

// ExtendCheckout pushes an active (unreturned, unexpired as of now) checkout's
// expiry to newExpiresAt; ErrNotFound if missing, already returned, or already
// expired.
func (s *PGStore) ExtendCheckout(ctx context.Context, id int64, newExpiresAt, now time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE checkouts SET expires_at = $2 WHERE id = $1 AND returned_at IS NULL AND expires_at > $3`,
		id, newExpiresAt.UTC(), now.UTC())
}

// RecordPasswordHistory appends secretHash to credentialID's history and
// prunes anything beyond the most recent keep entries, in one transaction.
func (s *PGStore) RecordPasswordHistory(ctx context.Context, credentialID int64, secretHash string, at time.Time, keep int) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx,
		`INSERT INTO password_history (credential_id, secret_hash, created_at) VALUES ($1, $2, $3)`,
		credentialID, secretHash, at.UTC()); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM password_history WHERE credential_id = $1 AND id NOT IN (
			SELECT id FROM password_history WHERE credential_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2)`,
		credentialID, keep); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

const secretVersionCols = `id, credential_id, target_id, secret_enc, replaced_at, replaced_by, reason`

// scanSecretVersion scans one credential_secret_versions row (secretVersionCols).
func scanSecretVersion(row pgx.CollectableRow) (store.CredentialSecretVersion, error) {
	var v store.CredentialSecretVersion
	err := row.Scan(&v.ID, &v.CredentialID, &v.TargetID, &v.SecretEnc, &v.ReplacedAt, &v.ReplacedBy, &v.Reason)
	return v, err
}

// AddCredentialSecretVersion records a version and prunes the credential's
// versions to the newest keep, in one transaction; ErrNotFound if the
// credential is gone.
func (s *PGStore) AddCredentialSecretVersion(ctx context.Context, v *store.CredentialSecretVersion, keep int) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	err = tx.QueryRow(ctx,
		`INSERT INTO credential_secret_versions (credential_id, target_id, secret_enc, replaced_by, reason)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, replaced_at`,
		v.CredentialID, v.TargetID, v.SecretEnc, v.ReplacedBy, v.Reason).Scan(&v.ID, &v.ReplacedAt)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	if err != nil {
		return err
	}
	if keep < 0 {
		keep = 0
	}
	if _, err := tx.Exec(ctx,
		`DELETE FROM credential_secret_versions WHERE credential_id = $1 AND id NOT IN (
			SELECT id FROM credential_secret_versions WHERE credential_id = $1 ORDER BY id DESC LIMIT $2)`,
		v.CredentialID, keep); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// ListCredentialSecretVersions returns a credential's versions newest first,
// or — for credentialID 0 — every version by ID.
func (s *PGStore) ListCredentialSecretVersions(ctx context.Context, credentialID int64) ([]store.CredentialSecretVersion, error) {
	q := `SELECT ` + secretVersionCols + ` FROM credential_secret_versions WHERE credential_id = $1 ORDER BY id DESC`
	args := []any{credentialID}
	if credentialID == 0 {
		q, args = `SELECT `+secretVersionCols+` FROM credential_secret_versions ORDER BY id`, nil
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSecretVersion)
}

// TakeCredentialSecretVersion removes one version and returns it, or
// ErrNotFound. One statement, so two concurrent restores cannot both get it.
func (s *PGStore) TakeCredentialSecretVersion(ctx context.Context, id int64) (*store.CredentialSecretVersion, error) {
	return getOne(ctx, s.pool, scanSecretVersion,
		`DELETE FROM credential_secret_versions WHERE id = $1 RETURNING `+secretVersionCols, id)
}

// UpdateCredentialSecretVersionEnc replaces a version's ciphertext, or ErrNotFound.
func (s *PGStore) UpdateCredentialSecretVersionEnc(ctx context.Context, id int64, secretEnc string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE credential_secret_versions SET secret_enc = $1 WHERE id = $2`, secretEnc, id)
}

// RecentPasswordHashes returns up to limit of a credential's most recent
// rotation hashes, newest first.
func (s *PGStore) RecentPasswordHashes(ctx context.Context, credentialID int64, limit int) ([]string, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT secret_hash FROM password_history WHERE credential_id = $1 ORDER BY created_at DESC, id DESC LIMIT $2`,
		credentialID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (string, error) {
		var h string
		err := row.Scan(&h)
		return h, err
	})
}

// scanCheckout maps one result row into a store.Checkout.
func scanCheckout(row pgx.CollectableRow) (store.Checkout, error) {
	var co store.Checkout
	err := row.Scan(&co.ID, &co.CredentialID, &co.TargetID, &co.Holder, &co.Reason,
		&co.CheckedOutAt, &co.ExpiresAt, &co.ReturnedAt)
	return co, err
}

// ExportAudit returns audit events with since <= ts < until, oldest-first; a
// zero since means from the beginning and a zero until means up to now.
func (s *PGStore) ExportAudit(ctx context.Context, since, until time.Time) ([]store.AuditEvent, error) {
	if until.IsZero() {
		until = time.Now()
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditReadCols+`
		 FROM audit_events
		 WHERE ($1::timestamptz IS NULL OR ts >= $1) AND ts < $2
		 ORDER BY id ASC`, nullableTime(since), until.UTC())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}

// ExportAuditActions is ExportAudit filtered to actions, in SQL, so a
// year-long report never loads the rows it does not count.
func (s *PGStore) ExportAuditActions(ctx context.Context, since, until time.Time, actions []string) ([]store.AuditEvent, error) {
	if len(actions) == 0 {
		return []store.AuditEvent{}, nil
	}
	if until.IsZero() {
		until = time.Now()
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditReadCols+`
		 FROM audit_events
		 WHERE ($1::timestamptz IS NULL OR ts >= $1) AND ts < $2 AND action = ANY($3)
		 ORDER BY id ASC`, nullableTime(since), until.UTC(), actions)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}

// AuditActivityByActor counts each actor's rows in the window in SQL, leaving
// out the excluded actions, so the hygiene report never loads the trail.
func (s *PGStore) AuditActivityByActor(ctx context.Context, since, until time.Time, exclude []string) (map[string]int, error) {
	if until.IsZero() {
		until = time.Now()
	}
	if exclude == nil {
		exclude = []string{}
	}
	rows, err := s.pool.Query(ctx,
		`SELECT actor, count(*)
		 FROM audit_events
		 WHERE ($1::timestamptz IS NULL OR ts >= $1) AND ts < $2
		   AND actor <> '' AND NOT (action = ANY($3))
		 GROUP BY actor`, nullableTime(since), until.UTC(), exclude)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var actor string
		var n int
		if err := rows.Scan(&actor, &n); err != nil {
			return nil, err
		}
		out[actor] = n
	}
	return out, rows.Err()
}

// LatestAuditByAction returns the most recent event with the given action, or
// (nil, nil) if there is none.
//
// This runs from periodic maintenance (the retention archiver), not a request
// path, so an index scan on id descending filtered by action is an acceptable
// cost — and it is bounded by LIMIT 1 rather than by a page size that could miss
// the row entirely.
func (s *PGStore) LatestAuditByAction(ctx context.Context, action string) (*store.AuditEvent, error) {
	var e store.AuditEvent
	err := s.pool.QueryRow(ctx,
		`SELECT `+auditReadCols+` FROM audit_events
		 WHERE action = $1 ORDER BY id DESC LIMIT 1`, action).
		Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Detail, &e.OnBehalfOf, &e.Scope, &e.SessionID, &e.Client, &e.Chain)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// AuditSince returns up to limit audit events with id > afterID, oldest-first —
// the cursor read the SIEM forwarder tails the trail with.
func (s *PGStore) AuditSince(ctx context.Context, afterID int64, limit int) ([]store.AuditEvent, error) {
	if limit <= 0 {
		limit = 500
	}
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditReadCols+`
		 FROM audit_events
		 WHERE id > $1
		 ORDER BY id ASC
		 LIMIT $2`, afterID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}

// PruneAuditBefore deletes audit events with ts < cutoff, returning the count.
func (s *PGStore) PruneAuditBefore(ctx context.Context, cutoff time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM audit_events WHERE ts < $1`, cutoff.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// FindAuditDetail reports whether any audit event with the given action has a
// detail containing substr. The substring is matched literally: LIKE wildcards
// in substr are escaped so a caller-supplied value cannot widen the match.
func (s *PGStore) FindAuditDetail(ctx context.Context, action, substr string) (bool, error) {
	quoted := likeLiteral(substr)
	var exists bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM audit_events WHERE action = $1 AND detail LIKE '%' || $2 || '%')`,
		action, quoted).Scan(&exists)
	return exists, err
}

// likeLiteral escapes LIKE's wildcards and its escape character, so a
// caller-supplied substring matches itself and nothing wider.
func likeLiteral(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

// FindAuditEvents returns up to limit audit events with the given action whose
// detail contains substr (matched literally, as FindAuditDetail does), oldest
// first.
func (s *PGStore) FindAuditEvents(ctx context.Context, action, substr string, limit int) ([]store.AuditEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	quoted := likeLiteral(substr)
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditReadCols+`
		 FROM audit_events
		 WHERE action = $1 AND detail LIKE '%' || $2 || '%'
		 ORDER BY id ASC
		 LIMIT $3`, action, quoted, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}

// nullableTime maps the zero time to a SQL NULL (used as "no lower bound").
func nullableTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

// CreateUser inserts a user, populating its ID and CreatedAt; ErrConflict if the username is taken.
// CreateUser always creates an active user — Active on the input struct is
// ignored, deliberately, not read. A bare Go bool cannot tell "the caller
// wants an inactive user" apart from "the caller has never heard of this
// field and left it at its zero value," and the second case must never
// silently create a deactivated account. A caller that genuinely needs a
// freshly-created user to start deactivated (a SCIM POST whose body already
// says active:false) makes a separate UpdateUserActive call right after.
func (s *PGStore) CreateUser(ctx context.Context, u *store.User) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO users (username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, token_expires_at, manager, groups)
		 VALUES ($1, $2, $3, $4, $5, $6, TRUE, $7, $8, $9, $10) RETURNING id, created_at`,
		u.Username, u.Role, u.IPAllowlist, u.DeviceFingerprint, u.ExternalID, u.SlackUserID, u.TokenHash, u.TokenExpiresAt, u.Manager, groupsOrEmpty(u.Groups),
	).Scan(&u.ID, &u.CreatedAt)
	if err != nil {
		if pgCode(err) == pgUniqueViolation {
			return store.ErrConflict
		}
		return err
	}
	u.Active = true
	return nil
}

// groupsOrEmpty is a person's groups as the NOT NULL column takes them.
func groupsOrEmpty(g []string) []string {
	if g == nil {
		return []string{}
	}
	return g
}

// ListUsers returns users in the (limit, afterID) window, ordered by ID.
func (s *PGStore) ListUsers(ctx context.Context, limit int, afterID int64) ([]store.User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE id > $1 ORDER BY id LIMIT $2`,
		afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanUser)
}

// GetUser returns the user with the given ID, or ErrNotFound.
func (s *PGStore) GetUser(ctx context.Context, id int64) (*store.User, error) {
	return getOne(ctx, s.pool, scanUser,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE id = $1`, id)
}

// GetUserByUsername returns the user with the given username, or ErrNotFound.
func (s *PGStore) GetUserByUsername(ctx context.Context, username string) (*store.User, error) {
	return getOne(ctx, s.pool, scanUser,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE username = $1`, username)
}

// ListUsersNamed returns every user whose username equals username ignoring
// case, in id order (users_username_lower_idx, migration 0076).
func (s *PGStore) ListUsersNamed(ctx context.Context, username string) ([]store.User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE lower(username) = lower($1) ORDER BY id`,
		username)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanUser)
}

// GetUserByExternalID returns the user with the given SCIM externalId, or
// ErrNotFound. An empty externalID always misses — WHERE excludes it
// explicitly rather than relying on callers to never pass "", since the
// column's own default is empty and shared by every non-SCIM user.
func (s *PGStore) GetUserByExternalID(ctx context.Context, externalID string) (*store.User, error) {
	if externalID == "" {
		return nil, store.ErrNotFound
	}
	return getOne(ctx, s.pool, scanUser,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE external_id = $1`, externalID)
}

// UpdateUserActive sets a user's SCIM active flag (Phase 149); ErrNotFound if absent.
func (s *PGStore) UpdateUserActive(ctx context.Context, id int64, active bool) error {
	return execExpectingRow(ctx, s.pool, `UPDATE users SET active = $1 WHERE id = $2`, active, id)
}

// SetUserLock places or clears an administrator's lock (Phase 242); until is
// stored only alongside a non-empty reason.
func (s *PGStore) SetUserLock(ctx context.Context, id int64, reason string, until *time.Time) error {
	if reason == "" {
		until = nil
	}
	return execExpectingRow(ctx, s.pool, `UPDATE users SET locked_reason = $1, locked_until = $2 WHERE id = $3`, reason, until, id)
}

// UpdateUserGroups changes a row's groups while it holds the row (PAMv2's
// Phase 23): the second of two changes made at once waits for the first and
// is given what the first left. What the change removed leaves the row's
// sign-in groups and the person's login sessions in the same transaction.
func (s *PGStore) UpdateUserGroups(ctx context.Context, id int64, change func([]string) []string) (before, after []string, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	var username, role string
	err = tx.QueryRow(ctx, `SELECT username, groups, role FROM users WHERE id = $1 FOR UPDATE`, id).Scan(&username, &before, &role)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil, store.ErrNotFound
	}
	if err != nil {
		return nil, nil, err
	}
	if want, ok := store.GroupsRoleGuard(ctx); ok && role != want {
		return nil, nil, store.ErrConflict
	}
	after = groupsOrEmpty(change(slices.Clone(before)))
	removed := []string{}
	for _, g := range before {
		if !slices.Contains(after, g) {
			removed = append(removed, g)
		}
	}
	if _, err := tx.Exec(ctx,
		`UPDATE users SET groups = $1,
		        signin_groups = ARRAY(SELECT g FROM unnest(signin_groups) WITH ORDINALITY AS t(g, n) WHERE g <> ALL($2::text[]) ORDER BY n)
		  WHERE id = $3`, after, removed, id); err != nil {
		return nil, nil, err
	}
	if len(removed) > 0 {
		if _, err := tx.Exec(ctx,
			`UPDATE sessions SET groups = ARRAY(SELECT g FROM unnest(groups) WITH ORDINALITY AS t(g, n) WHERE g <> ALL($1::text[]) ORDER BY n)
			  WHERE lower(username) = lower($2) AND groups && $1::text[]`, removed, username); err != nil {
			return nil, nil, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, err
	}
	if len(before) == 0 {
		before = nil
	}
	if len(after) == 0 {
		after = nil
	}
	return before, after, nil
}

// ListUsersInGroup returns the users whose row holds group, by ID.
func (s *PGStore) ListUsersInGroup(ctx context.Context, group string) ([]store.User, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE groups @> ARRAY[$1::text] ORDER BY id`,
		group)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanUser)
}

// SetUserSignInGroups replaces the groups a user's latest full sign-in
// asserted (fixed in v0.3.1).
func (s *PGStore) SetUserSignInGroups(ctx context.Context, id int64, groups []string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE users SET signin_groups = $1 WHERE id = $2`, groupsOrEmpty(groups), id)
}

// RotateUserToken replaces a user's token hash and expiry (Phase 242).
func (s *PGStore) RotateUserToken(ctx context.Context, id int64, tokenHashHex string, expiresAt *time.Time) error {
	err := execExpectingRow(ctx, s.pool, `UPDATE users SET token_hash = $1, token_expires_at = $2 WHERE id = $3`, tokenHashHex, expiresAt, id)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// UpdateUserExternalID sets a user's SCIM externalId (Phase 149); ErrNotFound
// if absent, ErrConflict if another user already claims the same non-empty value.
func (s *PGStore) UpdateUserExternalID(ctx context.Context, id int64, externalID string) error {
	err := execExpectingRow(ctx, s.pool, `UPDATE users SET external_id = $1 WHERE id = $2`, externalID, id)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// GetUserBySlackUserID returns the user linked to the given Slack member ID
// (Phase 236), or ErrNotFound. An empty id always misses — WHERE excludes it
// explicitly, since the column's default is empty and shared by every
// unlinked user.
func (s *PGStore) GetUserBySlackUserID(ctx context.Context, slackUserID string) (*store.User, error) {
	if slackUserID == "" {
		return nil, store.ErrNotFound
	}
	return getOne(ctx, s.pool, scanUser,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE slack_user_id = $1`, slackUserID)
}

// UpdateUserSlackUserID sets a user's linked Slack member ID (Phase 236);
// ErrNotFound if absent, ErrConflict if another user already claims the same
// non-empty value.
func (s *PGStore) UpdateUserSlackUserID(ctx context.Context, id int64, slackUserID string) error {
	err := execExpectingRow(ctx, s.pool, `UPDATE users SET slack_user_id = $1 WHERE id = $2`, slackUserID, id)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// UpdateUserManager sets or clears a user's direct manager (Phase 256).
func (s *PGStore) UpdateUserManager(ctx context.Context, id int64, manager string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE users SET manager = $1 WHERE id = $2`, manager, id)
}

// UpdateUserRole changes a user's role, leaving username and token untouched;
// ErrNotFound if absent.
func (s *PGStore) UpdateUserRole(ctx context.Context, id int64, role string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE users SET role = $1 WHERE id = $2`, role, id)
}

// UpdateUserIPAllowlist sets a user's source-address restriction (Phase 118);
// ErrNotFound if absent.
func (s *PGStore) UpdateUserIPAllowlist(ctx context.Context, id int64, allowlist string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE users SET ip_allowlist = $1 WHERE id = $2`, allowlist, id)
}

// UpdateUserDeviceFingerprint sets a user's enrolled device-certificate
// fingerprint (Phase 133); ErrNotFound if absent.
func (s *PGStore) UpdateUserDeviceFingerprint(ctx context.Context, id int64, fingerprint string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE users SET device_fingerprint = $1 WHERE id = $2`, fingerprint, id)
}

// GetUserByTokenHash returns the user whose token hash matches, or ErrNotFound.
func (s *PGStore) GetUserByTokenHash(ctx context.Context, tokenHashHex string) (*store.User, error) {
	return getOne(ctx, s.pool, scanUser,
		`SELECT id, username, role, ip_allowlist, device_fingerprint, external_id, slack_user_id, active, token_hash, created_at, locked_reason, locked_until, token_expires_at, manager, groups, signin_groups FROM users WHERE token_hash = $1`,
		tokenHashHex)
}

// DeleteUser removes a user by ID; ErrNotFound if absent.
func (s *PGStore) DeleteUser(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM users WHERE id = $1`, id)
}

// RecordSSHCert stores an issued operator SSH certificate (Phase 28); ErrConflict
// if the serial is already recorded.
func (s *PGStore) RecordSSHCert(ctx context.Context, c *store.SSHCert) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO ssh_certificates (serial, key_id, principal, actor, valid_before)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, issued_at`,
		c.Serial, c.KeyID, c.Principal, c.Actor, c.ValidBefore,
	).Scan(&c.ID, &c.IssuedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// RevokeSSHCert stamps a certificate serial revoked; ErrNotFound if unknown,
// ErrConflict if already revoked.
func (s *PGStore) RevokeSSHCert(ctx context.Context, serial int64, by string, at time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE ssh_certificates SET revoked_at = $2, revoked_by = $3
		 WHERE serial = $1 AND revoked_at IS NULL`, serial, at.UTC(), by)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		// Distinguish "unknown serial" from "already revoked".
		var exists bool
		if e := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM ssh_certificates WHERE serial = $1)`, serial).Scan(&exists); e != nil {
			return e
		}
		if exists {
			return store.ErrConflict
		}
		return store.ErrNotFound
	}
	return nil
}

// ListRevokedSSHCertSerials returns the serials of every revoked certificate.
func (s *PGStore) ListRevokedSSHCertSerials(ctx context.Context) ([]int64, error) {
	rows, err := s.pool.Query(ctx, `SELECT serial FROM ssh_certificates WHERE revoked_at IS NOT NULL ORDER BY serial`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (int64, error) {
		var serial int64
		err := row.Scan(&serial)
		return serial, err
	})
}

// ListSSHCerts returns recent issued certificates, newest first (capped).
func (s *PGStore) ListSSHCerts(ctx context.Context, limit int) ([]store.SSHCert, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := s.pool.Query(ctx,
		`SELECT id, serial, key_id, principal, actor, issued_at, valid_before, revoked_at, revoked_by
		 FROM ssh_certificates ORDER BY id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.SSHCert, error) {
		var c store.SSHCert
		err := row.Scan(&c.ID, &c.Serial, &c.KeyID, &c.Principal, &c.Actor, &c.IssuedAt, &c.ValidBefore, &c.RevokedAt, &c.RevokedBy)
		return c, err
	})
}

// scanVendorGrant maps one vendor_grants row into a store.VendorGrant.
func scanVendorGrant(row pgx.CollectableRow) (store.VendorGrant, error) {
	var g store.VendorGrant
	err := row.Scan(&g.ID, &g.VendorID, &g.TargetID, &g.Principal, &g.Status,
		&g.NotBefore, &g.NotAfter, &g.Approver, &g.ApprovedAt, &g.RevokedAt, &g.CreatedAt)
	return g, err
}

// CreateVendor registers a vendor (Phase 29); ErrConflict on a duplicate username.
func (s *PGStore) CreateVendor(ctx context.Context, v *store.Vendor) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO vendors (username, org, email, disabled) VALUES ($1, $2, $3, $4) RETURNING id, created_at`,
		v.Username, v.Org, v.Email, v.Disabled).Scan(&v.ID, &v.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

const vendorCols = `id, username, org, email, disabled, created_at`

// scanVendor scans one vendors row (vendorCols).
func scanVendor(row pgx.CollectableRow) (store.Vendor, error) {
	var v store.Vendor
	err := row.Scan(&v.ID, &v.Username, &v.Org, &v.Email, &v.Disabled, &v.CreatedAt)
	return v, err
}

// GetVendorByUsername returns the vendor for a login, or ErrNotFound.
func (s *PGStore) GetVendorByUsername(ctx context.Context, username string) (*store.Vendor, error) {
	return getOne(ctx, s.pool, scanVendor, `SELECT `+vendorCols+` FROM vendors WHERE username = $1`, username)
}

// ListVendors returns vendors in the (limit, afterID) window, ordered by ID.
func (s *PGStore) ListVendors(ctx context.Context, limit int, afterID int64) ([]store.Vendor, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+vendorCols+` FROM vendors WHERE id > $1 ORDER BY id LIMIT $2`,
		afterID, limitArg(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanVendor)
}

// UpdateVendorOrg changes a vendor's organization label; ErrNotFound if absent.
func (s *PGStore) UpdateVendorOrg(ctx context.Context, id int64, org string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE vendors SET org = $2 WHERE id = $1`, id, org)
}

// UpdateVendorEmail sets the vendor's on-file contact address, or ErrNotFound.
func (s *PGStore) UpdateVendorEmail(ctx context.Context, id int64, email string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE vendors SET email = $2 WHERE id = $1`, id, email)
}

// CreateVendorGrant records a pending contract grant; ErrNotFound if the vendor
// or target is missing.
func (s *PGStore) CreateVendorGrant(ctx context.Context, g *store.VendorGrant) error {
	if g.Status == "" {
		g.Status = "pending"
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO vendor_grants (vendor_id, target_id, principal, status, not_before, not_after)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at`,
		g.VendorID, g.TargetID, g.Principal, g.Status, g.NotBefore, g.NotAfter).Scan(&g.ID, &g.CreatedAt)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// ApproveVendorGrant flips a pending grant to approved; ErrNotFound if unknown,
// ErrConflict if not pending.
func (s *PGStore) ApproveVendorGrant(ctx context.Context, id int64, approver string, at time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE vendor_grants SET status = 'approved', approver = $2, approved_at = $3
		 WHERE id = $1 AND status = 'pending'`, id, approver, at.UTC())
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		var exists bool
		if e := s.pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM vendor_grants WHERE id = $1)`, id).Scan(&exists); e != nil {
			return e
		}
		if exists {
			return store.ErrConflict
		}
		return store.ErrNotFound
	}
	return nil
}

// RevokeVendorGrant marks a grant revoked; ErrNotFound if unknown.
func (s *PGStore) RevokeVendorGrant(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE vendor_grants SET status = 'revoked', revoked_at = $2 WHERE id = $1`, id, at.UTC())
}

// ListVendorGrants lists a vendor's grants, newest first.
func (s *PGStore) ListVendorGrants(ctx context.Context, vendorID int64) ([]store.VendorGrant, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, vendor_id, target_id, principal, status, not_before, not_after, approver, approved_at, revoked_at, created_at
		 FROM vendor_grants WHERE vendor_id = $1 ORDER BY id DESC`, vendorID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanVendorGrant)
}

// OffboardVendor disables the vendor and revokes all its grants atomically.
func (s *PGStore) OffboardVendor(ctx context.Context, id int64, at time.Time) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	tag, err := tx.Exec(ctx, `UPDATE vendors SET disabled = TRUE WHERE id = $1`, id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	if _, err := tx.Exec(ctx,
		`UPDATE vendor_grants SET status = 'revoked', revoked_at = $2 WHERE vendor_id = $1 AND status <> 'revoked'`,
		id, at.UTC()); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// VendorSessionAllowed reports whether username is a vendor and, if so, whether an
// active contract grant to targetName exists as of now.
func (s *PGStore) VendorSessionAllowed(ctx context.Context, username, targetName, account string, now time.Time) (bool, bool, error) {
	var vendorID int64
	var disabled bool
	err := s.pool.QueryRow(ctx, `SELECT id, disabled FROM vendors WHERE username = $1`, username).Scan(&vendorID, &disabled)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, true, nil // not a vendor — unaffected
	}
	if err != nil {
		return false, false, err
	}
	if disabled {
		return true, false, nil
	}
	var allowed bool
	err = s.pool.QueryRow(ctx,
		`SELECT EXISTS(
			SELECT 1 FROM vendor_grants g JOIN targets t ON t.id = g.target_id
			WHERE g.vendor_id = $1 AND t.name = $2 AND g.status = 'approved' AND g.revoked_at IS NULL
			  AND g.not_after > $3 AND (g.not_before IS NULL OR g.not_before <= $3)
			  AND ($4 = '' OR g.principal = '' OR g.principal = $4))`,
		vendorID, targetName, now.UTC(), account).Scan(&allowed)
	return true, allowed, err
}

// scanAppKey scans one app_keys row into a store.AppKey.
func scanAppKey(row pgx.CollectableRow) (store.AppKey, error) {
	var k store.AppKey
	err := row.Scan(&k.ID, &k.Name, &k.Owner, &k.TokenHash, &k.Disabled, &k.CreatedAt, &k.OIDCSubject, &k.OIDCIssuer)
	return k, err
}

// appKeyCols is the column list scanAppKey reads, in its order.
const appKeyCols = `id, name, owner, token_hash, disabled, created_at, oidc_subject, oidc_issuer`

// scanAppSecretGrant scans one app_secret_grants row into a store.AppSecretGrant.
func scanAppSecretGrant(row pgx.CollectableRow) (store.AppSecretGrant, error) {
	var g store.AppSecretGrant
	err := row.Scan(&g.ID, &g.AppID, &g.CredentialID, &g.Alias, &g.CreatedAt)
	return g, err
}

// CreateAppKey inserts an application identity key, populating ID and CreatedAt.
func (s *PGStore) CreateAppKey(ctx context.Context, k *store.AppKey) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO app_keys (name, owner, token_hash, disabled, oidc_subject, oidc_issuer)
		 VALUES ($1, $2, $3, $4, $5, $6) RETURNING id, created_at`,
		k.Name, k.Owner, k.TokenHash, k.Disabled, k.OIDCSubject, k.OIDCIssuer,
	).Scan(&k.ID, &k.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// GetAppKeyByTokenHash returns the enabled app key whose token hash matches, or
// ErrNotFound (a disabled key is treated as not found).
func (s *PGStore) GetAppKeyByTokenHash(ctx context.Context, tokenHashHex string) (*store.AppKey, error) {
	return getOne(ctx, s.pool, scanAppKey,
		`SELECT `+appKeyCols+`
		 FROM app_keys WHERE token_hash = $1 AND disabled = FALSE`, tokenHashHex)
}

// ListAppKeys returns all application keys ordered by ID.
func (s *PGStore) ListAppKeys(ctx context.Context) ([]store.AppKey, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+appKeyCols+` FROM app_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAppKey)
}

// DeleteAppKey removes an app key by ID (its grants cascade); ErrNotFound if absent.
func (s *PGStore) DeleteAppKey(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM app_keys WHERE id = $1`, id)
}

// CreateScimKey inserts a SCIM client identity key, populating ID and CreatedAt.
func (s *PGStore) CreateScimKey(ctx context.Context, k *store.ScimKey) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO scim_keys (name, owner, token_hash, disabled, manage_groups)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
		k.Name, k.Owner, k.TokenHash, k.Disabled, k.ManageGroups,
	).Scan(&k.ID, &k.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// GetScimKeyByTokenHash returns the enabled SCIM key whose token hash
// matches, or ErrNotFound (a disabled key is treated as not found).
func (s *PGStore) GetScimKeyByTokenHash(ctx context.Context, tokenHashHex string) (*store.ScimKey, error) {
	return getOne(ctx, s.pool, scanScimKey,
		`SELECT id, name, owner, token_hash, disabled, manage_groups, created_at
		 FROM scim_keys WHERE token_hash = $1 AND disabled = FALSE`, tokenHashHex)
}

// ListScimKeys returns all SCIM client keys ordered by ID.
func (s *PGStore) ListScimKeys(ctx context.Context) ([]store.ScimKey, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, owner, token_hash, disabled, manage_groups, created_at FROM scim_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanScimKey)
}

// DeleteScimKey removes a SCIM key by ID; ErrNotFound if absent.
func (s *PGStore) DeleteScimKey(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM scim_keys WHERE id = $1`, id)
}

const scimGroupCols = `id, name, display_name, external_id, created_by, created_at, updated_at`

// CreateScimGroup inserts a provider's group (PAMv2's Phase 23); ErrConflict
// when its name, or a non-empty external id, is another's.
func (s *PGStore) CreateScimGroup(ctx context.Context, g *store.ScimGroup) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO scim_groups (name, display_name, external_id, created_by)
		 VALUES ($1, $2, $3, $4) RETURNING id, created_at, updated_at`,
		g.Name, g.DisplayName, g.ExternalID, g.CreatedBy,
	).Scan(&g.ID, &g.CreatedAt, &g.UpdatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// GetScimGroup returns one provider's group by ID, or ErrNotFound.
func (s *PGStore) GetScimGroup(ctx context.Context, id int64) (*store.ScimGroup, error) {
	return getOne(ctx, s.pool, scanScimGroup, `SELECT `+scimGroupCols+` FROM scim_groups WHERE id = $1`, id)
}

// ListScimGroups returns every provider's group, by ID.
func (s *PGStore) ListScimGroups(ctx context.Context) ([]store.ScimGroup, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+scimGroupCols+` FROM scim_groups ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanScimGroup)
}

// UpdateScimGroup sets a group's written name and external id and stamps it;
// ErrNotFound if absent, ErrConflict when the external id is another's.
func (s *PGStore) UpdateScimGroup(ctx context.Context, id int64, displayName, externalID string) error {
	err := execExpectingRow(ctx, s.pool,
		`UPDATE scim_groups SET display_name = $1, external_id = $2, updated_at = now() WHERE id = $3`, displayName, externalID, id)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// DeleteScimGroup removes a provider's group by ID; ErrNotFound if absent.
func (s *PGStore) DeleteScimGroup(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM scim_groups WHERE id = $1`, id)
}

// CreateEndpointAgent inserts an endpoint agent, populating ID and CreatedAt.
// A duplicate key hash or a second live agent for the target is ErrConflict;
// a missing target is ErrNotFound.
func (s *PGStore) CreateEndpointAgent(ctx context.Context, a *store.EndpointAgent) error {
	if a.Kind == "" {
		a.Kind = store.EndpointAgentTunnel
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO endpoint_agents (name, target_id, kind, key_hash, created_by)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
		a.Name, a.TargetID, a.Kind, a.KeyHash, a.CreatedBy,
	).Scan(&a.ID, &a.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

// GetEndpointAgentByKeyHash returns the agent (revoked or not) whose key hash
// matches, or ErrNotFound.
func (s *PGStore) GetEndpointAgentByKeyHash(ctx context.Context, keyHashHex string) (*store.EndpointAgent, error) {
	return getOne(ctx, s.pool, scanEndpointAgent,
		`SELECT id, name, target_id, kind, key_hash, created_by, created_at, last_seen, revoked_at
		 FROM endpoint_agents WHERE key_hash = $1`, keyHashHex)
}

// GetEndpointAgentForTarget returns the target's unrevoked TUNNEL agent, or
// ErrNotFound: a probe (Phase 266) never becomes the target's dial.
func (s *PGStore) GetEndpointAgentForTarget(ctx context.Context, targetID int64) (*store.EndpointAgent, error) {
	return getOne(ctx, s.pool, scanEndpointAgent,
		`SELECT id, name, target_id, kind, key_hash, created_by, created_at, last_seen, revoked_at
		 FROM endpoint_agents WHERE target_id = $1 AND kind = $2 AND revoked_at IS NULL`, targetID, store.EndpointAgentTunnel)
}

// ListEndpointAgents returns every endpoint agent ordered by ID.
func (s *PGStore) ListEndpointAgents(ctx context.Context) ([]store.EndpointAgent, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, name, target_id, kind, key_hash, created_by, created_at, last_seen, revoked_at
		 FROM endpoint_agents ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanEndpointAgent)
}

// RevokeEndpointAgent stamps revoked_at (left alone if already set); ErrNotFound if absent.
func (s *PGStore) RevokeEndpointAgent(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE endpoint_agents SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1`, id, at)
}

// TouchEndpointAgent records the agent's last connection time; ErrNotFound if absent.
func (s *PGStore) TouchEndpointAgent(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE endpoint_agents SET last_seen = $2 WHERE id = $1`, id, at)
}

// CreateProbeRule inserts a probe block rule, populating ID and CreatedAt;
// a TargetID naming no target is ErrNotFound (0 is stored as NULL: global).
func (s *PGStore) CreateProbeRule(ctx context.Context, r *store.ProbeRule) error {
	var target *int64
	if r.TargetID != 0 {
		target = &r.TargetID
	}
	if r.Action == "" {
		r.Action = store.ProbeActionKill
	}
	err := s.pool.QueryRow(ctx,
		`INSERT INTO probe_rules (target_id, kind, match, port, proto, action, note, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, created_at`,
		target, r.Kind, r.Match, r.Port, r.Proto, r.Action, r.Note, r.CreatedBy,
	).Scan(&r.ID, &r.CreatedAt)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// ListProbeRules returns every probe block rule ordered by ID.
func (s *PGStore) ListProbeRules(ctx context.Context) ([]store.ProbeRule, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, target_id, kind, match, port, proto, action, note, created_by, created_at
		 FROM probe_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanProbeRule)
}

// DeleteProbeRule removes a probe block rule by ID, or ErrNotFound.
func (s *PGStore) DeleteProbeRule(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM probe_rules WHERE id = $1`, id)
}

// CreateRestrictionRule inserts a rule, populating ID and CreatedAt.
func (s *PGStore) CreateRestrictionRule(ctx context.Context, r *store.RestrictionRule) error {
	return s.pool.QueryRow(ctx,
		`INSERT INTO restriction_rules (subject_type, subject, subprotocol, pattern, action, note, created_by)
		 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, created_at`,
		r.SubjectType, r.Subject, r.Subprotocol, r.Pattern, r.Action, r.Note, r.CreatedBy,
	).Scan(&r.ID, &r.CreatedAt)
}

// ListRestrictionRules returns every rule ordered by ID.
func (s *PGStore) ListRestrictionRules(ctx context.Context) ([]store.RestrictionRule, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, subject_type, subject, subprotocol, pattern, action, note, created_by, created_at FROM restriction_rules ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.RestrictionRule, error) {
		var r store.RestrictionRule
		err := row.Scan(&r.ID, &r.SubjectType, &r.Subject, &r.Subprotocol, &r.Pattern, &r.Action, &r.Note, &r.CreatedBy, &r.CreatedAt)
		return r, err
	})
}

// DeleteRestrictionRule removes a rule, or ErrNotFound.
func (s *PGStore) DeleteRestrictionRule(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM restriction_rules WHERE id = $1`, id)
}

// recordingCollectionSelect reads a collection with its contents in one
// statement. ARRAY(subquery) is an empty array, never NULL, for a collection
// with nothing in it, and both lists come back sorted — the order memstore
// keeps them in.
const recordingCollectionSelect = `SELECT c.id, c.name, c.description, c.created_by, c.expires_at, c.created_at,
	ARRAY(SELECT i.recording FROM recording_collection_items i WHERE i.collection_id = c.id ORDER BY i.recording),
	ARRAY(SELECT m.username FROM recording_collection_members m WHERE m.collection_id = c.id ORDER BY m.username)
	FROM recording_collections c`

// scanRecordingCollection scans one recordingCollectionSelect row.
func scanRecordingCollection(row pgx.CollectableRow) (store.RecordingCollection, error) {
	var c store.RecordingCollection
	err := row.Scan(&c.ID, &c.Name, &c.Description, &c.CreatedBy, &c.ExpiresAt, &c.CreatedAt, &c.Recordings, &c.Members)
	if c.Recordings == nil {
		c.Recordings = []string{}
	}
	if c.Members == nil {
		c.Members = []string{}
	}
	return c, err
}

// CreateRecordingCollection inserts an empty collection; ErrConflict if the
// name is taken.
func (s *PGStore) CreateRecordingCollection(ctx context.Context, c *store.RecordingCollection) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO recording_collections (name, description, created_by, expires_at)
		 VALUES ($1, $2, $3, $4) RETURNING id, created_at`,
		c.Name, c.Description, c.CreatedBy, c.ExpiresAt,
	).Scan(&c.ID, &c.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	c.Recordings, c.Members = []string{}, []string{}
	return err
}

// ListRecordingCollections returns every collection with its contents, by ID.
func (s *PGStore) ListRecordingCollections(ctx context.Context) ([]store.RecordingCollection, error) {
	rows, err := s.pool.Query(ctx, recordingCollectionSelect+` ORDER BY c.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanRecordingCollection)
}

// GetRecordingCollection returns one collection with its contents, or ErrNotFound.
func (s *PGStore) GetRecordingCollection(ctx context.Context, id int64) (*store.RecordingCollection, error) {
	return getOne(ctx, s.pool, scanRecordingCollection, recordingCollectionSelect+` WHERE c.id = $1`, id)
}

// DeleteRecordingCollection removes a collection (its items and members
// cascade), or ErrNotFound.
func (s *PGStore) DeleteRecordingCollection(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM recording_collections WHERE id = $1`, id)
}

// addToRecordingCollection inserts one item or member row, mapping a missing
// collection to ErrNotFound and a duplicate to ErrConflict.
func (s *PGStore) addToRecordingCollection(ctx context.Context, sql string, id int64, value, addedBy string) error {
	_, err := s.pool.Exec(ctx, sql, id, value, addedBy)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

// AddRecordingCollectionItem names a recording in a collection.
func (s *PGStore) AddRecordingCollectionItem(ctx context.Context, id int64, recording, addedBy string) error {
	return s.addToRecordingCollection(ctx,
		`INSERT INTO recording_collection_items (collection_id, recording, added_by) VALUES ($1, $2, $3)`, id, recording, addedBy)
}

// RemoveRecordingCollectionItem takes a recording out of a collection, or ErrNotFound.
func (s *PGStore) RemoveRecordingCollectionItem(ctx context.Context, id int64, recording string) error {
	return execExpectingRow(ctx, s.pool,
		`DELETE FROM recording_collection_items WHERE collection_id = $1 AND recording = $2`, id, recording)
}

// AddRecordingCollectionMember lets a username read a collection.
func (s *PGStore) AddRecordingCollectionMember(ctx context.Context, id int64, username, addedBy string) error {
	return s.addToRecordingCollection(ctx,
		`INSERT INTO recording_collection_members (collection_id, username, added_by) VALUES ($1, $2, $3)`, id, username, addedBy)
}

// RemoveRecordingCollectionMember ends a username's access, or ErrNotFound.
func (s *PGStore) RemoveRecordingCollectionMember(ctx context.Context, id int64, username string) error {
	return execExpectingRow(ctx, s.pool,
		`DELETE FROM recording_collection_members WHERE collection_id = $1 AND username = $2`, id, username)
}

// GetTargetHostKey returns the target's host-key pin, or ErrNotFound.
func (s *PGStore) GetTargetHostKey(ctx context.Context, targetID int64) (*store.TargetHostKey, error) {
	return getOne(ctx, s.pool, func(row pgx.CollectableRow) (store.TargetHostKey, error) {
		var k store.TargetHostKey
		err := row.Scan(&k.TargetID, &k.KeyType, &k.Fingerprint, &k.PublicKey, &k.FirstSeen, &k.LastSeen)
		return k, err
	}, `SELECT target_id, key_type, fingerprint, public_key, first_seen, last_seen FROM target_host_keys WHERE target_id = $1`, targetID)
}

// PutTargetHostKey stores or replaces the pin: an unchanged key keeps its
// first_seen, a different key starts over; ErrNotFound if the target is gone.
func (s *PGStore) PutTargetHostKey(ctx context.Context, k *store.TargetHostKey) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO target_host_keys (target_id, key_type, fingerprint, public_key, first_seen, last_seen)
		 VALUES ($1, $2, $3, $4, now(), now())
		 ON CONFLICT (target_id) DO UPDATE SET
		   key_type = EXCLUDED.key_type, fingerprint = EXCLUDED.fingerprint, public_key = EXCLUDED.public_key,
		   first_seen = CASE WHEN target_host_keys.public_key = EXCLUDED.public_key THEN target_host_keys.first_seen ELSE now() END,
		   last_seen = now()
		 RETURNING first_seen, last_seen`,
		k.TargetID, k.KeyType, k.Fingerprint, k.PublicKey,
	).Scan(&k.FirstSeen, &k.LastSeen)
	if pgCode(err) == pgForeignKeyViolation {
		return store.ErrNotFound
	}
	return err
}

// DeleteTargetHostKey removes the pin, or ErrNotFound.
func (s *PGStore) DeleteTargetHostKey(ctx context.Context, targetID int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM target_host_keys WHERE target_id = $1`, targetID)
}

// GrantAppSecret authorizes an app to retrieve a credential's secret.
func (s *PGStore) GrantAppSecret(ctx context.Context, g *store.AppSecretGrant) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO app_secret_grants (app_id, credential_id)
		 VALUES ($1, $2) RETURNING id, created_at`,
		g.AppID, g.CredentialID,
	).Scan(&g.ID, &g.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

// ListAppSecretGrants returns an app's secret grants ordered by id.
func (s *PGStore) ListAppSecretGrants(ctx context.Context, appID int64) ([]store.AppSecretGrant, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT id, app_id, credential_id, COALESCE(alias, ''), created_at FROM app_secret_grants WHERE app_id = $1 ORDER BY id`, appID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAppSecretGrant)
}

// DeleteAppSecretGrant removes a grant by ID, or ErrNotFound.
func (s *PGStore) DeleteAppSecretGrant(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM app_secret_grants WHERE id = $1`, id)
}

// SetAppGrantAlias sets or clears a grant's stable name; an empty alias stores
// NULL, so the partial unique index does not treat two cleared grants as a
// collision.
func (s *PGStore) SetAppGrantAlias(ctx context.Context, grantID int64, alias string) error {
	var stored *string
	if alias != "" {
		stored = &alias
	}
	err := execExpectingRow(ctx, s.pool, `UPDATE app_secret_grants SET alias = $2 WHERE id = $1`, grantID, stored)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// AppCredentialByAlias resolves an alias within ONE app's grants — resolution and
// authorization are the same query, so an alias can never reach a credential this
// app was not granted.
func (s *PGStore) AppCredentialByAlias(ctx context.Context, appID int64, alias string) (int64, error) {
	var credID int64
	err := s.pool.QueryRow(ctx,
		`SELECT credential_id FROM app_secret_grants WHERE app_id = $1 AND alias = $2`,
		appID, alias).Scan(&credID)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, store.ErrNotFound
	}
	return credID, err
}

// AppMayAccessCredential reports whether app appID has a grant for credentialID.
func (s *PGStore) AppMayAccessCredential(ctx context.Context, appID, credentialID int64) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx,
		`SELECT EXISTS(SELECT 1 FROM app_secret_grants WHERE app_id = $1 AND credential_id = $2)`,
		appID, credentialID).Scan(&ok)
	return ok, err
}

// EnsureKeyMaterial atomically claims custody of a named key: the insert either
// wins or is a no-op, and the following select returns whichever value is stored.
// Two replicas racing at startup therefore agree on one key — the loser adopts
// the winner's rather than quietly running with its own.
func (s *PGStore) EnsureKeyMaterial(ctx context.Context, name, value string) (string, error) {
	if _, err := s.pool.Exec(ctx,
		`INSERT INTO key_material (name, value) VALUES ($1, $2) ON CONFLICT (name) DO NOTHING`,
		name, value); err != nil {
		return "", err
	}
	var stored string
	if err := s.pool.QueryRow(ctx,
		`SELECT value FROM key_material WHERE name = $1`, name).Scan(&stored); err != nil {
		return "", err
	}
	return stored, nil
}

// ListKeyMaterial returns every named key envelope, ordered by name.
func (s *PGStore) ListKeyMaterial(ctx context.Context) ([]store.KeyMaterial, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, value FROM key_material ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (store.KeyMaterial, error) {
		var k store.KeyMaterial
		err := row.Scan(&k.Name, &k.Value)
		return k, err
	})
}

// UpdateKeyMaterial replaces a named key's envelope; ErrNotFound if absent.
func (s *PGStore) UpdateKeyMaterial(ctx context.Context, name, value string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE key_material SET value = $2 WHERE name = $1`, name, value)
}

// PutSetting upserts a configuration override, stamping UpdatedAt.
func (s *PGStore) PutSetting(ctx context.Context, st *store.Setting) error {
	return s.pool.QueryRow(ctx,
		`INSERT INTO settings (key, value, secret) VALUES ($1, $2, $3)
		 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, secret = EXCLUDED.secret, updated_at = now()
		 RETURNING updated_at`, st.Key, st.Value, st.Secret).Scan(&st.UpdatedAt)
}

// SwapSetting is a compare-and-swap on one setting: an insert when old is ""
// and the key is absent, else an update while the key still holds old.
func (s *PGStore) SwapSetting(ctx context.Context, key, old, value string) error {
	var tag pgconn.CommandTag
	var err error
	if old == "" {
		tag, err = s.pool.Exec(ctx, `INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING`, key, value)
	} else {
		tag, err = s.pool.Exec(ctx, `UPDATE settings SET value = $3, updated_at = now() WHERE key = $1 AND value = $2`, key, old, value)
	}
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return nil
}

// GetSetting returns the override for key, or ErrNotFound.
func (s *PGStore) GetSetting(ctx context.Context, key string) (*store.Setting, error) {
	return getOne(ctx, s.pool, scanSetting,
		`SELECT key, value, secret, updated_at FROM settings WHERE key = $1`, key)
}

// ListSettings returns all configuration overrides ordered by key.
func (s *PGStore) ListSettings(ctx context.Context) ([]store.Setting, error) {
	rows, err := s.pool.Query(ctx, `SELECT key, value, secret, updated_at FROM settings ORDER BY key`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSetting)
}

// DeleteSetting removes the override for key; ErrNotFound if absent.
func (s *PGStore) DeleteSetting(ctx context.Context, key string) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM settings WHERE key = $1`, key)
}

// CreateProfile inserts a custom permission profile; ErrConflict on a duplicate name.
func (s *PGStore) CreateProfile(ctx context.Context, p *store.Profile) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO profiles (name, capabilities) VALUES ($1, $2) RETURNING id, created_at`,
		p.Name, strings.Join(p.Capabilities, ",")).Scan(&p.ID, &p.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// GetProfile returns the profile with the given name, or ErrNotFound.
func (s *PGStore) GetProfile(ctx context.Context, name string) (*store.Profile, error) {
	return getOne(ctx, s.pool, scanProfile,
		`SELECT id, name, capabilities, created_at FROM profiles WHERE name = $1`, name)
}

// ListProfiles returns all custom profiles ordered by name.
func (s *PGStore) ListProfiles(ctx context.Context) ([]store.Profile, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, capabilities, created_at FROM profiles ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanProfile)
}

// DeleteProfile removes a profile by ID; ErrNotFound if absent.
func (s *PGStore) DeleteProfile(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM profiles WHERE id = $1`, id)
}

// scanProfile maps one result row into a store.Profile, splitting the
// comma-separated capabilities column.
func scanProfile(row pgx.CollectableRow) (store.Profile, error) {
	var p store.Profile
	var caps string
	if err := row.Scan(&p.ID, &p.Name, &caps, &p.CreatedAt); err != nil {
		return p, err
	}
	if caps != "" {
		p.Capabilities = strings.Split(caps, ",")
	}
	return p, nil
}

const brokerAuditCols = `id, ts, actor, on_behalf_of, actor_chain, action, detail, scope, prev_hash, hmac`

// brokerChainLockKey serializes broker-audit appends across every process that
// shares this database (rolling-deploy pod overlap, HA replicas), so the
// keyed-HMAC chain cannot fork. Distinct from the migration advisory-lock key.
const brokerChainLockKey = int64(0x70616d5f6272) // "pam_br"

// AppendBrokerAuditLinked reads the current chain head and inserts the linked
// event as one atomic step, under a Postgres advisory lock held for the whole
// transaction so concurrent writers serialize instead of forking the chain.
func (s *PGStore) AppendBrokerAuditLinked(ctx context.Context, link func(head *store.BrokerAuditEvent) store.BrokerAuditEvent) (store.BrokerAuditEvent, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.BrokerAuditEvent{}, err
	}
	defer tx.Rollback(ctx)
	// The xact lock is released automatically on commit or rollback.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, brokerChainLockKey); err != nil {
		return store.BrokerAuditEvent{}, err
	}
	var head *store.BrokerAuditEvent
	rows, err := tx.Query(ctx, `SELECT `+brokerAuditCols+` FROM broker_audit_events ORDER BY id DESC LIMIT 1`)
	if err != nil {
		return store.BrokerAuditEvent{}, err
	}
	h, err := pgx.CollectExactlyOneRow(rows, scanBrokerAudit)
	if err == nil {
		head = &h
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return store.BrokerAuditEvent{}, err
	}
	ev := link(head)
	if err := tx.QueryRow(ctx,
		`INSERT INTO broker_audit_events (actor, on_behalf_of, actor_chain, action, detail, scope, prev_hash, hmac)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id, ts`,
		ev.Actor, ev.OnBehalfOf, ev.ActorChain, ev.Action, ev.Detail, ev.Scope, ev.PrevHash, ev.HMAC,
	).Scan(&ev.ID, &ev.TS); err != nil {
		return store.BrokerAuditEvent{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return store.BrokerAuditEvent{}, err
	}
	return ev, nil
}

// ListBrokerAudit returns broker audit events oldest-first (id ASC). limit <= 0
// returns the whole chain (for verification); limit > 0 returns the most recent
// limit events, still in chain order.
func (s *PGStore) ListBrokerAudit(ctx context.Context, limit int) ([]store.BrokerAuditEvent, error) {
	var rows pgx.Rows
	var err error
	if limit > 0 {
		rows, err = s.pool.Query(ctx,
			`SELECT `+brokerAuditCols+` FROM (SELECT `+brokerAuditCols+
				` FROM broker_audit_events ORDER BY id DESC LIMIT $1) t ORDER BY id ASC`, limit)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT `+brokerAuditCols+` FROM broker_audit_events ORDER BY id ASC`)
	}
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanBrokerAudit)
}

// GetBrokerAuditHead returns the most recent broker audit event, or (nil, nil)
// when the log is empty.
func (s *PGStore) GetBrokerAuditHead(ctx context.Context) (*store.BrokerAuditEvent, error) {
	e, err := getOne(ctx, s.pool, scanBrokerAudit,
		`SELECT `+brokerAuditCols+` FROM broker_audit_events ORDER BY id DESC LIMIT 1`)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	return e, err
}

// CreateSession inserts a session, populating its ID and CreatedAt.
func (s *PGStore) CreateSession(ctx context.Context, sess *store.Session) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO sessions (username, role, roles, scope, token_hash, expires_at, target_id, remote, user_agent, groups, cert_sha256)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) RETURNING id, created_at`,
		sess.Username, sess.Role, sess.Roles, sess.Scope, sess.TokenHash, sess.ExpiresAt, sess.TargetID, sess.Remote, sess.UserAgent, nonNilStrings(sess.Groups), sess.CertSHA256,
	).Scan(&sess.ID, &sess.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	return err
}

// GetSessionByTokenHash returns a non-expired session matching the token hash,
// or ErrNotFound.
func (s *PGStore) GetSessionByTokenHash(ctx context.Context, tokenHashHex string) (*store.Session, error) {
	return getOne(ctx, s.pool, scanSession,
		`SELECT `+sessionCols+`
		 FROM sessions WHERE token_hash = $1 AND expires_at > now()`, tokenHashHex)
}

// DeleteSession removes the session with the given token hash; ErrNotFound if absent.
func (s *PGStore) DeleteSession(ctx context.Context, tokenHashHex string) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM sessions WHERE token_hash = $1`, tokenHashHex)
}

// ListSessions returns all non-expired login sessions, newest first.
func (s *PGStore) ListSessions(ctx context.Context) ([]store.Session, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+sessionCols+`
		 FROM sessions WHERE expires_at > now() ORDER BY created_at DESC, id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSession)
}

// DeleteSessionByID removes one non-expired session by id and returns it;
// ErrNotFound if there is none. One statement, so the row returned is the row
// deleted — two concurrent revocations of one id cannot both report success.
func (s *PGStore) DeleteSessionByID(ctx context.Context, id int64) (*store.Session, error) {
	return getOne(ctx, s.pool, scanSession,
		`DELETE FROM sessions WHERE id = $1 AND expires_at > now() RETURNING `+sessionCols, id)
}

// DeleteSessionsByUsername revokes every session for a username, returning the count.
func (s *PGStore) DeleteSessionsByUsername(ctx context.Context, username string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE username = $1`, username)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// DeleteExpiredSessions removes login sessions past their expiry.
func (s *PGStore) DeleteExpiredSessions(ctx context.Context, now time.Time) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at <= $1`, now)
	if err != nil {
		return 0, err
	}
	return tag.RowsAffected(), nil
}

// UpsertMFAEnrollment creates or replaces a user's TOTP enrollment, populating CreatedAt.
func (s *PGStore) UpsertMFAEnrollment(ctx context.Context, e *store.MFAEnrollment) error {
	return s.pool.QueryRow(ctx,
		`INSERT INTO mfa_enrollments (username, secret_enc, confirmed, last_totp_step, sealed_as)
		 VALUES ($1, $2, $3, $4, $5)
		 ON CONFLICT (username) DO UPDATE SET secret_enc = EXCLUDED.secret_enc, confirmed = EXCLUDED.confirmed, last_totp_step = EXCLUDED.last_totp_step, sealed_as = EXCLUDED.sealed_as
		 RETURNING created_at`,
		e.Username, e.SecretEnc, e.Confirmed, e.LastTOTPStep, e.SealedAs,
	).Scan(&e.CreatedAt)
}

const mfaEnrollmentCols = `username, secret_enc, confirmed, created_at, last_totp_step, sealed_as`

// scanMFAEnrollment scans one mfa_enrollments row (mfaEnrollmentCols).
//
// last_totp_step must be selected and scanned on every read: a caller that
// re-Upserts an enrollment it read (KEK rotation) would otherwise reset the
// TOTP anti-replay high-water mark to 0 and reopen replay. Until Phase 286 the
// Get and the List each scanned it, and only the List said so.
func scanMFAEnrollment(row pgx.CollectableRow) (store.MFAEnrollment, error) {
	var m store.MFAEnrollment
	err := row.Scan(&m.Username, &m.SecretEnc, &m.Confirmed, &m.CreatedAt, &m.LastTOTPStep, &m.SealedAs)
	return m, err
}

// GetMFAEnrollment returns a user's TOTP enrollment, or ErrNotFound.
func (s *PGStore) GetMFAEnrollment(ctx context.Context, username string) (*store.MFAEnrollment, error) {
	return getOne(ctx, s.pool, scanMFAEnrollment,
		`SELECT `+mfaEnrollmentCols+` FROM mfa_enrollments WHERE username = $1`, username)
}

// ConsumeTOTPStep atomically advances the user's last-used TOTP step: the UPDATE
// affects a row only when step is newer than the stored one, so a replayed code
// (step <= stored) is rejected without a read-modify-write race.
func (s *PGStore) ConsumeTOTPStep(ctx context.Context, username string, step int64) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`UPDATE mfa_enrollments SET last_totp_step = $2 WHERE username = $1 AND $2 > last_totp_step`,
		username, step)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// ListMFAEnrollments returns all enrollments ordered by username.
func (s *PGStore) ListMFAEnrollments(ctx context.Context) ([]store.MFAEnrollment, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+mfaEnrollmentCols+` FROM mfa_enrollments ORDER BY username`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanMFAEnrollment)
}

// DeleteMFAEnrollment removes a user's enrollment and their recovery codes;
// ErrNotFound if the enrollment is absent.
func (s *PGStore) DeleteMFAEnrollment(ctx context.Context, username string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	// Delete recovery codes and the enrollment atomically, so a failure between
	// them can't leave orphaned recovery-code hashes for a user with no enrollment.
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE username = $1`, username); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `DELETE FROM mfa_enrollments WHERE username = $1`, username)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return tx.Commit(ctx)
}

// ReplaceMFARecoveryCodes stores a fresh set of recovery-code hashes for a user
// within a transaction, discarding any previous set.
func (s *PGStore) ReplaceMFARecoveryCodes(ctx context.Context, username string, codeHashes []string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM mfa_recovery_codes WHERE username = $1`, username); err != nil {
		return err
	}
	for _, h := range codeHashes {
		if _, err := tx.Exec(ctx,
			`INSERT INTO mfa_recovery_codes (username, code_hash) VALUES ($1, $2)
			 ON CONFLICT DO NOTHING`, username, h); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// ConsumeMFARecoveryCode removes a matching unused recovery code and reports
// whether one was consumed.
func (s *PGStore) ConsumeMFARecoveryCode(ctx context.Context, username, codeHash string) (bool, error) {
	tag, err := s.pool.Exec(ctx,
		`DELETE FROM mfa_recovery_codes WHERE username = $1 AND code_hash = $2`, username, codeHash)
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() > 0, nil
}

// CountMFARecoveryCodes returns how many recovery codes remain for a user.
func (s *PGStore) CountMFARecoveryCodes(ctx context.Context, username string) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx,
		`SELECT count(*) FROM mfa_recovery_codes WHERE username = $1`, username).Scan(&n)
	return n, err
}

const webauthnCredentialCols = `id, username, credential_id, public_key, attestation_type, attestation_format, transports, aaguid, sign_count, clone_warning, name, created_at, last_used_at`

func scanWebAuthnCredential(row pgx.CollectableRow) (store.WebAuthnCredential, error) {
	var c store.WebAuthnCredential
	err := row.Scan(&c.ID, &c.Username, &c.CredentialID, &c.PublicKey, &c.AttestationType,
		&c.AttestationFormat, &c.Transports, &c.AAGUID, &c.SignCount, &c.CloneWarning,
		&c.Name, &c.CreatedAt, &c.LastUsedAt)
	return c, err
}

// CreateWebAuthnCredential registers a new authenticator, populating ID and CreatedAt.
func (s *PGStore) CreateWebAuthnCredential(ctx context.Context, c *store.WebAuthnCredential) error {
	return s.pool.QueryRow(ctx,
		`INSERT INTO webauthn_credentials (username, credential_id, public_key, attestation_type, attestation_format, transports, aaguid, sign_count, clone_warning, name)
		 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
		 RETURNING id, created_at`,
		c.Username, c.CredentialID, c.PublicKey, c.AttestationType, c.AttestationFormat,
		c.Transports, c.AAGUID, c.SignCount, c.CloneWarning, c.Name,
	).Scan(&c.ID, &c.CreatedAt)
}

// ListWebAuthnCredentials returns every authenticator a user has registered, oldest first.
func (s *PGStore) ListWebAuthnCredentials(ctx context.Context, username string) ([]store.WebAuthnCredential, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+webauthnCredentialCols+` FROM webauthn_credentials WHERE username = $1 ORDER BY id`, username)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanWebAuthnCredential)
}

// GetWebAuthnCredentialByCredentialID looks up an authenticator by the credential ID an assertion presents, or ErrNotFound.
func (s *PGStore) GetWebAuthnCredentialByCredentialID(ctx context.Context, credentialID []byte) (*store.WebAuthnCredential, error) {
	return getOne(ctx, s.pool, scanWebAuthnCredential,
		`SELECT `+webauthnCredentialCols+` FROM webauthn_credentials WHERE credential_id = $1`, credentialID)
}

// UpdateWebAuthnSignCount writes back the sign counter, clone-warning flag and
// last-used time after a successful login.
func (s *PGStore) UpdateWebAuthnSignCount(ctx context.Context, id int64, signCount uint32, cloneWarning bool, usedAt time.Time) error {
	return execExpectingRow(ctx, s.pool,
		`UPDATE webauthn_credentials SET sign_count = $2, clone_warning = $3, last_used_at = $4 WHERE id = $1`,
		id, signCount, cloneWarning, usedAt.UTC())
}

// DeleteWebAuthnCredential removes one authenticator by ID, scoped to username, or ErrNotFound.
func (s *PGStore) DeleteWebAuthnCredential(ctx context.Context, id int64, username string) error {
	return execExpectingRow(ctx, s.pool,
		`DELETE FROM webauthn_credentials WHERE id = $1 AND username = $2`, id, username)
}

// PutWebAuthnChallenge stores (or replaces) the in-flight ceremony state for a
// (username, purpose) pair, best-effort GCing expired rows first.
func (s *PGStore) PutWebAuthnChallenge(ctx context.Context, username, purpose string, sessionData []byte, expiresAt time.Time) error {
	_, _ = s.pool.Exec(ctx, `DELETE FROM mfa_webauthn_challenges WHERE expires_at <= now()`)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO mfa_webauthn_challenges (username, purpose, session_data, expires_at) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (username, purpose) DO UPDATE SET session_data = EXCLUDED.session_data, expires_at = EXCLUDED.expires_at`,
		username, purpose, sessionData, expiresAt.UTC())
	return err
}

// TakeWebAuthnChallenge atomically fetches and deletes an unexpired challenge; ok is false if it is missing or expired.
func (s *PGStore) TakeWebAuthnChallenge(ctx context.Context, username, purpose string, now time.Time) ([]byte, bool, error) {
	var sessionData []byte
	err := s.pool.QueryRow(ctx,
		`DELETE FROM mfa_webauthn_challenges WHERE username = $1 AND purpose = $2 AND expires_at > $3 RETURNING session_data`,
		username, purpose, now.UTC()).Scan(&sessionData)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	return sessionData, true, nil
}

// PutOIDCState stores (or replaces) PKCE verifier/nonce state for an OIDC login,
// best-effort GCing expired rows first.
func (s *PGStore) PutOIDCState(ctx context.Context, state, verifier, nonce string, expiresAt time.Time) error {
	// Best-effort GC of expired rows, then upsert.
	_, _ = s.pool.Exec(ctx, `DELETE FROM oidc_states WHERE expires_at <= now()`)
	_, err := s.pool.Exec(ctx,
		`INSERT INTO oidc_states (state, verifier, nonce, expires_at) VALUES ($1, $2, $3, $4)
		 ON CONFLICT (state) DO UPDATE SET verifier = EXCLUDED.verifier, nonce = EXCLUDED.nonce, expires_at = EXCLUDED.expires_at`,
		state, verifier, nonce, expiresAt.UTC())
	return err
}

// TakeOIDCState atomically deletes and returns an unexpired state; ok is false
// if it is missing or expired.
func (s *PGStore) TakeOIDCState(ctx context.Context, state string, now time.Time) (string, string, bool, error) {
	var verifier, nonce string
	err := s.pool.QueryRow(ctx,
		`DELETE FROM oidc_states WHERE state = $1 AND expires_at > $2 RETURNING verifier, nonce`,
		state, now.UTC()).Scan(&verifier, &nonce)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", false, nil
	}
	if err != nil {
		return "", "", false, err
	}
	return verifier, nonce, true, nil
}

// scanSessionShareInvite maps one session_share_invites row into a
// store.SessionShareInvite.
func scanSessionShareInvite(row pgx.CollectableRow) (store.SessionShareInvite, error) {
	var inv store.SessionShareInvite
	err := row.Scan(&inv.ID, &inv.SessionID, &inv.Mode, &inv.Kind, &inv.Invitee, &inv.Email,
		&inv.Status, &inv.Requester, &inv.Approver, &inv.TokenHash, &inv.CreatedAt,
		&inv.DecidedAt, &inv.ExpiresAt, &inv.ConsumedAt, &inv.RevokedAt)
	return inv, err
}

const sessionShareInviteCols = `id, session_id, mode, kind, invitee, email, status, requester, approver, token_hash, created_at, decided_at, expires_at, consumed_at, revoked_at`

// CreateSessionShareInvite records a pending session-share request.
func (s *PGStore) CreateSessionShareInvite(ctx context.Context, inv *store.SessionShareInvite) error {
	return s.pool.QueryRow(ctx,
		`INSERT INTO session_share_invites (session_id, mode, kind, invitee, email, status, requester)
		 VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, created_at`,
		inv.SessionID, inv.Mode, inv.Kind, inv.Invitee, inv.Email, inv.Status, inv.Requester,
	).Scan(&inv.ID, &inv.CreatedAt)
}

// GetSessionShareInvite returns one invite by id, or ErrNotFound.
func (s *PGStore) GetSessionShareInvite(ctx context.Context, id int64) (*store.SessionShareInvite, error) {
	return getOne(ctx, s.pool, scanSessionShareInvite,
		`SELECT `+sessionShareInviteCols+` FROM session_share_invites WHERE id = $1`, id)
}

// ListSessionShareInvites lists a session's invites, newest first.
func (s *PGStore) ListSessionShareInvites(ctx context.Context, sessionID string) ([]store.SessionShareInvite, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+sessionShareInviteCols+` FROM session_share_invites WHERE session_id = $1 ORDER BY created_at DESC, id DESC`,
		sessionID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSessionShareInvite)
}

// DecideSessionShareInvite records an approve/deny decision; ErrNotFound if
// unknown. The caller (matching DecideAccessRequest's own convention) is
// responsible for checking the invite is still pending before calling this —
// the store layer here trusts that check rather than re-enforcing it, the
// same division of responsibility the access-request approval flow already
// uses.
func (s *PGStore) DecideSessionShareInvite(ctx context.Context, id int64, status, approver string, at time.Time, tokenHash string, expiresAt *time.Time) error {
	var exp *time.Time
	if expiresAt != nil {
		e := expiresAt.UTC()
		exp = &e
	}
	// A denial carries no token and no window, whatever the caller passed: the
	// contract says so and memstore honoured it, while this UPDATE wrote both
	// columns unconditionally until the contract suite covered it (Phase 217).
	if status != "approved" {
		tokenHash, exp = "", nil
	}
	return execExpectingRow(ctx, s.pool,
		`UPDATE session_share_invites SET status = $2, approver = $3, decided_at = $4, token_hash = $5, expires_at = $6 WHERE id = $1`,
		id, status, approver, at.UTC(), tokenHash, exp)
}

// RevokeSessionShareInvite marks an invite revoked, or ErrNotFound.
func (s *PGStore) RevokeSessionShareInvite(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE session_share_invites SET revoked_at = $2 WHERE id = $1`, id, at.UTC())
}

// ConsumeSessionShareInviteByTokenHash atomically redeems an approved,
// unexpired, unrevoked, not-yet-consumed invite matching tokenHash — the
// UPDATE...RETURNING is the single statement that makes this a genuine
// single-use check-and-set rather than a read-then-write race.
func (s *PGStore) ConsumeSessionShareInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.SessionShareInvite, error) {
	return getOne(ctx, s.pool, scanSessionShareInvite,
		`UPDATE session_share_invites SET consumed_at = $2
		 WHERE token_hash = $1 AND status = 'approved' AND revoked_at IS NULL
		   AND consumed_at IS NULL AND expires_at > $2
		 RETURNING `+sessionShareInviteCols,
		tokenHash, now.UTC())
}

// scanApprovalInvite maps one approval_invites row into a store.ApprovalInvite.
const ssoSubjectCols = `id, username, source, issuer, subject, first_seen, last_seen`

func scanSSOSubject(row pgx.CollectableRow) (store.SSOSubject, error) {
	var b store.SSOSubject
	err := row.Scan(&b.ID, &b.Username, &b.Source, &b.Issuer, &b.Subject, &b.FirstSeen, &b.LastSeen)
	return b, err
}

// BindSSOSubject records that a name is one single-sign-on subject's. One
// statement does it: the insert takes a free name; on the unique index over
// lower(username) the update fires only when the row's subject is the same,
// so a name another subject holds returns no row, which is the conflict. Two
// first sign-ins under one name cannot both win.
func (s *PGStore) BindSSOSubject(ctx context.Context, b *store.SSOSubject, at time.Time) (bool, error) {
	var created bool
	err := s.pool.QueryRow(ctx,
		`INSERT INTO sso_subjects (username, source, issuer, subject, first_seen, last_seen)
		 VALUES ($1, $2, $3, $4, $5, $5)
		 ON CONFLICT (lower(username)) DO UPDATE SET last_seen = EXCLUDED.last_seen
		   WHERE sso_subjects.source = EXCLUDED.source
		     AND sso_subjects.issuer = EXCLUDED.issuer
		     AND sso_subjects.subject = EXCLUDED.subject
		 RETURNING `+ssoSubjectCols+`, (xmax = 0)`,
		b.Username, b.Source, b.Issuer, b.Subject, at.UTC(),
	).Scan(&b.ID, &b.Username, &b.Source, &b.Issuer, &b.Subject, &b.FirstSeen, &b.LastSeen, &created)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, store.ErrConflict
	}
	return created, err
}

// ListSSOSubjects returns every held name, oldest first.
func (s *PGStore) ListSSOSubjects(ctx context.Context) ([]store.SSOSubject, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+ssoSubjectCols+` FROM sso_subjects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanSSOSubject)
}

// DeleteSSOSubject releases one held name, or ErrNotFound.
func (s *PGStore) DeleteSSOSubject(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM sso_subjects WHERE id = $1`, id)
}

func scanApprovalInvite(row pgx.CollectableRow) (store.ApprovalInvite, error) {
	var inv store.ApprovalInvite
	err := row.Scan(&inv.ID, &inv.AccessRequestID, &inv.Email, &inv.CreatedBy, &inv.TokenHash,
		&inv.CreatedAt, &inv.ExpiresAt, &inv.Decision, &inv.ConsumedAt, &inv.RevokedAt)
	return inv, err
}

const approvalInviteCols = `id, access_request_id, email, created_by, token_hash, created_at, expires_at, decision, consumed_at, revoked_at`

// CreateApprovalInvite records a new magic-link invite; the caller has
// already generated and hashed the token and computed ExpiresAt.
func (s *PGStore) CreateApprovalInvite(ctx context.Context, inv *store.ApprovalInvite) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO approval_invites (access_request_id, email, created_by, token_hash, expires_at)
		 VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
		inv.AccessRequestID, inv.Email, inv.CreatedBy, inv.TokenHash, inv.ExpiresAt.UTC(),
	).Scan(&inv.ID, &inv.CreatedAt)
	// The schema's two constraints, surfaced as the sentinels the interface
	// promises rather than as raw SQLSTATEs (Phase 217).
	switch pgCode(err) {
	case pgForeignKeyViolation:
		return store.ErrNotFound
	case pgUniqueViolation:
		return store.ErrConflict
	}
	return err
}

// GetApprovalInvite returns one invite by id, or ErrNotFound.
func (s *PGStore) GetApprovalInvite(ctx context.Context, id int64) (*store.ApprovalInvite, error) {
	return getOne(ctx, s.pool, scanApprovalInvite,
		`SELECT `+approvalInviteCols+` FROM approval_invites WHERE id = $1`, id)
}

// ListApprovalInvitesForRequest lists an access request's invites, newest first.
func (s *PGStore) ListApprovalInvitesForRequest(ctx context.Context, accessRequestID int64) ([]store.ApprovalInvite, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+approvalInviteCols+` FROM approval_invites WHERE access_request_id = $1 ORDER BY created_at DESC, id DESC`,
		accessRequestID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanApprovalInvite)
}

// RevokeApprovalInvite marks an invite revoked, or ErrNotFound.
func (s *PGStore) RevokeApprovalInvite(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE approval_invites SET revoked_at = $2 WHERE id = $1`, id, at.UTC())
}

// GetApprovalInviteByTokenHash is the non-consuming preview lookup: it
// refuses (ErrNotFound) an unknown, expired, revoked or already-consumed
// invite, but does not itself write anything — safe to call from a bare
// page load.
func (s *PGStore) GetApprovalInviteByTokenHash(ctx context.Context, tokenHash string) (*store.ApprovalInvite, error) {
	return getOne(ctx, s.pool, scanApprovalInvite,
		`SELECT `+approvalInviteCols+` FROM approval_invites
		 WHERE token_hash = $1 AND revoked_at IS NULL AND consumed_at IS NULL AND expires_at > now()`,
		tokenHash)
}

// ConsumeApprovalInviteByTokenHash atomically redeems an unexpired,
// unrevoked, not-yet-consumed invite matching tokenHash — the
// UPDATE...RETURNING is the single statement that makes this a genuine
// single-use check-and-set rather than a read-then-write race.
func (s *PGStore) ConsumeApprovalInviteByTokenHash(ctx context.Context, tokenHash string, now time.Time) (*store.ApprovalInvite, error) {
	return getOne(ctx, s.pool, scanApprovalInvite,
		`UPDATE approval_invites SET consumed_at = $2
		 WHERE token_hash = $1 AND revoked_at IS NULL AND consumed_at IS NULL AND expires_at > $2
		 RETURNING `+approvalInviteCols,
		tokenHash, now.UTC())
}

// RecordApprovalInviteDecision stamps the outcome on an already-consumed
// invite, or ErrNotFound.
func (s *PGStore) RecordApprovalInviteDecision(ctx context.Context, id int64, decision string) error {
	return execExpectingRow(ctx, s.pool, `UPDATE approval_invites SET decision = $2 WHERE id = $1`, id, decision)
}

// Ping reports whether the database is reachable (readiness probe).
func (s *PGStore) Ping(ctx context.Context) error {
	return s.pool.Ping(ctx)
}

// lockConns bounds the connections that hold locks. It is far above what can
// be held at once (one per background job, a few leases), so that nothing
// waits for one; they are opened when needed and closed when idle.
const lockConns = 64

// WithLeaderLock runs fn only if it can immediately acquire the session-level
// advisory lock for key. It holds the lock on a connection of its own for the
// whole of fn, so across HA replicas exactly one runs the job per tick.
// pg_try_advisory_lock is non-blocking: a replica that doesn't get the lock
// returns ran=false and skips fn rather than piling up behind the leader.
//
// That connection is never one of pool's, which fn needs: when it was, as many
// jobs at once as the pool had connections (four by default on a small
// machine) each held one and waited for another, and the server with them
// (finding GB).
func (s *PGStore) WithLeaderLock(ctx context.Context, key int64, fn func(context.Context) error) (bool, error) {
	conn, err := s.locks.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var got bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, key).Scan(&got); err != nil {
		return false, err
	}
	if !got {
		return false, nil // another replica holds the lock; skip this tick
	}
	// Unlock on the same connection, even if ctx is cancelled mid-run.
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, key)
	return true, fn(ctx)
}

// Close releases the underlying connection pools.
func (s *PGStore) Close() {
	s.locks.Close()
	s.pool.Close()
}

// scanTarget maps one result row into a store.Target.
func scanTarget(row pgx.CollectableRow) (store.Target, error) {
	var t store.Target
	err := row.Scan(&t.ID, &t.Name, &t.Host, &t.Port, &t.OSType, &t.Protocol, &t.RequireApproval, &t.SafeID, &t.RDPClipboard, &t.RDPClipboardAudit, &t.CreatedAt, &t.RequireSessionMFA, &t.Labels, &t.ApprovalTiers, &t.Rights, &t.Critical, &t.Scenario, &t.RequireReason,
		&t.Database, &t.URL, &t.Allow, &t.CA, &t.UserLogin, &t.DisabledAt, &t.DisabledBy, &t.DisabledReason, &t.WebLogin, &t.RequireGrant)
	if len(t.Allow) == 0 {
		t.Allow = nil
	}
	return t, err
}

// targetCols is the column list scanTarget reads, in its order — one
// definition, for the reason sessionCols is one (Phase 301 added the last).
const targetCols = `id, name, host, port, os_type, protocol, require_approval, safe_id, rdp_clipboard, rdp_clipboard_audit, created_at, require_session_mfa, labels, approval_tiers, rights, critical, scenario, require_reason,
	database, url, allow, ca, user_login, disabled_at, disabled_by, disabled_reason, web_login, require_grant`

// scanAccessRequest maps one result row into a store.AccessRequest.
func scanAccessRequest(row pgx.CollectableRow) (store.AccessRequest, error) {
	var ar store.AccessRequest
	err := row.Scan(&ar.ID, &ar.Requester, &ar.TargetID, &ar.Reason, &ar.Status,
		&ar.Approver, &ar.CreatedAt, &ar.DecidedAt, &ar.ExpiresAt, &ar.Ticket,
		&ar.RequiredApprovals, &ar.ApprovedBy, &ar.NotBefore, &ar.OneTime, &ar.ConsumedAt,
		&ar.RecurDays, &ar.NextRunAt, &ar.ApprovedAs, &ar.Notes,
		&ar.DirectoryGroup, &ar.GroupDN, &ar.GroupMemberDN, &ar.GroupAddedAt, &ar.GroupRemovedAt, &ar.GroupEndReason,
		&ar.GroupAttempts, &ar.GroupNextAttempt, &ar.GroupLastError, &ar.GroupPersonRow)
	return ar, err
}

// scanCredential maps one result row into a store.Credential.
func scanCredential(row pgx.CollectableRow) (store.Credential, error) {
	var c store.Credential
	err := row.Scan(&c.ID, &c.TargetID, &c.Username, &c.SecretType, &c.SecretEnc, &c.Provisioner,
		&c.DoubleLockHolder, &c.DoubleLockVerifier, &c.DoubleLockEnc, &c.CreatedAt, &c.RotatedAt,
		&c.HeaderName, &c.TokenURL, &c.ClientID, &c.Scope, &c.PublicKey, &c.Template, &c.RevokeURL, &c.Resource,
		&c.ForUser, &c.ForUserIssuer, &c.ConnectedAt, &c.AuthIssuer, &c.Registration, &c.ScopeChallenge, &c.ClientAuth, &c.SharedAccountID, &c.RestoredAt)
	return c, err
}

// credentialAgentCols are the agent broker's credential columns (migration
// 0078), read by both scanners in this order.
const credentialAgentCols = `header_name, token_url, client_id, scope, public_key, template, revoke_url, oauth_resource,
	for_user, for_user_issuer, connected_at, auth_issuer, registration, scope_challenge, client_auth`

// credentialCols is the column list scanCredential reads, in its order.
// An attachment to a shared account reads the account's envelope (PAMv2's
// Phase 18).
const credentialCols = `id, target_id, username, secret_type,
	COALESCE((SELECT a.secret_enc FROM shared_accounts a WHERE a.id = credentials.shared_account_id), secret_enc),
	is_provisioner, double_lock_holder, double_lock_verifier, double_lock_enc, created_at, rotated_at,
	` + credentialAgentCols + `, shared_account_id, ` + credentialRestoredAt

// credentialRestoredAt is an attachment's account's, as its secret is.
const credentialRestoredAt = `CASE WHEN shared_account_id IS NULL THEN restored_at
	ELSE (SELECT a.restored_at FROM shared_accounts a WHERE a.id = credentials.shared_account_id) END`

// credentialMetaCols is the column list scanCredentialMeta reads, in its order.
const credentialMetaCols = `id, target_id, username, secret_type, is_provisioner, double_lock_holder, created_at, rotated_at,
	` + credentialAgentCols + `, shared_account_id, ` + credentialRestoredAt

// scanCredentialMeta mirrors scanCredential for ListCredentials' narrower
// column list (Phase 145) — SecretEnc, DoubleLockVerifier and DoubleLockEnc
// stay at their zero value, exactly as a caller relying only on json-visible
// fields already expected.
func scanCredentialMeta(row pgx.CollectableRow) (store.Credential, error) {
	var c store.Credential
	err := row.Scan(&c.ID, &c.TargetID, &c.Username, &c.SecretType, &c.Provisioner,
		&c.DoubleLockHolder, &c.CreatedAt, &c.RotatedAt,
		&c.HeaderName, &c.TokenURL, &c.ClientID, &c.Scope, &c.PublicKey, &c.Template, &c.RevokeURL, &c.Resource,
		&c.ForUser, &c.ForUserIssuer, &c.ConnectedAt, &c.AuthIssuer, &c.Registration, &c.ScopeChallenge, &c.ClientAuth, &c.SharedAccountID, &c.RestoredAt)
	return c, err
}

// scanUser maps one result row into a store.User.
func scanUser(row pgx.CollectableRow) (store.User, error) {
	var u store.User
	err := row.Scan(&u.ID, &u.Username, &u.Role, &u.IPAllowlist, &u.DeviceFingerprint, &u.ExternalID, &u.SlackUserID, &u.Active, &u.TokenHash, &u.CreatedAt, &u.LockedReason, &u.LockedUntil, &u.TokenExpiresAt, &u.Manager, &u.Groups, &u.SignInGroups)
	return u, err
}

// scanScimKey maps one result row into a store.ScimKey.
func scanScimKey(row pgx.CollectableRow) (store.ScimKey, error) {
	var k store.ScimKey
	err := row.Scan(&k.ID, &k.Name, &k.Owner, &k.TokenHash, &k.Disabled, &k.ManageGroups, &k.CreatedAt)
	return k, err
}

// scanScimGroup maps one result row into a store.ScimGroup.
func scanScimGroup(row pgx.CollectableRow) (store.ScimGroup, error) {
	var g store.ScimGroup
	err := row.Scan(&g.ID, &g.Name, &g.DisplayName, &g.ExternalID, &g.CreatedBy, &g.CreatedAt, &g.UpdatedAt)
	return g, err
}

// scanEndpointAgent maps one result row into a store.EndpointAgent.
func scanEndpointAgent(row pgx.CollectableRow) (store.EndpointAgent, error) {
	var a store.EndpointAgent
	err := row.Scan(&a.ID, &a.Name, &a.TargetID, &a.Kind, &a.KeyHash, &a.CreatedBy, &a.CreatedAt, &a.LastSeen, &a.RevokedAt)
	return a, err
}

// scanProbeRule maps one result row into a store.ProbeRule; a NULL target_id
// (a global rule) reads as 0.
func scanProbeRule(row pgx.CollectableRow) (store.ProbeRule, error) {
	var r store.ProbeRule
	var target *int64
	err := row.Scan(&r.ID, &target, &r.Kind, &r.Match, &r.Port, &r.Proto, &r.Action, &r.Note, &r.CreatedBy, &r.CreatedAt)
	if target != nil {
		r.TargetID = *target
	}
	return r, err
}

// scanSession maps one result row into a store.Session.
func scanSession(row pgx.CollectableRow) (store.Session, error) {
	var s store.Session
	err := row.Scan(&s.ID, &s.Username, &s.Role, &s.Roles, &s.Scope, &s.TokenHash, &s.CreatedAt, &s.ExpiresAt, &s.TargetID, &s.Remote, &s.UserAgent, &s.LastUsedAt, &s.Groups, &s.CertSHA256)
	return s, err
}

// sessionCols is the column list scanSession reads, in its order. One
// definition, so a column added to the table cannot be selected in one query
// and forgotten in another (Phase 294 added the last two).
const sessionCols = `id, username, role, roles, scope, token_hash, created_at, expires_at, target_id, remote, user_agent, last_used_at, groups, cert_sha256`

// scanSetting maps one result row into a store.Setting.
func scanSetting(row pgx.CollectableRow) (store.Setting, error) {
	var s store.Setting
	err := row.Scan(&s.Key, &s.Value, &s.Secret, &s.UpdatedAt)
	return s, err
}

// scanAuditEvent maps one result row into a store.AuditEvent, for the read paths
// that project (id, ts, actor, action, detail). It is one definition so that the
// three list/export/tail closures that used to each inline this scan cannot drift
// when a column is added — the exact shape the review flagged as most at risk.
func scanAuditEvent(row pgx.CollectableRow) (store.AuditEvent, error) {
	var e store.AuditEvent
	err := row.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Detail, &e.OnBehalfOf, &e.Scope, &e.SessionID, &e.Client, &e.Chain)
	return e, err
}

// auditReadCols are the columns scanAuditEvent reads: the row, the chain
// library's columns and the chain it is in (PAMv2's Phase 6), as memstore
// returns them.
const auditReadCols = `id, ts, actor, action, detail, on_behalf_of, scope, session_id, client, chain`

// scanBrokerAudit maps one result row into a store.BrokerAuditEvent.
func scanBrokerAudit(row pgx.CollectableRow) (store.BrokerAuditEvent, error) {
	var e store.BrokerAuditEvent
	err := row.Scan(&e.ID, &e.TS, &e.Actor, &e.OnBehalfOf, &e.ActorChain, &e.Action, &e.Detail, &e.Scope, &e.PrevHash, &e.HMAC)
	return e, err
}

// --- shared-secret account groups (Phase 315) ---

// credentialGroupSelect reads a group with its members in one statement.
const credentialGroupSelect = `SELECT g.id, g.name, g.created_by, g.created_at,
	ARRAY(SELECT m.credential_id FROM credential_group_members m WHERE m.group_id = g.id ORDER BY m.credential_id)
	FROM credential_groups g`

func scanCredentialGroup(row pgx.CollectableRow) (store.CredentialGroup, error) {
	var g store.CredentialGroup
	err := row.Scan(&g.ID, &g.Name, &g.CreatedBy, &g.CreatedAt, &g.Members)
	if g.Members == nil {
		g.Members = []int64{}
	}
	return g, err
}

// CreateCredentialGroup inserts an empty group; ErrConflict on a taken name.
func (s *PGStore) CreateCredentialGroup(ctx context.Context, g *store.CredentialGroup) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO credential_groups (name, created_by) VALUES ($1, $2) RETURNING id, created_at`,
		g.Name, g.CreatedBy).Scan(&g.ID, &g.CreatedAt)
	if pgCode(err) == pgUniqueViolation {
		return store.ErrConflict
	}
	g.Members = []int64{}
	return err
}

// ListCredentialGroups returns every group with its members, by ID.
func (s *PGStore) ListCredentialGroups(ctx context.Context) ([]store.CredentialGroup, error) {
	rows, err := s.pool.Query(ctx, credentialGroupSelect+` ORDER BY g.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanCredentialGroup)
}

// GetCredentialGroup returns one group, or ErrNotFound.
func (s *PGStore) GetCredentialGroup(ctx context.Context, id int64) (*store.CredentialGroup, error) {
	return getOne(ctx, s.pool, scanCredentialGroup, credentialGroupSelect+` WHERE g.id = $1`, id)
}

// DeleteCredentialGroup removes a group, or ErrNotFound.
func (s *PGStore) DeleteCredentialGroup(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM credential_groups WHERE id = $1`, id)
}

// AddCredentialGroupMember puts a credential in a group: ErrNotFound if either
// is missing, ErrConflict if the credential is already in a group.
func (s *PGStore) AddCredentialGroupMember(ctx context.Context, groupID, credentialID int64, addedBy string) error {
	_, err := s.pool.Exec(ctx,
		`INSERT INTO credential_group_members (group_id, credential_id, added_by) VALUES ($1, $2, $3)`,
		groupID, credentialID, addedBy)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case pgForeignKeyViolation:
		return store.ErrNotFound
	}
	return err
}

// RemoveCredentialGroupMember takes a credential out of a group, or ErrNotFound.
func (s *PGStore) RemoveCredentialGroupMember(ctx context.Context, groupID, credentialID int64) error {
	return execExpectingRow(ctx, s.pool,
		`DELETE FROM credential_group_members WHERE group_id = $1 AND credential_id = $2`, groupID, credentialID)
}

// CredentialGroupOf returns the group a credential belongs to, or ErrNotFound.
func (s *PGStore) CredentialGroupOf(ctx context.Context, credentialID int64) (*store.CredentialGroup, error) {
	return getOne(ctx, s.pool, scanCredentialGroup,
		credentialGroupSelect+` WHERE g.id = (SELECT group_id FROM credential_group_members WHERE credential_id = $1)`, credentialID)
}

// CreatePersonalToken inserts a person's own token (PAMv2's Phase 11).
func (s *PGStore) CreatePersonalToken(ctx context.Context, t *store.PersonalToken) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO personal_tokens (username, name, token_hash, expires_at) VALUES ($1, $2, $3, $4) RETURNING id, created_at`,
		t.Username, t.Name, t.TokenHash, t.ExpiresAt.UTC()).Scan(&t.ID, &t.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case "23503": // foreign_key_violation: the owner has no row
		return store.ErrNotFound
	}
	return err
}

func scanPersonalToken(row pgx.Row) (*store.PersonalToken, error) {
	var t store.PersonalToken
	if err := row.Scan(&t.ID, &t.Username, &t.Name, &t.TokenHash, &t.ExpiresAt, &t.CreatedAt, &t.LastUsedAt); err != nil {
		return nil, err
	}
	return &t, nil
}

const personalTokenColumns = `id, username, name, token_hash, expires_at, created_at, last_used_at`

// GetPersonalTokenByHash returns the token with that hash, or ErrNotFound.
func (s *PGStore) GetPersonalTokenByHash(ctx context.Context, tokenHashHex string) (*store.PersonalToken, error) {
	t, err := scanPersonalToken(s.pool.QueryRow(ctx, `SELECT `+personalTokenColumns+` FROM personal_tokens WHERE token_hash = $1`, tokenHashHex))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	return t, err
}

// ListPersonalTokens returns one person's tokens, or everyone's, oldest first.
func (s *PGStore) ListPersonalTokens(ctx context.Context, username string) ([]store.PersonalToken, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+personalTokenColumns+` FROM personal_tokens WHERE $1 = '' OR username = $1 ORDER BY id`, username)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.PersonalToken, error) {
		t, err := scanPersonalToken(r)
		if err != nil {
			return store.PersonalToken{}, err
		}
		return *t, nil
	})
}

// DeletePersonalToken removes one, or ErrNotFound.
func (s *PGStore) DeletePersonalToken(ctx context.Context, id int64) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM personal_tokens WHERE id = $1`, id)
}

// TouchPersonalToken stamps LastUsedAt.
func (s *PGStore) TouchPersonalToken(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE personal_tokens SET last_used_at = $2 WHERE id = $1`, id, at.UTC())
}

// TouchSession stamps a session's LastUsedAt (PAMv2's Phase 12).
func (s *PGStore) TouchSession(ctx context.Context, id int64, at time.Time) error {
	return execExpectingRow(ctx, s.pool, `UPDATE sessions SET last_used_at = $2 WHERE id = $1`, id, at.UTC())
}

const mfaRescueColumns = `id, username, code_hash, requested_by, approved_by, created_at, expires_at, used_at`

func scanMFARescue(row pgx.Row) (store.MFARescue, error) {
	var r store.MFARescue
	err := row.Scan(&r.ID, &r.Username, &r.CodeHash, &r.RequestedBy, &r.ApprovedBy, &r.CreatedAt, &r.ExpiresAt, &r.UsedAt)
	return r, err
}

// CreateMFARescue inserts an administrator's rescue (PAMv2's Phase 12).
func (s *PGStore) CreateMFARescue(ctx context.Context, r *store.MFARescue) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO mfa_rescues (username, code_hash, requested_by, approved_by, expires_at) VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
		r.Username, r.CodeHash, r.RequestedBy, r.ApprovedBy, r.ExpiresAt.UTC()).Scan(&r.ID, &r.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case "23503":
		return store.ErrNotFound
	}
	return err
}

// ListMFARescues returns every rescue, newest first.
func (s *PGStore) ListMFARescues(ctx context.Context) ([]store.MFARescue, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+mfaRescueColumns+` FROM mfa_rescues ORDER BY id DESC`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.MFARescue, error) { return scanMFARescue(r) })
}

// ApproveMFARescue approves a waiting rescue and sets its code.
func (s *PGStore) ApproveMFARescue(ctx context.Context, id int64, approver, codeHash string, now time.Time) error {
	tag, err := s.pool.Exec(ctx,
		`UPDATE mfa_rescues SET approved_by = $2, code_hash = $3
		  WHERE id = $1 AND code_hash = '' AND used_at IS NULL AND expires_at > $4`, id, approver, codeHash, now.UTC())
	if err != nil {
		if pgCode(err) == pgUniqueViolation {
			return store.ErrConflict
		}
		return err
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var exists bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mfa_rescues WHERE id = $1)`, id).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return store.ErrNotFound
	}
	return store.ErrConflict
}

// ConsumeMFARescue spends a rescue in one statement.
func (s *PGStore) ConsumeMFARescue(ctx context.Context, username, codeHash string, now time.Time) (bool, error) {
	if codeHash == "" {
		return false, nil
	}
	tag, err := s.pool.Exec(ctx,
		`UPDATE mfa_rescues SET used_at = $3
		  WHERE username = $1 AND code_hash = $2 AND approved_by <> '' AND used_at IS NULL AND expires_at > $3`, username, codeHash, now.UTC())
	if err != nil {
		return false, err
	}
	return tag.RowsAffected() == 1, nil
}

// RememberMFA records a browser that proved username's factor (PAMv2's Phase 12).
func (s *PGStore) RememberMFA(ctx context.Context, username, tokenHash string, expiresAt time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO mfa_remembers (token_hash, username, expires_at) VALUES ($1, $2, $3)`, tokenHash, username, expiresAt.UTC())
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case "23503":
		return store.ErrNotFound
	}
	return err
}

// MFARemembered reports whether a remembered browser is username's and current.
func (s *PGStore) MFARemembered(ctx context.Context, username, tokenHash string, now time.Time) (bool, error) {
	var ok bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM mfa_remembers WHERE token_hash = $1 AND username = $2 AND expires_at > $3)`, tokenHash, username, now.UTC()).Scan(&ok)
	return ok, err
}

const sshLoginKeyColumns = `id, username, name, fingerprint, public_key, created_at, expires_at`

func scanSSHLoginKey(row pgx.Row) (store.SSHLoginKey, error) {
	var k store.SSHLoginKey
	err := row.Scan(&k.ID, &k.Username, &k.Name, &k.Fingerprint, &k.PublicKey, &k.CreatedAt, &k.ExpiresAt)
	return k, err
}

// CreateSSHLoginKey registers a person's key (PAMv2's Phase 12).
func (s *PGStore) CreateSSHLoginKey(ctx context.Context, k *store.SSHLoginKey) error {
	err := s.pool.QueryRow(ctx,
		`INSERT INTO ssh_login_keys (username, name, fingerprint, public_key, expires_at) VALUES ($1, $2, $3, $4, $5) RETURNING id, created_at`,
		k.Username, k.Name, k.Fingerprint, k.PublicKey, k.ExpiresAt).Scan(&k.ID, &k.CreatedAt)
	switch pgCode(err) {
	case pgUniqueViolation:
		return store.ErrConflict
	case "23503":
		return store.ErrNotFound
	}
	return err
}

// GetSSHLoginKeyByFingerprint returns the key of that fingerprint.
func (s *PGStore) GetSSHLoginKeyByFingerprint(ctx context.Context, fingerprint string) (*store.SSHLoginKey, error) {
	k, err := scanSSHLoginKey(s.pool.QueryRow(ctx, `SELECT `+sshLoginKeyColumns+` FROM ssh_login_keys WHERE fingerprint = $1`, fingerprint))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, store.ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	return &k, nil
}

// ListSSHLoginKeys returns one person's keys, oldest first.
func (s *PGStore) ListSSHLoginKeys(ctx context.Context, username string) ([]store.SSHLoginKey, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+sshLoginKeyColumns+` FROM ssh_login_keys WHERE $1 = '' OR username = $1 ORDER BY id`, username)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.SSHLoginKey, error) { return scanSSHLoginKey(r) })
}

// DeleteSSHLoginKey removes one of a person's keys.
func (s *PGStore) DeleteSSHLoginKey(ctx context.Context, id int64, username string) error {
	return execExpectingRow(ctx, s.pool, `DELETE FROM ssh_login_keys WHERE id = $1 AND username = $2`, id, username)
}

// ExportAuditActor returns one actor's audit rows from since on, oldest first.
func (s *PGStore) ExportAuditActor(ctx context.Context, actor string, since time.Time) ([]store.AuditEvent, error) {
	rows, err := s.pool.Query(ctx,
		`SELECT `+auditReadCols+`
		 FROM audit_events
		 WHERE actor = $1 AND ($2::timestamptz IS NULL OR ts >= $2)
		 ORDER BY id ASC`, actor, nullableTime(since))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanAuditEvent)
}

// ForgetMFA forgets every browser remembered for username.
func (s *PGStore) ForgetMFA(ctx context.Context, username string) (int64, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM mfa_remembers WHERE username = $1`, username)
	return tag.RowsAffected(), err
}

// DeleteExpiredSignInState removes remembered browsers past their window, and
// rescues and personal tokens expired for more than keep.
func (s *PGStore) DeleteExpiredSignInState(ctx context.Context, now time.Time, keep time.Duration) (int64, error) {
	var n int64
	for _, q := range []struct {
		sql string
		at  time.Time
	}{
		{`DELETE FROM mfa_remembers WHERE expires_at <= $1`, now.UTC()},
		{`DELETE FROM mfa_rescues WHERE expires_at <= $1`, now.Add(-keep).UTC()},
		{`DELETE FROM personal_tokens WHERE expires_at <= $1`, now.Add(-keep).UTC()},
	} {
		tag, err := s.pool.Exec(ctx, q.sql, q.at)
		if err != nil {
			return n, err
		}
		n += tag.RowsAffected()
	}
	return n, nil
}
