// Package pgstore is the PostgreSQL store.Store: the production persistence
// behind PAMvMCP, via pgx. Migrations are embedded and applied at Open. The
// chain append runs under a transaction-scoped advisory lock so two replicas
// cannot fork the broker's hash chain, and a resume token is spent with a
// single conditional UPDATE so exactly one collector ever wins.
package pgstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/morandeirachema/pamv2/internal/agents/store"
)

// Store implements store.Store over a pgx pool.
type Store struct {
	pool   *pgxpool.Pool
	schema string
	// elsewhere is set once the inventory is the server's (PAMv2's Phase 5):
	// this schema's targets, credentials and grants are gone, moved into the
	// server's tables (MoveInventory), and inventory.Over reads them there.
	elsewhere atomic.Bool
}

// Open connects, pings and migrates.
func Open(ctx context.Context, url string) (*Store, error) { return OpenIn(ctx, url, "") }

// DefaultSchema is where the agent broker's tables live unless
// PAM_DATABASE_SCHEMA names another (PAMv2's Phase 3, step 2): out of the
// database's default schema, public, where the tables both programs share go.
const DefaultSchema = "broker"

// HasTables reports whether url's database holds this program's tables in
// schema (DefaultSchema when empty), without creating or migrating anything:
// pam-server -rotate-kek asks it before it walks this program's tokens, so a
// deployment that never ran the agent broker gains no schema (PAMv2's Phase 14).
func HasTables(ctx context.Context, url, schema string) (bool, error) {
	if schema == "" {
		schema = DefaultSchema
	}
	if !ValidSchema(schema) {
		return false, fmt.Errorf("pgstore: %q is not a schema name this store uses", schema)
	}
	conn, err := pgx.Connect(ctx, url)
	if err != nil {
		return false, fmt.Errorf("pgstore: %w", err)
	}
	defer conn.Close(ctx)
	var has bool
	err = conn.QueryRow(ctx, `SELECT to_regclass(quote_ident($1) || '.call_outcomes') IS NOT NULL`, schema).Scan(&has)
	return has, err
}

// OpenIn is Open inside the PostgreSQL schema named, DefaultSchema when it is
// empty, created if it is missing; a database written before PAMv2's Phase 3,
// step 2 has its tables moved there first (leaveDefaultSchema). Every pooled
// connection's search_path is that schema alone, so every unqualified name
// resolves there, the migrations' included, and none to the server's tables
// in the same database.
func OpenIn(ctx context.Context, url, schema string) (*Store, error) {
	if schema == "" {
		schema = DefaultSchema
	}
	if !ValidSchema(schema) {
		return nil, fmt.Errorf("pgstore: %q is not a schema name this store uses", schema)
	}
	cfg, err := pgxpool.ParseConfig(url)
	if err != nil {
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	cfg.ConnConfig.RuntimeParams["search_path"] = schema
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("pgstore: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("pgstore: ping: %w", err)
	}
	if err := migrate(ctx, pool, schema, url, ""); err != nil {
		pool.Close()
		return nil, err
	}
	s := &Store{pool: pool, schema: schema}
	moved, err := s.inventoryMoved(ctx)
	if err != nil {
		pool.Close()
		return nil, err
	}
	s.elsewhere.Store(moved)
	return s, nil
}

// schemaName is a schema this store will create and live in: lower case, as
// PostgreSQL folds an unquoted name, and never one of PostgreSQL's own.
var schemaName = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)

// ValidSchema reports whether name is a schema OpenIn accepts: not public,
// where the shared tables go, and not one of PostgreSQL's own.
func ValidSchema(name string) bool {
	return schemaName.MatchString(name) && !strings.HasPrefix(name, "pg_") && name != "information_schema" && name != "public"
}

// Close releases the pool.
func (s *Store) Close() error {
	s.pool.Close()
	return nil
}

// Ping reports whether the database answers.
func (s *Store) Ping(ctx context.Context) error { return s.pool.Ping(ctx) }

// mapErr translates pgx/pgconn errors to the store sentinels.
func mapErr(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23505": // unique_violation
			return store.ErrConflict
		case "23503": // foreign_key_violation: the parent row does not exist
			return store.ErrNotFound
		}
	}
	return err
}

// affected turns a zero-row UPDATE/DELETE into ErrNotFound.
func affected(tag pgconn.CommandTag, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrNotFound
	}
	return nil
}

// --- targets ---

const targetCols = "id, name, kind, host, port, url, database, allow, ca, created_at, disabled_at, disabled_by, disabled_reason, user_login"

func scanTarget(row pgx.Row) (*store.Target, error) {
	var t store.Target
	if err := row.Scan(&t.ID, &t.Name, &t.Kind, &t.Host, &t.Port, &t.URL, &t.Database, &t.Allow, &t.CA, &t.CreatedAt, &t.DisabledAt, &t.DisabledBy, &t.DisabledReason, &t.UserLogin); err != nil {
		return nil, mapErr(err)
	}
	t.Allow = allowOrNil(t.Allow)
	return &t, nil
}

// allowOrNil reads the empty array of a non-http target (or of a grant on a
// target that is not k8s) as nil, as memstore holds it, so both stores answer
// the same row the same way.
func allowOrNil(a []string) []string {
	if len(a) == 0 {
		return nil
	}
	return a
}

func (s *Store) CreateTarget(ctx context.Context, t *store.Target) error {
	allow := t.Allow
	if allow == nil {
		allow = []string{} // the column is NOT NULL; an empty list is the absence of one
	}
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO targets (name, kind, host, port, url, database, allow, ca, user_login) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id, created_at`,
		t.Name, t.Kind, t.Host, t.Port, t.URL, t.Database, allow, t.CA, t.UserLogin).Scan(&t.ID, &t.CreatedAt))
}

func (s *Store) GetTarget(ctx context.Context, id int64) (*store.Target, error) {
	return scanTarget(s.pool.QueryRow(ctx, `SELECT `+targetCols+` FROM targets WHERE id = $1`, id))
}

func (s *Store) GetTargetByName(ctx context.Context, name string) (*store.Target, error) {
	return scanTarget(s.pool.QueryRow(ctx, `SELECT `+targetCols+` FROM targets WHERE name = $1`, name))
}

func (s *Store) ListTargets(ctx context.Context) ([]store.Target, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+targetCols+` FROM targets ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Target, error) {
		var t store.Target
		err := r.Scan(&t.ID, &t.Name, &t.Kind, &t.Host, &t.Port, &t.URL, &t.Database, &t.Allow, &t.CA, &t.CreatedAt, &t.DisabledAt, &t.DisabledBy, &t.DisabledReason, &t.UserLogin)
		t.Allow = allowOrNil(t.Allow)
		return t, err
	})
}

// DisableTarget is one conditional UPDATE (Phase 46): the mark lands only on
// a target that is not disabled, so two replicas disabling it at once cannot
// both succeed.
func (s *Store) DisableTarget(ctx context.Context, id int64, at time.Time, by, reason string) error {
	tag, err := s.pool.Exec(ctx, `UPDATE targets SET disabled_at = $2, disabled_by = $3, disabled_reason = $4 WHERE id = $1 AND disabled_at IS NULL`, id, at.UTC(), by, reason)
	return s.targetSwitched(ctx, id, tag, err)
}

// EnableTarget is its inverse, conditional on the target being disabled.
func (s *Store) EnableTarget(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, `UPDATE targets SET disabled_at = NULL, disabled_by = '', disabled_reason = '' WHERE id = $1 AND disabled_at IS NOT NULL`, id)
	return s.targetSwitched(ctx, id, tag, err)
}

// targetSwitched reads a conditional UPDATE that changed no row: the target
// is gone (ErrNotFound) or was already in the state asked for (ErrConflict).
func (s *Store) targetSwitched(ctx context.Context, id int64, tag pgconn.CommandTag, err error) error {
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 1 {
		return nil
	}
	var one int
	if err := s.pool.QueryRow(ctx, `SELECT 1 FROM targets WHERE id = $1`, id).Scan(&one); err != nil {
		return mapErr(err)
	}
	return store.ErrConflict
}

func (s *Store) DeleteTarget(ctx context.Context, id int64) error {
	if s.elsewhere.Load() {
		return nil // the server's row goes, and pins and logins with it, by their foreign keys
	}
	// Credentials, grants and pins cascade through the foreign keys.
	return affected(s.pool.Exec(ctx, `DELETE FROM targets WHERE id = $1`, id))
}

// --- credentials ---

const credCols = "id, target_id, username, kind, header_name, token_url, client_id, scope, public_key, template, secret_enc, created_at, rotated_at, revoke_url, oauth_resource, for_user, connected_at, for_user_issuer, auth_issuer, registration, scope_challenge, client_auth"

// scanCred reads one credential row in credCols order.
func scanCred(r pgx.Row) (store.Credential, error) {
	var c store.Credential
	err := r.Scan(&c.ID, &c.TargetID, &c.Username, &c.Kind, &c.HeaderName, &c.TokenURL, &c.ClientID, &c.Scope, &c.PublicKey, &c.Template, &c.SecretEnc, &c.CreatedAt, &c.RotatedAt,
		&c.RevokeURL, &c.Resource, &c.ForUser, &c.ConnectedAt, &c.ForUserIssuer, &c.AuthIssuer, &c.Registration, &c.ScopeChallenge, &c.ClientAuth)
	return c, err
}

func (s *Store) ReserveCredentialID(ctx context.Context) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT nextval(pg_get_serial_sequence('credentials', 'id'))`).Scan(&id)
	return id, err
}

func (s *Store) CreateCredential(ctx context.Context, c *store.Credential) error {
	if c.ID > 0 {
		return mapErr(s.pool.QueryRow(ctx, `INSERT INTO credentials (id, target_id, username, kind, header_name, token_url, client_id, scope, public_key, template, secret_enc, revoke_url, oauth_resource, for_user, for_user_issuer, auth_issuer, registration, scope_challenge, client_auth) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19) RETURNING created_at`,
			c.ID, c.TargetID, c.Username, c.Kind, c.HeaderName, c.TokenURL, c.ClientID, c.Scope, c.PublicKey, c.Template, c.SecretEnc, c.RevokeURL, c.Resource, c.ForUser, c.ForUserIssuer, c.AuthIssuer, c.Registration, c.ScopeChallenge, c.ClientAuth).Scan(&c.CreatedAt))
	}
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO credentials (target_id, username, kind, header_name, token_url, client_id, scope, public_key, template, secret_enc, revoke_url, oauth_resource, for_user, for_user_issuer, auth_issuer, registration, scope_challenge, client_auth) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18) RETURNING id, created_at`,
		c.TargetID, c.Username, c.Kind, c.HeaderName, c.TokenURL, c.ClientID, c.Scope, c.PublicKey, c.Template, c.SecretEnc, c.RevokeURL, c.Resource, c.ForUser, c.ForUserIssuer, c.AuthIssuer, c.Registration, c.ScopeChallenge, c.ClientAuth).Scan(&c.ID, &c.CreatedAt))
}

func (s *Store) SetCredentialSecret(ctx context.Context, id int64, secretEnc string) error {
	return affected(s.pool.Exec(ctx, `UPDATE credentials SET secret_enc = $2 WHERE id = $1`, id, secretEnc))
}

func (s *Store) GetCredential(ctx context.Context, id int64) (*store.Credential, error) {
	c, err := scanCred(s.pool.QueryRow(ctx, `SELECT `+credCols+` FROM credentials WHERE id = $1`, id))
	if err != nil {
		return nil, mapErr(err)
	}
	return &c, nil
}

func (s *Store) ListCredentials(ctx context.Context, targetID int64) ([]store.Credential, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+credCols+` FROM credentials WHERE ($1 <= 0 OR target_id = $1) ORDER BY id`, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.Credential, error) { return scanCred(r) })
}

func (s *Store) DeleteCredential(ctx context.Context, id int64) error {
	if s.elsewhere.Load() {
		return nil // the server's row goes, and a pending login with it
	}
	return affected(s.pool.Exec(ctx, `DELETE FROM credentials WHERE id = $1`, id))
}

// --- agent keys ---

const keyCols = "id, name, owner, token_hash, disabled, expires_at, last_used_at, created_at, purpose, kind, environment, retired_at, issuer, subject, actor_issuer, dpop_required, dpop_jkt"

func scanKey(row pgx.Row) (*store.AgentKey, error) {
	var k store.AgentKey
	if err := row.Scan(&k.ID, &k.Name, &k.Owner, &k.TokenHash, &k.Disabled, &k.ExpiresAt, &k.LastUsedAt, &k.CreatedAt, &k.Purpose, &k.Kind, &k.Environment, &k.RetiredAt, &k.Issuer, &k.Subject, &k.ActorIssuer, &k.DPoPRequired, &k.DPoPJKT); err != nil {
		return nil, mapErr(err)
	}
	return &k, nil
}

// CreateAgentKey inserts the row; a bound agent (Issuer set) gets the bound
// sentinel as its token hash, built from the id the sequence hands out in the
// same statement, so no transient placeholder ever sits in the UNIQUE column.
func (s *Store) CreateAgentKey(ctx context.Context, k *store.AgentKey) error {
	err := mapErr(s.pool.QueryRow(ctx, `INSERT INTO agent_keys (id, name, owner, token_hash, disabled, expires_at, purpose, kind, environment, issuer, subject, actor_issuer, dpop_required, dpop_jkt)
		SELECT nid, $1, $2, CASE WHEN $9 <> '' THEN 'bound:' || nid::text ELSE $3 END, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13
		FROM nextval('agent_keys_id_seq') AS nid RETURNING id, created_at`,
		k.Name, k.Owner, k.TokenHash, k.Disabled, k.ExpiresAt, k.Purpose, k.Kind, k.Environment, k.Issuer, k.Subject, k.ActorIssuer, k.DPoPRequired, k.DPoPJKT).Scan(&k.ID, &k.CreatedAt))
	if err == nil && k.Issuer != "" {
		k.TokenHash = store.BoundTokenHash(k.ID)
	}
	return err
}

func (s *Store) GetAgentKey(ctx context.Context, id int64) (*store.AgentKey, error) {
	return scanKey(s.pool.QueryRow(ctx, `SELECT `+keyCols+` FROM agent_keys WHERE id = $1`, id))
}

func (s *Store) GetAgentKeyByName(ctx context.Context, name string) (*store.AgentKey, error) {
	return scanKey(s.pool.QueryRow(ctx, `SELECT `+keyCols+` FROM agent_keys WHERE name = $1`, name))
}

func (s *Store) GetAgentKeyByTokenHash(ctx context.Context, hash string) (*store.AgentKey, error) {
	if hash == "" {
		return nil, store.ErrNotFound
	}
	return scanKey(s.pool.QueryRow(ctx, `SELECT `+keyCols+` FROM agent_keys WHERE token_hash = $1`, hash))
}

func (s *Store) ListAgentKeys(ctx context.Context) ([]store.AgentKey, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+keyCols+` FROM agent_keys ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.AgentKey, error) {
		var k store.AgentKey
		err := r.Scan(&k.ID, &k.Name, &k.Owner, &k.TokenHash, &k.Disabled, &k.ExpiresAt, &k.LastUsedAt, &k.CreatedAt, &k.Purpose, &k.Kind, &k.Environment, &k.RetiredAt, &k.Issuer, &k.Subject, &k.ActorIssuer, &k.DPoPRequired, &k.DPoPJKT)
		return k, err
	})
}

func (s *Store) SetAgentKeyDisabled(ctx context.Context, id int64, disabled bool) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET disabled = $2 WHERE id = $1`, id, disabled))
}

func (s *Store) SetAgentKeyToken(ctx context.Context, id int64, tokenHash string) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET token_hash = $2 WHERE id = $1`, id, tokenHash))
}

func (s *Store) SetAgentKeyExpiry(ctx context.Context, id int64, expiresAt *time.Time) error {
	if expiresAt != nil {
		at := expiresAt.UTC()
		expiresAt = &at
	}
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET expires_at = $2 WHERE id = $1`, id, expiresAt))
}

func (s *Store) TouchAgentKey(ctx context.Context, id int64, at time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE agent_keys SET last_used_at = $2 WHERE id = $1`, id, at.UTC()))
}

// DeleteAgentKey removes the key and the grants that name it, atomically.
func (s *Store) DeleteAgentKey(ctx context.Context, id int64) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var name string
	if err := tx.QueryRow(ctx, `DELETE FROM agent_keys WHERE id = $1 RETURNING name`, id).Scan(&name); err != nil {
		return mapErr(err)
	}
	if !s.elsewhere.Load() { // else the agents' grants are the server's (inventory.Over)
		if _, err := tx.Exec(ctx, `DELETE FROM target_grants WHERE agent = $1`, name); err != nil {
			return err
		}
	}
	return tx.Commit(ctx)
}

// --- grants ---

func (s *Store) CreateGrant(ctx context.Context, g *store.TargetGrant) error {
	var exp *time.Time
	if g.ExpiresAt != nil {
		t := g.ExpiresAt.UTC()
		exp = &t
	}
	ns := g.Namespaces
	if ns == nil {
		ns = []string{} // the column is NOT NULL; an empty list is the absence of one
	}
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO target_grants (target_id, agent, expires_at, granted_by, justification, namespaces) VALUES ($1,$2,$3,$4,$5,$6) RETURNING id, created_at`,
		g.TargetID, g.Agent, exp, g.GrantedBy, g.Justification, ns).Scan(&g.ID, &g.CreatedAt))
}

func (s *Store) ListGrants(ctx context.Context, targetID int64) ([]store.TargetGrant, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+grantCols+` FROM target_grants WHERE ($1 <= 0 OR target_id = $1) ORDER BY id`, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanGrant)
}

func (s *Store) DeleteGrant(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM target_grants WHERE id = $1`, id))
}

// --- users ---

// People are the server's since PAMv2's Phase 4: this program reads and
// writes the server's users table (public.users), its own people and the
// server's alike, and its own table is gone (migration 0054, after
// `-merge-people`, pam-server's since Phase 7). A name is one person whatever its case, as
// this program always held it, though the server's table refuses only an
// exact repeat; so a new name is checked here, and a lookup by name prefers
// the exact spelling.
const userCols = "id, username, role, groups, token_hash, created_at, token_expires_at"

func scanUser(row pgx.Row) (*store.User, error) {
	var u store.User
	if err := row.Scan(&u.ID, &u.Username, &u.Role, &u.Groups, &u.TokenHash, &u.CreatedAt, &u.TokenExpiresAt); err != nil {
		return nil, mapErr(err)
	}
	if u.Groups == nil {
		u.Groups = []string{}
	}
	return &u, nil
}

func (s *Store) CreateUser(ctx context.Context, u *store.User) error {
	groups := u.Groups
	if groups == nil {
		groups = []string{}
	}
	err := s.pool.QueryRow(ctx, `INSERT INTO public.users (username, role, groups, token_hash, token_expires_at)
		SELECT $1, $2, $3, $4, $5 WHERE NOT EXISTS (SELECT 1 FROM public.users WHERE lower(username) = lower($1))
		RETURNING id, created_at`,
		u.Username, u.Role, groups, u.TokenHash, u.TokenExpiresAt).Scan(&u.ID, &u.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrConflict
	}
	return mapErr(err)
}

func (s *Store) GetUserByName(ctx context.Context, username string) (*store.User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM public.users WHERE lower(username) = lower($1)
		ORDER BY username = $1 DESC, id LIMIT 1`, username))
}

func (s *Store) GetUserByTokenHash(ctx context.Context, hash string) (*store.User, error) {
	return scanUser(s.pool.QueryRow(ctx, `SELECT `+userCols+` FROM public.users WHERE token_hash = $1`, hash))
}

func (s *Store) ListUsers(ctx context.Context) ([]store.User, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+userCols+` FROM public.users ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.User, error) {
		u, err := scanUser(r)
		if err != nil {
			return store.User{}, err
		}
		return *u, nil
	})
}

func (s *Store) SetUserToken(ctx context.Context, id int64, tokenHash string, expiresAt *time.Time) error {
	return affected(s.pool.Exec(ctx, `UPDATE public.users SET token_hash = $2, token_expires_at = $3 WHERE id = $1`, id, tokenHash, expiresAt))
}

func (s *Store) DeleteUser(ctx context.Context, id int64) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM public.users WHERE id = $1`, id))
}

// UpdateUserGroups changes a row's groups while it holds the row (PAMv2's
// Phase 23). The row is the server's, and so are the sign-in groups on it and
// the person's sign-in sessions: what the change removed leaves all three in
// one transaction, as the server's own store does it (pgstore.UpdateUserGroups
// in internal/store), so the two consoles end a group the same way.
func (s *Store) UpdateUserGroups(ctx context.Context, id int64, change func([]string) []string) (before, after []string, err error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback(ctx)
	var username string
	if err := tx.QueryRow(ctx, `SELECT username, groups FROM public.users WHERE id = $1 FOR UPDATE`, id).Scan(&username, &before); err != nil {
		return nil, nil, mapErr(err)
	}
	after = change(slices.Clone(before))
	if after == nil {
		after = []string{}
	}
	removed := []string{}
	for _, g := range before {
		if !slices.Contains(after, g) {
			removed = append(removed, g)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE public.users SET groups = $1,
		        signin_groups = ARRAY(SELECT g FROM unnest(signin_groups) WITH ORDINALITY AS t(g, n) WHERE g <> ALL($2::text[]) ORDER BY n)
		  WHERE id = $3`, after, removed, id); err != nil {
		return nil, nil, mapErr(err)
	}
	if len(removed) > 0 {
		if _, err := tx.Exec(ctx, `UPDATE public.sessions SET groups = ARRAY(SELECT g FROM unnest(groups) WITH ORDINALITY AS t(g, n) WHERE g <> ALL($1::text[]) ORDER BY n)
			  WHERE lower(username) = lower($2) AND groups && $1::text[]`, removed, username); err != nil {
			return nil, nil, mapErr(err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return nil, nil, mapErr(err)
	}
	return before, after, nil
}

// EndSessions deletes the person's sign-in sessions, which the server issued,
// by name whatever its case, as a person's other lookups here go.
func (s *Store) EndSessions(ctx context.Context, username string) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM public.sessions WHERE lower(username) = lower($1)`, username)
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// --- audit ---

func (s *Store) AppendAudit(ctx context.Context, ev *store.AuditEvent) error {
	return mapErr(s.pool.QueryRow(ctx, `INSERT INTO audit_events (actor, action, detail) VALUES ($1,$2,$3) RETURNING id, ts`,
		ev.Actor, ev.Action, ev.Detail).Scan(&ev.ID, &ev.TS))
}

func (s *Store) ListAudit(ctx context.Context, limit int) ([]store.AuditEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, ts, actor, action, detail FROM audit_events ORDER BY id DESC LIMIT $1`, store.ClampAuditLimit(limit))
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.AuditEvent, error) {
		var e store.AuditEvent
		err := r.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Detail)
		return e, err
	})
}

// FindAudit returns the primary rows q finds, newest first (PAMv2's Phase
// 36), narrowed as FindChain narrows the chain's: nothing in a fragment is a
// pattern.
func (s *Store) FindAudit(ctx context.Context, q store.ChainQuery) ([]store.AuditEvent, error) {
	if q.SessionID != "" {
		return []store.AuditEvent{}, nil
	}
	limit := q.Limit
	if limit <= 0 {
		limit = store.DefaultChainQueryLimit
	}
	where, args := `action = $1 AND ts >= $2`, []any{q.Action, q.Since.UTC()}
	add := func(clause string, v any) {
		args = append(args, v)
		where += fmt.Sprintf(clause, len(args))
	}
	if q.Actor != "" {
		add(` AND actor = $%d`, q.Actor)
	}
	if !q.Before.IsZero() {
		add(` AND ts < $%d`, q.Before.UTC())
	}
	for _, part := range q.Contains {
		add(` AND strpos(detail, $%d) > 0`, part)
	}
	args = append(args, limit)
	rows, err := s.pool.Query(ctx, `SELECT id, ts, actor, action, detail FROM audit_events WHERE `+where+fmt.Sprintf(` ORDER BY id DESC LIMIT $%d`, len(args)), args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.AuditEvent, error) {
		var e store.AuditEvent
		err := r.Scan(&e.ID, &e.TS, &e.Actor, &e.Action, &e.Detail)
		return e, err
	})
	if out == nil {
		out = []store.AuditEvent{}
	}
	return out, err
}

// --- chain ---

const chainCols = "id, ts, actor, on_behalf_of, action, detail, scope, session_id, client, prev_hash, hmac"

// chainLock serialises chain appends across every process sharing the database.
const chainLock = 7_431_001

func scanChain(r pgx.Row) (store.ChainEvent, error) {
	var e store.ChainEvent
	err := r.Scan(&e.ID, &e.TS, &e.Actor, &e.OnBehalfOf, &e.Action, &e.Detail, &e.Scope, &e.SessionID, &e.Client, &e.PrevHash, &e.HMAC)
	return e, err
}

func (s *Store) AppendChainLinked(ctx context.Context, link func(head *store.ChainEvent) store.ChainEvent) (store.ChainEvent, error) {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return store.ChainEvent{}, err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock($1)`, chainLock); err != nil {
		return store.ChainEvent{}, err
	}
	var head *store.ChainEvent
	h, err := scanChain(tx.QueryRow(ctx, `SELECT `+chainCols+` FROM chain_events ORDER BY id DESC LIMIT 1`))
	switch {
	case err == nil:
		head = &h
	case errors.Is(err, pgx.ErrNoRows):
	default:
		return store.ChainEvent{}, err
	}
	ev := link(head)
	if ev.PrevHash == nil {
		ev.PrevHash = []byte{}
	}
	err = tx.QueryRow(ctx, `INSERT INTO chain_events (actor, on_behalf_of, action, detail, scope, session_id, client, prev_hash, hmac) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING id, ts`,
		ev.Actor, ev.OnBehalfOf, ev.Action, ev.Detail, ev.Scope, ev.SessionID, ev.Client, ev.PrevHash, ev.HMAC).Scan(&ev.ID, &ev.TS)
	if err != nil {
		return store.ChainEvent{}, mapErr(err)
	}
	if err := tx.Commit(ctx); err != nil {
		return store.ChainEvent{}, err
	}
	return ev, nil
}

// queryChain runs one chain SELECT with an optional WHERE and LIMIT and always
// returns a non-nil slice, so every chain listing renders [] rather than null.
func (s *Store) queryChain(ctx context.Context, where string, limit int, args ...any) ([]store.ChainEvent, error) {
	q := `SELECT ` + chainCols + ` FROM chain_events`
	if where != "" {
		q += ` WHERE ` + where
	}
	q += ` ORDER BY id`
	if limit > 0 {
		args = append(args, limit)
		q += fmt.Sprintf(` LIMIT $%d`, len(args))
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.ChainEvent, error) { return scanChain(r) })
	if out == nil {
		out = []store.ChainEvent{}
	}
	return out, err
}

func (s *Store) ListChain(ctx context.Context, limit int) ([]store.ChainEvent, error) {
	return s.queryChain(ctx, "", limit)
}

func (s *Store) ListChainAfter(ctx context.Context, afterID int64, limit int) ([]store.ChainEvent, error) {
	return s.queryChain(ctx, "id > $1", limit, afterID)
}

func (s *Store) GetChainHead(ctx context.Context) (*store.ChainEvent, error) {
	h, err := scanChain(s.pool.QueryRow(ctx, `SELECT `+chainCols+` FROM chain_events ORDER BY id DESC LIMIT 1`))
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &h, nil
}

func (s *Store) ListChainBySession(ctx context.Context, sessionID string) ([]store.ChainEvent, error) {
	if sessionID == "" {
		return []store.ChainEvent{}, nil
	}
	return s.queryChain(ctx, "session_id = $1", 0, sessionID)
}

func (s *Store) ListRuns(ctx context.Context, limit int) ([]store.RunSummary, error) {
	// The same definition memstore.summarizeRuns applies, in SQL: executed and
	// denied counted by the broker's action constants, pending = parked minus
	// decided (floored), newest last activity first with the session id as tiebreak.
	q := `
		SELECT session_id, min(actor), min(on_behalf_of), max(client), min(ts), max(ts), count(*),
		       count(*) FILTER (WHERE action = $1),
		       count(*) FILTER (WHERE action = $2 OR action = $3),
		       GREATEST(count(*) FILTER (WHERE action = $4) - count(*) FILTER (WHERE action = ANY($5)), 0)
		FROM chain_events WHERE session_id <> ''
		GROUP BY session_id ORDER BY max(ts) DESC, session_id`
	args := []any{store.ActionToolCallExecuted, store.ActionToolCallDenied, store.ActionApprovalDenied, store.ActionToolCallPending, store.RunDecidedActions}
	if limit > 0 {
		args = append(args, limit)
		q += ` LIMIT $6`
	}
	rows, err := s.pool.Query(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.RunSummary, error) {
		var x store.RunSummary
		err := r.Scan(&x.SessionID, &x.Agent, &x.Owner, &x.Client, &x.FirstAt, &x.LastAt, &x.Events, &x.Executed, &x.Denied, &x.Pending)
		return x, err
	})
	if out == nil {
		out = []store.RunSummary{}
	}
	return out, err
}

func (s *Store) CountChainActions(ctx context.Context, actor string, actions []string, since time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM chain_events WHERE actor = $1 AND action = ANY($2) AND ts >= $3`, actor, actions, since.UTC()).Scan(&n)
	return n, err
}

// --- resume tokens ---

func (s *Store) CreateResumeToken(ctx context.Context, t *store.ResumeToken) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO resume_tokens (jti, call_id, subject, expires_at) VALUES ($1,$2,$3,$4)`, t.JTI, t.CallID, t.Subject, t.ExpiresAt.UTC())
	return mapErr(err)
}

// liveToken is the one definition of a spendable token: known, this subject's,
// unexpired. Unknown, foreign and expired are indistinguishable (no oracle);
// spent is reported so a collector learns it already collected.
func (s *Store) PeekResumeToken(ctx context.Context, jti, subject string, now time.Time) (string, error) {
	var callID string
	var used *time.Time
	err := s.pool.QueryRow(ctx, `SELECT call_id, used_at FROM resume_tokens WHERE jti = $1 AND subject = $2 AND expires_at > $3`, jti, subject, now.UTC()).Scan(&callID, &used)
	if err != nil {
		return "", mapErr(err)
	}
	if used != nil {
		return "", store.ErrTokenSpent
	}
	return callID, nil
}

func (s *Store) ConsumeResumeToken(ctx context.Context, jti, subject string, now time.Time) (string, error) {
	// One conditional UPDATE: exactly one caller sees a row come back.
	var callID string
	err := s.pool.QueryRow(ctx, `UPDATE resume_tokens SET used_at = $3 WHERE jti = $1 AND subject = $2 AND expires_at > $3 AND used_at IS NULL RETURNING call_id`,
		jti, subject, now.UTC()).Scan(&callID)
	if errors.Is(err, pgx.ErrNoRows) {
		// Distinguish spent from unknown/foreign/expired for the caller.
		if _, perr := s.PeekResumeToken(ctx, jti, subject, now); errors.Is(perr, store.ErrTokenSpent) {
			return "", store.ErrTokenSpent
		}
		return "", store.ErrNotFound
	}
	if err != nil {
		return "", mapErr(err)
	}
	return callID, nil
}

func (s *Store) ExtendResumeToken(ctx context.Context, jti string, until time.Time) error {
	tag, err := s.pool.Exec(ctx, `UPDATE resume_tokens SET expires_at = GREATEST(expires_at, $2) WHERE jti = $1 AND used_at IS NULL`, jti, until.UTC())
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		// Unknown, or already spent: spent is not an error for the caller's purpose.
		var exists bool
		_ = s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM resume_tokens WHERE jti = $1)`, jti).Scan(&exists)
		if !exists {
			return store.ErrNotFound
		}
	}
	return nil
}

func (s *Store) SweepResumeTokens(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM resume_tokens WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// --- parked calls ---

const parkedCols = "call_id, agent, owner, key_id, subject, session_id, client, tool, args, rule_id, reason, scope, approvers, jti, requested_at, expires_at, actor_chain, owners, for_user, for_user_issuer, tool_version, actors, proven, proof"

func scanParked(r pgx.Row) (store.ParkedCall, error) {
	var p store.ParkedCall
	var args []byte
	err := r.Scan(&p.CallID, &p.Agent, &p.Owner, &p.KeyID, &p.Subject, &p.SessionID, &p.Client, &p.Tool, &args, &p.RuleID, &p.Reason, &p.Scope, &p.Approvers, &p.JTI, &p.RequestedAt, &p.ExpiresAt, &p.ActorChain, &p.Owners, &p.SessionUser, &p.SessionUserIssuer, &p.ToolVersion, &p.Actors, &p.Proven, &p.Proof)
	p.Args = args
	if p.Approvers == nil {
		p.Approvers = []string{}
	}
	if len(p.Owners) == 0 {
		p.Owners = nil
	}
	return p, err
}

func (s *Store) CreateParkedCall(ctx context.Context, p *store.ParkedCall) error {
	approvers := p.Approvers
	if approvers == nil {
		approvers = []string{}
	}
	args := []byte(p.Args)
	if len(args) == 0 {
		args = []byte("{}")
	}
	owners := p.Owners
	if owners == nil {
		owners = []string{}
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO parked_calls (`+parkedCols+`) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24)`,
		p.CallID, p.Agent, p.Owner, p.KeyID, p.Subject, p.SessionID, p.Client, p.Tool, args, p.RuleID, p.Reason, p.Scope, approvers, p.JTI, p.RequestedAt.UTC(), p.ExpiresAt.UTC(), p.ActorChain, owners, p.SessionUser, p.SessionUserIssuer, p.ToolVersion, p.Actors, p.Proven, p.Proof)
	return mapErr(err)
}

func (s *Store) GetParkedCall(ctx context.Context, callID string) (*store.ParkedCall, error) {
	p, err := scanParked(s.pool.QueryRow(ctx, `SELECT `+parkedCols+` FROM parked_calls WHERE call_id = $1`, callID))
	if err != nil {
		return nil, mapErr(err)
	}
	return &p, nil
}

func (s *Store) listParked(ctx context.Context, where string, now time.Time) ([]store.ParkedCall, error) {
	rows, err := s.pool.Query(ctx, `SELECT `+parkedCols+` FROM parked_calls WHERE `+where+` ORDER BY requested_at, call_id`, now.UTC())
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.ParkedCall, error) { return scanParked(r) })
	if out == nil {
		out = []store.ParkedCall{}
	}
	return out, err
}

func (s *Store) ListParkedCalls(ctx context.Context, now time.Time) ([]store.ParkedCall, error) {
	return s.listParked(ctx, "expires_at > $1", now)
}

func (s *Store) ListExpiredParkedCalls(ctx context.Context, now time.Time) ([]store.ParkedCall, error) {
	return s.listParked(ctx, "expires_at <= $1", now)
}

func (s *Store) DeleteParkedCall(ctx context.Context, callID string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM parked_calls WHERE call_id = $1`, callID))
}

func (s *Store) CountParkedCalls(ctx context.Context, subject string, now time.Time) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, `SELECT count(*) FROM parked_calls WHERE expires_at > $1 AND ($2 = '' OR subject = $2)`, now.UTC(), subject).Scan(&n)
	return n, err
}

// --- call outcomes ---

func (s *Store) PutCallOutcome(ctx context.Context, callID, sealed string, expiresAt time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO call_outcomes (call_id, sealed, expires_at) VALUES ($1,$2,$3) ON CONFLICT (call_id) DO UPDATE SET sealed = EXCLUDED.sealed, expires_at = EXCLUDED.expires_at`, callID, sealed, expiresAt.UTC())
	return mapErr(err)
}

func (s *Store) GetCallOutcome(ctx context.Context, callID string) (string, error) {
	var v string
	if err := s.pool.QueryRow(ctx, `SELECT sealed FROM call_outcomes WHERE call_id = $1`, callID).Scan(&v); err != nil {
		return "", mapErr(err)
	}
	return v, nil
}

func (s *Store) DeleteCallOutcome(ctx context.Context, callID string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM call_outcomes WHERE call_id = $1`, callID))
}

func (s *Store) SweepCallOutcomes(ctx context.Context, now time.Time) (int, error) {
	tag, err := s.pool.Exec(ctx, `DELETE FROM call_outcomes WHERE expires_at <= $1`, now.UTC())
	if err != nil {
		return 0, err
	}
	return int(tag.RowsAffected()), nil
}

// --- call arguments ---

func (s *Store) PutCallArgs(ctx context.Context, hash string, args json.RawMessage) error {
	if len(args) == 0 {
		args = json.RawMessage("{}")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO call_args (hash, args) VALUES ($1,$2) ON CONFLICT (hash) DO NOTHING`, hash, []byte(args))
	return mapErr(err)
}

func (s *Store) GetCallArgs(ctx context.Context, hash string) (json.RawMessage, error) {
	var raw []byte
	if err := s.pool.QueryRow(ctx, `SELECT args FROM call_args WHERE hash = $1`, hash).Scan(&raw); err != nil {
		return nil, mapErr(err)
	}
	return raw, nil
}

// --- upstream pins ---

func (s *Store) ReplacePins(ctx context.Context, targetID int64, pins []store.UpstreamPin) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var exists bool
	targets := "targets"
	if s.elsewhere.Load() {
		targets = "public.targets" // the server's, since the inventory moved
	}
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM `+targets+` WHERE id = $1)`, targetID).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return store.ErrNotFound
	}
	if _, err := tx.Exec(ctx, `DELETE FROM upstream_pins WHERE target_id = $1`, targetID); err != nil {
		return err
	}
	for _, p := range pins {
		if _, err := tx.Exec(ctx, `INSERT INTO upstream_pins (target_id, tool_name, hash, description, input_schema, pinned_at, pinned_by) VALUES ($1,$2,$3,$4,$5,$6,$7)`,
			targetID, p.ToolName, p.Hash, p.Description, []byte(p.Schema), p.PinnedAt.UTC(), p.PinnedBy); err != nil {
			return mapErr(err)
		}
	}
	return tx.Commit(ctx)
}

func (s *Store) ListPins(ctx context.Context, targetID int64) ([]store.UpstreamPin, error) {
	rows, err := s.pool.Query(ctx, `SELECT target_id, tool_name, hash, description, input_schema, pinned_at, pinned_by FROM upstream_pins WHERE ($1 <= 0 OR target_id = $1) ORDER BY target_id, tool_name`, targetID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (store.UpstreamPin, error) {
		var p store.UpstreamPin
		var schema []byte
		err := r.Scan(&p.TargetID, &p.ToolName, &p.Hash, &p.Description, &schema, &p.PinnedAt, &p.PinnedBy)
		p.Schema = schema
		return p, err
	})
}

func (s *Store) DeletePin(ctx context.Context, targetID int64, toolName string) error {
	return affected(s.pool.Exec(ctx, `DELETE FROM upstream_pins WHERE target_id = $1 AND tool_name = $2`, targetID, toolName))
}

// PinsVersion: count plus the latest pin time plus a sum of the pin ids (so a
// replace that keeps count and time but changes content still moves it).
func (s *Store) PinsVersion(ctx context.Context) (string, error) {
	var n int64
	var latest *time.Time
	var sum *int64
	err := s.pool.QueryRow(ctx, `SELECT count(*), max(pinned_at), sum(hashtext(target_id::text || '/' || tool_name || '/' || hash)) FROM upstream_pins`).Scan(&n, &latest, &sum)
	if err != nil {
		return "", err
	}
	var ts int64
	if latest != nil {
		ts = latest.UnixNano()
	}
	var h int64
	if sum != nil {
		h = *sum
	}
	return fmt.Sprintf("%d/%d/%d", n, ts, h), nil
}

// --- key material ---

func (s *Store) GetKeyMaterial(ctx context.Context, name string) (string, error) {
	var v string
	if err := s.pool.QueryRow(ctx, `SELECT value FROM public.key_material WHERE name = $1`, name).Scan(&v); err != nil {
		return "", mapErr(err)
	}
	return v, nil
}

func (s *Store) PutKeyMaterial(ctx context.Context, name, value string) error {
	tag, err := s.pool.Exec(ctx, `INSERT INTO public.key_material (name, value) VALUES ($1,$2) ON CONFLICT (name) DO NOTHING`, name, value)
	if err != nil {
		return mapErr(err)
	}
	if tag.RowsAffected() == 0 {
		return store.ErrConflict
	}
	return nil
}

var _ store.Store = (*Store)(nil)
