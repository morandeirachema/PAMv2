package dbexec

import (
	"context"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// Ephemeral roles (Phase 35): zero standing privilege on data. An
// administrative login holding CREATEROLE mints a role for one call, LOGIN
// with a random password, a member of a template role and of nothing else,
// valid for the call's window; the statement runs as it; the role is dropped
// after. What the call could do is what the template may do, and no login
// that could do it exists before or after the call.

// RoleSlack is how long past the connector timeout a minted role may still
// log in (VALID UNTIL). The role logs in right after it is created, so this
// only absorbs a slow connect; the drop after the call is the real end, and
// VALID UNTIL the backstop when the drop cannot run.
const RoleSlack = 30 * time.Second

// identRE is the shape of a role name PAMvMCP puts into DDL: an unquoted
// PostgreSQL identifier, case kept (it is quoted exactly as given).
var identRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,62}$`)

// callIDRE is the shape of a broker call id (hex).
var callIDRE = regexp.MustCompile(`^[0-9a-f]{1,48}$`)

// ValidRoleName reports whether s may name a role PAMvMCP puts into DDL (a
// template, a minted role).
func ValidRoleName(s string) bool { return identRE.MatchString(s) }

// ValidTemplate reports whether s may be an ephemeral credential's template:
// a valid role name that is not one of PostgreSQL's predefined `pg_` roles
// (pg_read_server_files, pg_execute_server_program, …), whose powers are for an
// operator to grant to a template deliberately, never to be the template.
func ValidTemplate(s string) bool {
	return ValidRoleName(s) && !strings.HasPrefix(strings.ToLower(s), "pg_")
}

// RoleName is the role minted for a call: `pam_` and the call id, so the
// database's own logs (and pg_stat_activity's usename) join the audit chain by
// the call's id. With no call id (a tool run outside the broker) the name is
// random, still `pam_` and 24 hex characters.
func RoleName(callID string) string {
	if !callIDRE.MatchString(callID) {
		b := make([]byte, 12)
		_, _ = rand.Read(b)
		callID = hex.EncodeToString(b)
	}
	return "pam_" + callID
}

// NewRolePassword is a fresh password for a minted role: 32 random bytes,
// hex, so it needs no quoting anywhere and is never typed by anyone.
func NewRolePassword() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Ephemeral describes the role minted for one call.
type Ephemeral struct {
	// Admin is the CREATEROLE login, on the target database (where the role's
	// objects, if any, are handed over when it is dropped).
	Admin Leg
	// Template is the role whose privileges the minted role inherits.
	Template string
	// Role is the minted role's name (RoleName).
	Role string
	// Password is the minted role's password. The server receives it only as
	// a SCRAM-SHA-256 verifier, so no statement log ever holds it.
	Password string
}

// ScramVerifier is the SCRAM-SHA-256 secret PostgreSQL stores for password
// (RFC 5802/7677, 4096 iterations, a 16-byte random salt), in the form
// `SCRAM-SHA-256$<iterations>:<salt>$<StoredKey>:<ServerKey>` the server
// accepts in place of a password and stores as is.
func ScramVerifier(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	const iterations = 4096
	salted, err := pbkdf2.Key(sha256.New, password, salt, iterations, sha256.Size)
	if err != nil {
		return "", err
	}
	mac := func(key []byte, msg string) []byte {
		h := hmac.New(sha256.New, key)
		h.Write([]byte(msg))
		return h.Sum(nil)
	}
	stored := sha256.Sum256(mac(salted, "Client Key"))
	server := mac(salted, "Server Key")
	b64 := base64.StdEncoding.EncodeToString
	return fmt.Sprintf("SCRAM-SHA-256$%d:%s$%s:%s", iterations, b64(salt), b64(stored[:]), b64(server)), nil
}

// adminConn opens the administrative leg with the extended protocol (the
// cleanup queries take parameters) and the connector's bounds.
func (c Config) adminConn(ctx context.Context, e Ephemeral) (*pgx.Conn, error) {
	if !ValidTemplate(e.Template) || !strings.HasPrefix(e.Role, "pam_") || !ValidRoleName(e.Role) {
		return nil, errors.New("ephemeral role: invalid role name")
	}
	cfg, err := c.connConfig(e.Admin)
	if err != nil {
		return nil, err
	}
	cfg.DefaultQueryExecMode = pgx.QueryExecModeExec
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db auth failed (administrative role): %w", redact(err, e.Admin.Secret))
	}
	return conn, nil
}

// CreateRole mints e.Role on the target: LOGIN with e.Password (sent as a
// SCRAM verifier), IN ROLE e.Template, CONNECTION LIMIT 1, VALID UNTIL the
// server's own clock plus the connector timeout plus RoleSlack (the server's
// clock, so no skew between PAMvMCP and the database widens it). In the same
// transaction the administrative role is granted the minted one, which is
// what lets it end the role's sessions and hand over what the role created
// when it is dropped. All or nothing: a failure leaves no role behind.
// It returns the VALID UNTIL the server recorded.
func (c Config) CreateRole(ctx context.Context, e Ephemeral) (time.Time, error) {
	verifier, err := ScramVerifier(e.Password)
	if err != nil {
		return time.Time{}, err
	}
	cctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	conn, err := c.adminConn(cctx, e)
	if err != nil {
		return time.Time{}, err
	}
	defer conn.Close(context.Background())
	var now time.Time
	if err := conn.QueryRow(cctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return time.Time{}, fmt.Errorf("ephemeral role: %w", err)
	}
	until := now.Add(c.timeout() + RoleSlack).UTC().Truncate(time.Second)
	role, tpl := pgx.Identifier{e.Role}.Sanitize(), pgx.Identifier{e.Template}.Sanitize()
	tx, err := conn.Begin(cctx)
	if err != nil {
		return time.Time{}, fmt.Errorf("ephemeral role: %w", err)
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	// Utility statements take no parameters. Every interpolated value is
	// either a quoted identifier of a validated shape or a literal PAMvMCP
	// produced from characters that need no escaping (base64, digits, RFC 3339).
	stmt := fmt.Sprintf(`CREATE ROLE %s LOGIN INHERIT PASSWORD '%s' IN ROLE %s VALID UNTIL '%s' CONNECTION LIMIT 1`,
		role, verifier, tpl, until.Format(time.RFC3339))
	if _, err := tx.Exec(cctx, stmt); err != nil {
		return time.Time{}, fmt.Errorf("ephemeral role not created: %w", redact(redact(err, verifier), e.Password))
	}
	if _, err := tx.Exec(cctx, fmt.Sprintf(`GRANT %s TO CURRENT_USER`, role)); err != nil {
		return time.Time{}, fmt.Errorf("ephemeral role not created: %w", err)
	}
	if err := tx.Commit(cctx); err != nil {
		return time.Time{}, fmt.Errorf("ephemeral role not created: %w", err)
	}
	return until, nil
}

// DropRole ends e.Role: its sessions are terminated (waiting for each up to
// five seconds), anything it created in the target database is reassigned to
// the template, what remains (privileges granted to it) is dropped, and the
// role is dropped, the last three in one transaction. It runs under its own
// bounded context detached from ctx's cancellation, so a call that failed or
// timed out still cleans up.
func (c Config) DropRole(ctx context.Context, e Ephemeral) error {
	dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.timeout())
	defer cancel()
	conn, err := c.adminConn(dctx, e)
	if err != nil {
		return err
	}
	defer conn.Close(context.Background())
	// A session that outlived the statement (a client that vanished) would
	// keep running as a role that no longer exists; end it first.
	if _, err := conn.Exec(dctx, `SELECT pg_terminate_backend(pid, 5000) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()`, e.Role); err != nil {
		return fmt.Errorf("ending the role's sessions: %w", err)
	}
	role, tpl := pgx.Identifier{e.Role}.Sanitize(), pgx.Identifier{e.Template}.Sanitize()
	tx, err := conn.Begin(dctx)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback(context.Background()) }()
	for _, stmt := range []string{
		fmt.Sprintf(`REASSIGN OWNED BY %s TO %s`, role, tpl),
		fmt.Sprintf(`DROP OWNED BY %s`, role),
		fmt.Sprintf(`DROP ROLE %s`, role),
	} {
		if _, err := tx.Exec(dctx, stmt); err != nil {
			return fmt.Errorf("dropping the role: %w", err)
		}
	}
	return tx.Commit(dctx)
}
