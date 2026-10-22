package dbexec

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// Password rotation on the database (Phase 36). The role logs in once with its
// current password and keeps that session for the whole change: the new
// password is set over it as a SCRAM-SHA-256 verifier (so no statement log
// holds the password), a fresh login proves the new one, and — should the new
// one not log in — the old one is set back over the same session. A role may
// always change its own password, so the rotation needs no privilege the role
// does not already hold. It does need two sessions at once (the held one and
// the proof): a role with CONNECTION LIMIT 1 cannot be rotated this way, and
// the proof failing puts the old password back.

// RotationApp is the application_name a rotation's sessions carry, so
// pg_stat_activity and the server's logs show what changed the password.
const RotationApp = "pamvmcp rotation"

// RoleSession is a role's own session, held across a rotation.
type RoleSession struct {
	cfg    Config
	conn   *pgx.Conn
	secret string
}

// OpenRoleSession logs in as leg (its current password) and keeps the session
// for SetPassword. Close it when the rotation is settled.
func (c Config) OpenRoleSession(ctx context.Context, leg Leg) (*RoleSession, error) {
	if leg.App == "" {
		leg.App = RotationApp
	}
	cfg, err := c.connConfig(leg)
	if err != nil {
		return nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	conn, err := pgx.ConnectConfig(cctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("db auth failed: %w", redact(err, leg.Secret))
	}
	return &RoleSession{cfg: c, conn: conn, secret: leg.Secret}, nil
}

// SetPassword makes password the role's own: ALTER ROLE CURRENT_USER with a
// verifier computed here. The verifier's characters (base64, digits, `$`, `:`)
// need no quoting; neither it nor the password reaches an error.
func (rs *RoleSession) SetPassword(ctx context.Context, password string) error {
	if password == "" {
		return errors.New("password change refused: empty password")
	}
	verifier, err := ScramVerifier(password)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, rs.cfg.timeout())
	defer cancel()
	if _, err := rs.conn.Exec(cctx, `ALTER ROLE CURRENT_USER PASSWORD '`+verifier+`'`); err != nil {
		return fmt.Errorf("password not changed: %w", redact(redact(redact(err, verifier), password), rs.secret))
	}
	return nil
}

// Close ends the held session.
func (rs *RoleSession) Close() { _ = rs.conn.Close(context.Background()) }

// CheckLogin proves leg's password logs in with a fresh session, and runs
// nothing: authentication is the whole test.
func (c Config) CheckLogin(ctx context.Context, leg Leg) error {
	if leg.App == "" {
		leg.App = RotationApp
	}
	cfg, err := c.connConfig(leg)
	if err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	conn, err := pgx.ConnectConfig(cctx, cfg)
	if err != nil {
		return fmt.Errorf("db auth failed: %w", redact(err, leg.Secret))
	}
	return conn.Close(context.Background())
}
