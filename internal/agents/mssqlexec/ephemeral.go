package mssqlexec

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"

	mssql "github.com/microsoft/go-mssqldb"
)

// Phase 60 — no standing credential for SQL Server. An ephemeral_role
// credential on an mssql target vaults an administrative login that may
// create logins and users and add them to roles. Per call, PAMvMCP creates a
// login and a database user for that call alone, with a random password, makes
// it a member of the credential's template role, runs the statement as it,
// and drops both whatever the statement did. A drop that fails is recorded
// and retried by a sweep: SQL Server logins, unlike PostgreSQL roles, have no
// VALID UNTIL to end them on their own.

// Ephemeral is the login minted for one call.
type Ephemeral struct {
	// Admin is the administrative leg that creates and drops the login.
	Admin Leg
	// Template is the database role whose rights the login gets.
	Template string
	Login    string
	Password string
}

var callIDRE = regexp.MustCompile(`^[0-9a-f]{8,64}$`)

// LoginName is the login minted for one call: pam_<call id>. A call id that
// is not hex yields "" (refused by CreateLogin).
func LoginName(callID string) string {
	if !callIDRE.MatchString(callID) {
		return ""
	}
	return "pam_" + callID
}

// NewLoginPassword is 32 random bytes in hex: nothing in it needs quoting.
func NewLoginPassword() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

var (
	loginRE    = regexp.MustCompile(`^pam_[0-9a-f]{8,64}$`)
	passwordRE = regexp.MustCompile(`^[0-9a-f]{32,128}$`)
)

// ValidTemplate reports whether s may name the role an ephemeral login joins:
// a plain identifier, never a fixed role of the server or the database owner.
func ValidTemplate(s string) bool {
	return ValidReadAs(s) && !regexp.MustCompile(`(?i)^db_(owner|securityadmin|accessadmin|ddladmin)$`).MatchString(s)
}

// ValidLoginName reports whether s is a per-call login's name.
func ValidLoginName(s string) bool { return loginRE.MatchString(s) }

func (e Ephemeral) check() error {
	switch {
	case !loginRE.MatchString(e.Login):
		return errors.New("mssql: ephemeral login name is malformed")
	case !passwordRE.MatchString(e.Password):
		return errors.New("mssql: ephemeral password is malformed")
	case !ValidTemplate(e.Template):
		return errors.New("mssql: the template role is not one an ephemeral login may join")
	}
	return nil
}

// CreateBatch is what CreateLogin sends, on the administrative connection.
func (e Ephemeral) CreateBatch() string {
	return fmt.Sprintf("CREATE LOGIN [%s] WITH PASSWORD = N'%s', CHECK_POLICY = OFF, CHECK_EXPIRATION = OFF; "+
		"CREATE USER [%s] FOR LOGIN [%s]; ALTER ROLE [%s] ADD MEMBER [%s];",
		e.Login, e.Password, e.Login, e.Login, e.Template, e.Login)
}

// DropBatch is what DropLogin sends: the user, then the login, each only if
// it is there, so a retry after half a drop finishes it.
func (e Ephemeral) DropBatch() string {
	return fmt.Sprintf("IF DATABASE_PRINCIPAL_ID(N'%s') IS NOT NULL DROP USER [%s]; "+
		"IF SUSER_ID(N'%s') IS NOT NULL DROP LOGIN [%s];",
		e.Login, e.Login, e.Login, e.Login)
}

// admin runs one batch as the administrative login.
func (c Config) admin(ctx context.Context, e Ephemeral, batch string) error {
	cfg, err := c.dsn(e.Admin, false)
	if err != nil {
		return err
	}
	cfg.AppName = "pamvmcp ephemeral login"
	qctx, cancel := context.WithTimeout(ctx, c.timeout())
	defer cancel()
	db := sql.OpenDB(mssql.NewConnectorConfig(cfg))
	defer db.Close()
	db.SetMaxOpenConns(1)
	conn, err := db.Conn(qctx)
	if err != nil {
		return fmt.Errorf("db auth failed: %w", redact(redact(err, e.Admin.Secret), e.Password))
	}
	defer conn.Close()
	if _, err := conn.ExecContext(qctx, batch); err != nil {
		return redact(redact(err, e.Admin.Secret), e.Password)
	}
	return nil
}

// CreateLogin mints the call's login and user in the template role. SQL
// Server runs a batch's statements one by one, so a creation that fails part
// way may leave the login made: the caller drops it (DropLogin finishes
// whatever is there) and keeps its record until that succeeds (gap G70).
func (c Config) CreateLogin(ctx context.Context, e Ephemeral) error {
	if err := e.check(); err != nil {
		return err
	}
	if err := c.admin(ctx, e, e.CreateBatch()); err != nil {
		return fmt.Errorf("mssql: minting the call's login: %w", err)
	}
	return nil
}

// DropLogin drops the call's user and login; it needs only the login's name
// (a sweep drops what a call could not, knowing no password).
func (c Config) DropLogin(ctx context.Context, e Ephemeral) error {
	if !loginRE.MatchString(e.Login) {
		return errors.New("mssql: ephemeral login name is malformed")
	}
	if err := c.admin(ctx, e, e.DropBatch()); err != nil {
		return fmt.Errorf("mssql: dropping the call's login: %w", err)
	}
	return nil
}
