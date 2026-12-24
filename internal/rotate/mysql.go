package rotate

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/store"
)

// MySQLConnector rotates and verifies a MySQL account's password (PAMv2's
// Phase 29): it signs in as the account, over TLS, and changes its own
// password with ALTER USER CURRENT_USER(), naming the old one with REPLACE so
// a server that requires the current password (password_require_current)
// takes it too. No administrator account is needed. On MariaDB (PAMv2's
// Phase 34), whose ALTER USER needs CREATE USER even of oneself and has no
// REPLACE, the account sets its own with SET PASSWORD = PASSWORD(…), which
// any account may.
type MySQLConnector struct {
	// TLS verifies the server; nil trusts any certificate, as the database
	// gateways do without PAM_DB_UPSTREAM_CA or _TLS_VERIFY.
	TLS     *tls.Config
	Timeout time.Duration
}

func (c MySQLConnector) dial(ctx context.Context, target store.Target, username, secret string) (*mysqlwire.Client, error) {
	return mysqlwire.Dial(ctx, mysqlwire.DialConfig{Addr: mysqlwire.Addr(target.Host, target.Port), User: username,
		Password: secret, TLS: c.TLS, Timeout: c.Timeout})
}

// The server's errors that refuse a sign-in for its account or password:
// ER_ACCESS_DENIED_ERROR, and ER_ACCESS_DENIED_NO_PASSWORD_ERROR. A locked
// account, an expired password, a host not allowed and a full server have
// codes of their own, and none of them says the password is wrong.
const (
	mysqlAccessDenied           = 1045
	mysqlAccessDeniedNoPassword = 1698
)

// Verify signs in with secret.
func (c MySQLConnector) Verify(ctx context.Context, target store.Target, username, secret string) error {
	cl, err := c.dial(ctx, target, username, secret)
	if err != nil {
		var se *mysqlwire.ServerError
		return verdict(err, errors.As(err, &se) && (se.Code == mysqlAccessDenied || se.Code == mysqlAccessDeniedNoPassword))
	}
	return cl.Close()
}

// Rotate sets newSecret as the account's password. Once the server has
// taken the change it returns nil whatever happens next: the caller vaults
// newSecret, and a rotation that reported failure after the change would
// leave the account with a password nobody holds (the review of 2026-12-16).
// The check that the new password signs in is reconciliation's.
//
// The server's own error text is never returned: it echoes the statement
// near its error, and the statement holds both passwords.
func (c MySQLConnector) Rotate(ctx context.Context, target store.Target, username, oldSecret, newSecret string) error {
	if newSecret == "" {
		return errors.New("mysql rotation: an empty password")
	}
	cl, err := c.dial(ctx, target, username, oldSecret)
	if err != nil {
		return quiet(err)
	}
	defer cl.Close()
	noBackslash := false
	if res, err := cl.Query("SELECT @@SESSION.sql_mode", 1); err == nil && len(res.Rows) == 1 && res.Rows[0][0] != nil {
		noBackslash = strings.Contains(strings.ToUpper(*res.Rows[0][0]), "NO_BACKSLASH_ESCAPES")
	}
	quote := func(v string) string { return mysqlQuote(v, noBackslash) }
	if cl.MariaDB() {
		return quiet(cl.Exec("SET PASSWORD = PASSWORD(" + quote(newSecret) + ")"))
	}
	// REPLACE names the current password, for a server that requires it
	// (password_require_current); MariaDB and MySQL before 8.0.13 have no
	// REPLACE, and are asked again without it.
	err = cl.Exec("ALTER USER CURRENT_USER() IDENTIFIED BY " + quote(newSecret) + " REPLACE " + quote(oldSecret))
	var se *mysqlwire.ServerError
	if errors.As(err, &se) && se.Code == 1064 {
		err = cl.Exec("ALTER USER CURRENT_USER() IDENTIFIED BY " + quote(newSecret))
	}
	return quiet(err)
}

// quiet is err without the server's message, which may quote the statement.
func quiet(err error) error {
	var se *mysqlwire.ServerError
	if errors.As(err, &se) {
		return fmt.Errorf("mysql rotation: the server refused it: error %d (%s)", se.Code, se.SQLState)
	}
	return err
}

// mysqlQuote is a string literal under the session's SQL mode: a quote is
// doubled, which both modes read as one quote, and a backslash is doubled
// only where it escapes (not under NO_BACKSLASH_ESCAPES).
func mysqlQuote(s string, noBackslash bool) string {
	if !noBackslash {
		s = strings.ReplaceAll(s, `\`, `\\`)
	}
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}
