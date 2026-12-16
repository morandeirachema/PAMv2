package rotate

import (
	"context"
	"crypto/tls"
	"errors"
	"strings"
	"time"

	"github.com/morandeirachema/pamv2/internal/mysqlwire"
	"github.com/morandeirachema/pamv2/internal/store"
)

// MySQLConnector rotates and verifies a MySQL account's password (PAMv2's
// Phase 29): it signs in as the account, over TLS, and changes its own
// password with ALTER USER CURRENT_USER(), naming the old one with REPLACE so
// a server that requires the current password (password_require_current)
// takes it too. No administrator account is needed.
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

// Verify signs in with secret.
func (c MySQLConnector) Verify(ctx context.Context, target store.Target, username, secret string) error {
	cl, err := c.dial(ctx, target, username, secret)
	if err != nil {
		return err
	}
	return cl.Close()
}

// Rotate sets newSecret as the account's password, then signs in with it.
func (c MySQLConnector) Rotate(ctx context.Context, target store.Target, username, oldSecret, newSecret string) error {
	if newSecret == "" {
		return errors.New("mysql rotation: an empty password")
	}
	cl, err := c.dial(ctx, target, username, oldSecret)
	if err != nil {
		return err
	}
	err = cl.Exec("ALTER USER CURRENT_USER() IDENTIFIED BY " + mysqlQuote(newSecret) + " REPLACE " + mysqlQuote(oldSecret))
	cl.Close()
	if err != nil {
		return err
	}
	return c.Verify(ctx, target, username, newSecret)
}

// mysqlQuote is a string literal under the server's default SQL mode, where
// a backslash escapes: both it and the quote are doubled up.
func mysqlQuote(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	return "'" + strings.ReplaceAll(s, "'", `\'`) + "'"
}
