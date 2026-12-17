// Package mysqlacct makes, checks and drops the MySQL and MariaDB accounts
// PAMv2 makes for one person's session or one agent's call (PAMv2's Phase 34):
// zero standing privilege on a mysql target, the model of PostgreSQL's per
// session role (internal/proxy/dbzsp.go) and of SQL Server's per-call logins
// (internal/agents/mssqlexec).
//
// An administrative login, the target's provisioner (people) or an agent's
// ephemeral_role credential (agents), makes 'pam_<id>'@'<host>' with a
// random password and grants it one role, the template an administrator
// chose. The session or call signs in as that account, sets the role, reads
// the grants it now holds and refuses to go on if one of them administers
// the server, and the account is dropped at the end, whatever happened.
//
// Nothing a person or an agent types reaches these statements: the name is
// a fixed prefix and an id PAMv2 made (hex), the host is the address the
// target saw the administrative login come from, the template was checked
// when an administrator named it, and the password is PAMv2's own random
// letters. Each is quoted all the same.
package mysqlacct

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/morandeirachema/pamv2/internal/mysqlwire"
)

// Prefix begins the name of every account PAMv2 makes, and no template's.
const Prefix = "pam_"

var (
	idRE       = regexp.MustCompile(`^[0-9a-f]{8,28}$`)
	nameRE     = regexp.MustCompile(`^pam_[0-9a-f]{8,28}$`)
	templateRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]{0,31}$`)
	// hostRE is an address or a host name as the server reports one: no
	// quote, no backslash, no wildcard (% or _), nothing else.
	hostRE = regexp.MustCompile(`^[A-Za-z0-9.:-]{1,255}$`)
)

// reserved are words a role statement reads as something other than a role.
var reserved = map[string]bool{"none": true, "all": true, "default": true, "public": true, "current_role": true, "current_user": true}

// Name is the account made for the session or call of id: "pam_" and the id,
// which must be PAMv2's own hex (a session's 16 digits, a call's 24), so the
// name is at most 32 characters, MySQL's limit. Anything else is "".
func Name(id string) string {
	if !idRE.MatchString(id) {
		return ""
	}
	return Prefix + id
}

// ValidName reports whether s is the name of an account PAMv2 makes.
func ValidName(s string) bool { return nameRE.MatchString(s) }

// ValidTemplate reports whether s may name the role an account is made with:
// a plain identifier of at most 32 characters, not PAMv2's prefix (the sweep
// drops only what bears it, and a template must never be mistaken for one),
// and not a word a role statement reads otherwise.
func ValidTemplate(s string) bool {
	l := strings.ToLower(s)
	return templateRE.MatchString(s) && !strings.HasPrefix(l, Prefix) && !reserved[l]
}

// ValidHost reports whether s is an account's host as PAMv2 writes one.
func ValidHost(s string) bool { return hostRE.MatchString(s) }

// Account is one account PAMv2 makes.
type Account struct {
	Name     string
	Host     string
	Template string
}

// String is the account as SQL names it, 'pam_…'@'host'.
func (a Account) String() string { return "'" + a.Name + "'@'" + a.Host + "'" }

func (a Account) check() error {
	switch {
	case !ValidName(a.Name):
		return errors.New("mysqlacct: the account's name is not one PAMv2 makes")
	case !ValidHost(a.Host):
		return errors.New("mysqlacct: the account's host does not read as an address or a host name")
	case !ValidTemplate(a.Template):
		return errors.New("mysqlacct: the template is not a role an account may be made with")
	}
	return nil
}

// NewPassword is an account's password: 24 random bytes in hex between a
// fixed head and tail that give it the upper case, lower case, digit and
// sign a server's password policy (validate_password, simple_password_check)
// asks for. Nothing in it needs quoting, and nobody ever types it.
func NewPassword() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return "Pm-" + hex.EncodeToString(b) + "-Zq9"
}

// CreateSQL is the statement that makes a: TLS required, one connection at a
// time (the one PAMv2 opens), and on MySQL caching_sha2_password named, so a
// server whose default is still mysql_native_password (SHA-1, refused in the
// FIPS build) does not choose it, and PASSWORD REQUIRE CURRENT, so the
// session cannot set a password of its own choosing without the one only
// PAMv2 knows (the review of Phase 34). MariaDB has neither; it takes its
// default plugin, and the doors refuse a statement that changes the account
// (ChangesAccount).
func CreateSQL(a Account, password string, mariadb bool) string {
	if mariadb {
		return "CREATE USER " + a.String() + " IDENTIFIED BY '" + password + "' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1"
	}
	return "CREATE USER " + a.String() + " IDENTIFIED WITH caching_sha2_password BY '" + password +
		"' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1 PASSWORD REQUIRE CURRENT"
}

// accountChange is a statement that changes an account, its password above
// all, written anywhere in a statement (a PREPARE … FROM '…' included).
var accountChange = regexp.MustCompile(`(?is)\bset\s+password\b|\balter\s+user\b|\brename\s+user\b|\bidentified\b`)

// ChangesAccount reports whether sql may change an account (SET PASSWORD,
// ALTER USER, RENAME USER, anything IDENTIFIED): refused to a session or call
// that runs as an account PAMv2 made, so nobody gives it a password they know,
// which would outlive a drop that failed (the review of Phase 34).
func ChangesAccount(sql string) bool { return accountChange.MatchString(sql) }

// GrantSQL grants a its template, the one role it holds.
func GrantSQL(a Account) string { return "GRANT `" + a.Template + "` TO " + a.String() }

// DropSQL drops a if it is there, so a drop that follows half a making, or a
// sweep after a drop that did reach the server, finishes rather than fails.
func DropSQL(a Account) string { return "DROP USER IF EXISTS " + a.String() }

// SetRoleSQL makes the template the session's role. The same on both servers.
func SetRoleSQL(template string) string { return "SET ROLE `" + template + "`" }

// ShowGrantsSQL reads what the session holds through its template, as the
// account itself, which needs no privilege of its own: on MySQL its grants
// with the role's (USING), on MariaDB the grants of the role it has set.
func ShowGrantsSQL(template string, mariadb bool) string {
	if mariadb {
		return "SHOW GRANTS FOR `" + template + "`"
	}
	return "SHOW GRANTS FOR CURRENT_USER() USING `" + template + "`"
}

// quiet is err without the server's message, which may quote the statement
// near its error, and CREATE USER's holds the password.
func quiet(what string, err error) error {
	var se *mysqlwire.ServerError
	if errors.As(err, &se) {
		return fmt.Errorf("%s: the server refused it: error %d (%s)", what, se.Code, se.SQLState)
	}
	return fmt.Errorf("%s: %w", what, err)
}

// Admin is a session of the administrative login that makes and drops
// accounts.
type Admin struct{ cl *mysqlwire.Client }

// OpenAdmin signs in as the administrative login.
func OpenAdmin(ctx context.Context, cfg mysqlwire.DialConfig) (*Admin, error) {
	cl, err := mysqlwire.Dial(ctx, cfg)
	if err != nil {
		return nil, quiet("signing in as the administrative login", err)
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = cl.Net().SetDeadline(dl)
	} else if cfg.Timeout > 0 {
		_ = cl.Net().SetDeadline(timeNow().Add(cfg.Timeout))
	}
	return &Admin{cl: cl}, nil
}

// MariaDB reports whether the server is MariaDB.
func (a *Admin) MariaDB() bool { return a.cl.MariaDB() }

// SeenAs is the host the server saw this login come from (USER()), which is
// where the account made next will sign in from: the same process, by the
// same route. An account limited to it cannot sign in from anywhere else.
func (a *Admin) SeenAs() (string, error) {
	res, err := a.cl.Query("SELECT USER()", 1)
	if err != nil {
		return "", quiet("reading where the server sees PAMv2 from", err)
	}
	if len(res.Rows) != 1 || len(res.Rows[0]) != 1 || res.Rows[0][0] == nil {
		return "", errors.New("mysqlacct: USER() answered no row")
	}
	u := *res.Rows[0][0]
	at := strings.LastIndexByte(u, '@')
	host := u[at+1:]
	if at < 0 || !ValidHost(host) {
		return "", errors.New("mysqlacct: the server sees PAMv2 from a host that does not read as an address or a host name")
	}
	return host, nil
}

// Create makes acct with password and grants it its template. When the grant
// is refused the account is there: the caller drops it.
func (a *Admin) Create(acct Account, password string) error {
	if err := acct.check(); err != nil {
		return err
	}
	if !strings.HasPrefix(password, "Pm-") || strings.ContainsAny(password, `'"\`) {
		return errors.New("mysqlacct: the password is not one PAMv2 made")
	}
	if err := a.cl.Exec(CreateSQL(acct, password, a.MariaDB())); err != nil {
		return quiet("making the account", err)
	}
	if err := a.cl.Exec(GrantSQL(acct)); err != nil {
		return quiet("granting the account its template", err)
	}
	return nil
}

// Drop drops acct if it is there; it needs only the name and host.
func (a *Admin) Drop(acct Account) error {
	if !ValidName(acct.Name) || !ValidHost(acct.Host) {
		return errors.New("mysqlacct: not an account PAMv2 makes")
	}
	if err := a.cl.Exec(DropSQL(acct)); err != nil {
		return quiet("dropping the account", err)
	}
	return nil
}

// Close ends the administrative session.
func (a *Admin) Close() { _ = a.cl.Close() }

// maxGrantLines bounds what SHOW GRANTS may answer: a template with more
// grants than this is refused, not read in part.
const maxGrantLines = 512

// Activate readies a session signed in as acct: it sets the template as the
// session's role, reads what that gives it and refuses a grant that
// administers the server (CheckGrants, a *RefusedError), then opens database
// if one is named, now that the role may.
func Activate(cl *mysqlwire.Client, acct Account, database string) error {
	if err := acct.check(); err != nil {
		return err
	}
	if err := cl.Exec(SetRoleSQL(acct.Template)); err != nil {
		return quiet("setting the template as the session's role", err)
	}
	res, err := cl.Query(ShowGrantsSQL(acct.Template, cl.MariaDB()), maxGrantLines)
	if err != nil {
		return quiet("reading the template's grants", err)
	}
	if res.Truncated || len(res.Columns) != 1 {
		return &RefusedError{What: "more grants than PAMv2 reads"}
	}
	lines := make([]string, 0, len(res.Rows))
	for _, r := range res.Rows {
		if len(r) == 1 && r[0] != nil {
			lines = append(lines, *r[0])
		}
	}
	if err := CheckGrants(lines, acct); err != nil {
		return err
	}
	if database != "" {
		if err := cl.InitDB(database); err != nil {
			return quiet("opening the database", err)
		}
	}
	return nil
}
