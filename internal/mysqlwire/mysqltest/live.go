package mysqltest

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/morandeirachema/pamv2/internal/fips"
	"github.com/morandeirachema/pamv2/internal/mysqlwire"
)

// Live is a real MySQL server a CI job runs (PAMv2's Phase 29), named by
// PAM_TEST_MYSQL_URL as root:password@host:port; without it the test is
// skipped. Since PAMv2's Phase 34 it may be MariaDB, which the same tests run
// on, in the standard build: MariaDB signs in with mysql_native_password, which
// the FIPS build refuses by name, so there the test is skipped.
type Live struct {
	Host     string
	Port     int
	Addr     string
	root     string
	rootPass string
	mariaDB  bool
}

// RealServer is the live server, or a skip.
func RealServer(t *testing.T) *Live {
	t.Helper()
	u := os.Getenv("PAM_TEST_MYSQL_URL")
	if u == "" {
		t.Skip("PAM_TEST_MYSQL_URL not set: no real MySQL server")
	}
	cred, addr, ok := strings.Cut(u, "@")
	user, pass, _ := strings.Cut(cred, ":")
	host, port, err := net.SplitHostPort(addr)
	if !ok || err != nil {
		t.Fatalf("PAM_TEST_MYSQL_URL is user:password@host:port, not %q", u)
	}
	p, _ := strconv.Atoi(port)
	l := &Live{Host: host, Port: p, Addr: addr, root: user, rootPass: pass, mariaDB: probeMariaDB(t, addr)}
	if l.mariaDB && fips.Enforced() {
		t.Skip("MariaDB signs in with mysql_native_password (SHA-1), which the FIPS build refuses by name")
	}
	return l
}

// probeMariaDB reads the server's greeting, which says what it is, before
// anybody signs in.
func probeMariaDB(t *testing.T, addr string) bool {
	t.Helper()
	nc, err := net.DialTimeout("tcp", addr, 10*time.Second) // #nosec G704 -- a test helper dialing the server CI names in PAM_TEST_MYSQL_URL, not user input
	if err != nil {
		t.Fatalf("reaching the server: %v", err)
	}
	defer nc.Close()
	_ = nc.SetDeadline(time.Now().Add(10 * time.Second))
	p, err := mysqlwire.NewConn(nc).ReadPacket()
	if err != nil {
		t.Fatalf("the server's greeting: %v", err)
	}
	hs, err := mysqlwire.ParseHandshake(p)
	if err != nil {
		t.Fatalf("the server's greeting: %v", err)
	}
	return strings.Contains(strings.ToLower(hs.ServerVersion), "mariadb")
}

// MariaDB reports whether the server is MariaDB.
func (l *Live) MariaDB() bool { return l.mariaDB }

func (l *Live) admin(t *testing.T) *mysqlwire.Client {
	t.Helper()
	cl, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: l.Addr, User: l.root, Password: l.rootPass})
	if err != nil {
		t.Fatalf("signing in as the administrator: %v", err)
	}
	return cl
}

// Admin runs statements as the server's administrator.
func (l *Live) Admin(t *testing.T, statements ...string) {
	t.Helper()
	cl := l.admin(t)
	defer cl.Close()
	for _, s := range statements {
		if err := cl.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
}

// Query is the first column of each row sql answers, as the administrator.
func (l *Live) Query(t *testing.T, sql string) []string {
	t.Helper()
	cl := l.admin(t)
	defer cl.Close()
	res, err := cl.Query(sql, 0)
	if err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
	out := make([]string, 0, len(res.Rows))
	for _, r := range res.Rows {
		if len(r) > 0 && r[0] != nil {
			out = append(out, *r[0])
		}
	}
	return out
}

// Account makes an account with password and the given grant (e.g. "SELECT
// ON pamtest.*"), dropped when the test ends.
func (l *Live) Account(t *testing.T, name, password, grant string) {
	t.Helper()
	l.Admin(t, "DROP USER IF EXISTS '"+name+"'@'%'", "CREATE USER '"+name+"'@'%' IDENTIFIED BY '"+password+"'")
	if grant != "" {
		l.Admin(t, "GRANT "+grant+" TO '"+name+"'@'%'")
	}
	t.Cleanup(func() { l.Admin(t, "DROP USER IF EXISTS '"+name+"'@'%'") })
}

// Role makes a role with the given grants (each "SELECT ON pamtest.*",
// optionally "… WITH GRANT OPTION"), dropped when the test ends. The same
// statements on MySQL and MariaDB.
func (l *Live) Role(t *testing.T, name string, grants ...string) {
	t.Helper()
	l.Admin(t, "DROP ROLE IF EXISTS `"+name+"`", "CREATE ROLE `"+name+"`")
	for _, g := range grants {
		priv, with, _ := strings.Cut(g, " WITH ")
		stmt := "GRANT " + priv + " TO `" + name + "`"
		if with != "" {
			stmt += " WITH " + with
		}
		l.Admin(t, stmt)
	}
	t.Cleanup(func() { l.Admin(t, "DROP ROLE IF EXISTS `"+name+"`") })
}

// MadeAccounts is every account on the server named as PAMv2 names the
// accounts it makes per session or call (pam_ and hex), as user@host: what a
// session left behind.
func (l *Live) MadeAccounts(t *testing.T) []string {
	t.Helper()
	return l.Query(t, "SELECT CONCAT(User, '@', Host) FROM mysql.user WHERE User REGEXP '^pam_[0-9a-f]+$'")
}
