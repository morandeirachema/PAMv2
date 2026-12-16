package mysqltest

import (
	"context"
	"net"
	"os"
	"strconv"
	"strings"
	"testing"

	"github.com/morandeirachema/pamv2/internal/mysqlwire"
)

// Live is a real MySQL server a CI job runs (PAMv2's Phase 29), named by
// PAM_TEST_MYSQL_URL as root:password@host:port; without it the test is
// skipped.
type Live struct {
	Host     string
	Port     int
	Addr     string
	root     string
	rootPass string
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
	return &Live{Host: host, Port: p, Addr: addr, root: user, rootPass: pass}
}

// Admin runs statements as the server's administrator.
func (l *Live) Admin(t *testing.T, statements ...string) {
	t.Helper()
	cl, err := mysqlwire.Dial(context.Background(), mysqlwire.DialConfig{Addr: l.Addr, User: l.root, Password: l.rootPass})
	if err != nil {
		t.Fatalf("signing in as the administrator: %v", err)
	}
	defer cl.Close()
	for _, s := range statements {
		if err := cl.Exec(s); err != nil {
			t.Fatalf("%s: %v", s, err)
		}
	}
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
