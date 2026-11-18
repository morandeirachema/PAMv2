package mssqltest

import (
	"context"
	"database/sql"
	"os"
	"testing"

	_ "github.com/microsoft/go-mssqldb" // the "sqlserver" driver, for the fixture's administrative connection
	"github.com/microsoft/go-mssqldb/msdsn"
)

// Live is the fixture the live suites build on a real SQL Server, the shape
// the manual asks an operator for: a database, a SQL login whose user reads
// and writes, a read-only user without a login the login may impersonate,
// SHOWPLAN for both, and a table pam_invoices of three rows.
type Live struct {
	// Admin is the administrative connection, in Database.
	Admin    *sql.Conn
	Host     string
	Port     int
	Database string
	Login    string
	Password string
	Reader   string
	// TLS is the posture toward the server, PAM_TEST_MSSQL_TLS (default
	// require: a container's certificate is its self-signed fallback); CA is
	// PAM_TEST_MSSQL_CA's PEM, for verify or strict.
	TLS string
	CA  []byte
}

const (
	liveDB       = "pamvmcp_test"
	liveLogin    = "pam_mssql_login"
	livePassword = "Vaulted-Mssql-Pa55!"
	liveReader   = "pam_mssql_reader"
)

// NewLive connects to PAM_TEST_MSSQL_URL as an administrator (sysadmin: the
// container's sa) and builds the fixture, removed when the test ends. It skips
// the test when the variable is not set.
func NewLive(t *testing.T) *Live {
	t.Helper()
	url := os.Getenv("PAM_TEST_MSSQL_URL")
	if url == "" {
		t.Skip("PAM_TEST_MSSQL_URL not set")
	}
	p, err := msdsn.Parse(url)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	db, err := sql.Open("sqlserver", url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	exec := func(c interface {
		ExecContext(context.Context, string, ...any) (sql.Result, error)
	}, q string) {
		t.Helper()
		if _, err := c.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	exec(db, "IF DB_ID(N'"+liveDB+"') IS NULL CREATE DATABASE "+liveDB)
	admin, err := db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	exec(admin, "USE "+liveDB)
	// A crashed earlier run leaves its objects behind: clear them first, so
	// the suite heals itself.
	clean := []string{
		"IF OBJECT_ID(N'dbo.pam_invoices') IS NOT NULL DROP TABLE dbo.pam_invoices",
		"IF OBJECT_ID(N'dbo.pam_copy') IS NOT NULL DROP TABLE dbo.pam_copy",
		"IF USER_ID(N'" + liveReader + "') IS NOT NULL DROP USER " + liveReader,
		"IF USER_ID(N'" + liveLogin + "') IS NOT NULL DROP USER " + liveLogin,
		"IF SUSER_ID(N'" + liveLogin + "') IS NOT NULL DROP LOGIN " + liveLogin,
	}
	for _, q := range clean {
		exec(admin, q)
	}
	t.Cleanup(func() {
		for _, q := range clean {
			_, _ = admin.ExecContext(ctx, q)
		}
		admin.Close()
	})
	for _, q := range []string{
		"CREATE LOGIN " + liveLogin + " WITH PASSWORD = N'" + livePassword + "', CHECK_POLICY = OFF",
		"CREATE USER " + liveLogin + " FOR LOGIN " + liveLogin,
		"CREATE USER " + liveReader + " WITHOUT LOGIN",
		"ALTER ROLE db_datareader ADD MEMBER " + liveReader,
		"ALTER ROLE db_datareader ADD MEMBER " + liveLogin,
		"ALTER ROLE db_datawriter ADD MEMBER " + liveLogin,
		"GRANT SHOWPLAN TO " + liveReader,
		"GRANT SHOWPLAN TO " + liveLogin,
		"GRANT IMPERSONATE ON USER::" + liveReader + " TO " + liveLogin,
		"CREATE TABLE dbo.pam_invoices (id int PRIMARY KEY, name nvarchar(50) NULL, amount decimal(10,2) NOT NULL, ref uniqueidentifier NULL)",
		"INSERT INTO dbo.pam_invoices VALUES (1, N'acme', 1250.50, '6F9619FF-8B86-D011-B42D-00C04FC964FF'), (2, NULL, -0.07, NULL), (3, N'initech', 10.00, NULL)",
	} {
		exec(admin, q)
	}
	l := &Live{Admin: admin, Host: p.Host, Port: int(p.Port), Database: liveDB, Login: liveLogin, Password: livePassword, Reader: liveReader, // #nosec G115 -- a port
		TLS: os.Getenv("PAM_TEST_MSSQL_TLS")}
	if l.Port == 0 {
		l.Port = 1433
	}
	if l.TLS == "" {
		l.TLS = "require"
	}
	if f := os.Getenv("PAM_TEST_MSSQL_CA"); f != "" {
		if l.CA, err = os.ReadFile(f); err != nil { // #nosec G304 G703 -- a test's own fixture path
			t.Fatal(err)
		}
	}
	return l
}

// Count is SELECT COUNT(*) FROM dbo.pam_invoices WHERE where, as the
// administrator sees it.
func (l *Live) Count(t *testing.T, where string) int {
	t.Helper()
	var n int
	if err := l.Admin.QueryRowContext(context.Background(), "SELECT COUNT(*) FROM dbo.pam_invoices WHERE "+where).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}
