package mysqlacct

import (
	"errors"
	"strings"
	"testing"
)

// TestCheckGrants is the template rule of PAMv2's Phase 34, on the lines
// MySQL 8.4 (SHOW GRANTS … USING) and MariaDB (SHOW GRANTS FOR the role it
// has set) answer: data privileges on the template's own databases pass;
// every global privilege but USAGE, anything on the server's schemas (by
// name or by a pattern that matches one), GRANT OPTION, ADMIN OPTION, PROXY,
// a role other than the template, and a line that does not read are refused.
func TestCheckGrants(t *testing.T) {
	acct := Account{Name: "pam_0123456789abcdef", Host: "172.18.0.1", Template: "app_reader"}
	me := "`pam_0123456789abcdef`@`172.18.0.1`"
	pass := [][]string{
		{ // MySQL 8.4
			"GRANT USAGE ON *.* TO " + me,
			"GRANT SELECT, INSERT, UPDATE, DELETE ON `shop`.* TO " + me,
			"GRANT SELECT (`id`, `name`), UPDATE (`name`) ON `shop`.`customers` TO " + me,
			"GRANT EXECUTE ON PROCEDURE `shop`.`refund` TO " + me,
			"GRANT ALL PRIVILEGES ON `shop\\_2026`.* TO " + me,
			"GRANT `app_reader`@`%` TO " + me,
			"REVOKE INSERT ON `shop`.* FROM " + me,
		},
		{ // MariaDB
			"GRANT USAGE ON *.* TO `app_reader`",
			"GRANT SELECT ON `shop`.* TO `app_reader`",
			"GRANT USAGE ON *.* TO " + me + " IDENTIFIED BY PASSWORD '*2470C0C06DEE42FD1618BB99005ADCA2EC9D1E19' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1",
			"GRANT SELECT ON `my sql, on it`.* TO `app_reader`",
		},
	}
	for _, lines := range pass {
		if err := CheckGrants(lines, acct); err != nil {
			t.Fatalf("refused %q: %v", lines, err)
		}
	}
	refused := map[string]string{
		"GRANT SUPER ON *.* TO " + me:                                        "SUPER ON *.*",
		"GRANT SELECT ON *.* TO " + me:                                       "SELECT ON *.*",
		"GRANT BACKUP_ADMIN,SYSTEM_VARIABLES_ADMIN ON *.* TO " + me:          "BACKUP_ADMIN ON *.*",
		"GRANT ALL PRIVILEGES ON *.* TO `app_reader`":                        "ALL PRIVILEGES ON *.*",
		"GRANT BINLOG MONITOR, SLAVE MONITOR ON *.* TO `app_reader`":         "BINLOG MONITOR ON *.*",
		"GRANT SELECT ON `shop`.* TO " + me + " WITH GRANT OPTION":           "GRANT OPTION",
		"GRANT SELECT ON `shop`.* TO `app_reader` WITH GRANT OPTION":         "GRANT OPTION",
		"GRANT `app_reader`@`%` TO " + me + " WITH ADMIN OPTION":             "ADMIN OPTION",
		"GRANT PROXY ON ''@'' TO " + me:                                      "PROXY",
		"GRANT UPDATE ON `mysql`.* TO " + me:                                 "ON `mysql`",
		"GRANT SELECT ON `mysql`.`user` TO `app_reader`":                     "ON `mysql`",
		"GRANT SELECT ON `performance_schema`.* TO " + me:                    "ON `performance_schema`",
		"GRANT EXECUTE ON PROCEDURE `sys`.`ps_setup_enable_thread` TO " + me: "ON `sys`",
		"GRANT ALL PRIVILEGES ON `%`.* TO " + me:                             "ON `mysql`",
		"GRANT SELECT ON `m_sql`.* TO " + me:                                 "ON `mysql`",
		"GRANT SELECT ON `MySQL`.* TO " + me:                                 "ON `mysql`",
		"GRANT `ops_admin`@`%` TO " + me:                                     "the role `ops_admin`",
		"GRANT `other` TO `app_reader`":                                      "the role `other`",
		"GRANT `app_reader`@`%`, `ops_admin`@`%` TO " + me:                   "the role `ops_admin`",
		"GRANT `app_reader`@`%` TO `pam_aaaaaaaaaaaaaaaa`@`172.18.0.1`":      "the role `app_reader`",
		"GRANT SELECT ON `shop TO " + me:                                     "does not read",
		"SET PASSWORD FOR " + me + " = 'x'":                                  "does not read",
		"GRANT SELECT ON * TO " + me:                                         "level that does not read",
	}
	for line, want := range refused {
		err := CheckGrants([]string{"GRANT USAGE ON *.* TO " + me, line}, acct)
		var r *RefusedError
		if !errors.As(err, &r) {
			t.Fatalf("%q passed: %v", line, err)
		}
		if !strings.Contains(r.What, want) {
			t.Fatalf("%q refused as %q, want %q", line, r.What, want)
		}
	}
}

// TestLike is GRANT's reading of a database name: % any run, _ one
// character, a backslash escaping either, case ignored.
func TestLike(t *testing.T) {
	for _, c := range []struct {
		p, s string
		want bool
	}{
		{"mysql", "mysql", true}, {"MySQL", "mysql", true}, {"m_sql", "mysql", true}, {"%", "sys", true},
		{"my%", "mysql", true}, {"%schema", "performance_schema", true}, {"m\\_sql", "mysql", false},
		{"shop", "mysql", false}, {"shop%", "sys", false}, {"s_s", "sys", true}, {"s\\%s", "sys", false},
		{"%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%x", "performance_schema", false},
	} {
		if got := like(c.p, c.s); got != c.want {
			t.Fatalf("like(%q, %q) = %v", c.p, c.s, got)
		}
	}
}

// TestNamesTemplatesHosts holds what reaches the statements: a name is the
// prefix and PAMv2's hex, a template a plain identifier that is not PAMv2's
// prefix nor a word SET ROLE reads otherwise, a host an address or a name
// with nothing that quotes or matches more than itself.
func TestNamesTemplatesHosts(t *testing.T) {
	if Name("0123456789abcdef") != "pam_0123456789abcdef" || Name("0123456789abcdef01234567") != "pam_0123456789abcdef01234567" {
		t.Fatal("a session's or a call's id")
	}
	for _, bad := range []string{"", "x", "0123456789ABCDEF", "0123456789abcdef'--", "0123456789abcdef0123456789abc", "abc"} {
		if Name(bad) != "" {
			t.Fatalf("Name(%q) = %q", bad, Name(bad))
		}
	}
	if len(Name("0123456789abcdef0123456789ab")) > 32 {
		t.Fatal("a name longer than MySQL takes")
	}
	for _, ok := range []string{"app_reader", "Reporting", "r1"} {
		if !ValidTemplate(ok) {
			t.Fatalf("ValidTemplate(%q)", ok)
		}
	}
	for _, bad := range []string{"", "pam_reader", "PAM_x", "none", "ALL", "default", "public", "current_role", "1role", "app-reader", "app`reader",
		"a'b", "app reader", "x@y", strings.Repeat("a", 33)} {
		if ValidTemplate(bad) {
			t.Fatalf("ValidTemplate(%q)", bad)
		}
	}
	for _, ok := range []string{"172.18.0.1", "::1", "fe80::1", "db-gw.corp.example", "localhost"} {
		if !ValidHost(ok) {
			t.Fatalf("ValidHost(%q)", ok)
		}
	}
	for _, bad := range []string{"", "%", "10.0.%", "a_b", "x'y", `x\y`, "fe80::1%eth0", "a b"} {
		if ValidHost(bad) {
			t.Fatalf("ValidHost(%q)", bad)
		}
	}
	pw := NewPassword()
	if len(pw) != 55 || strings.ContainsAny(pw, `'"\`) || pw == NewPassword() {
		t.Fatalf("a password: %q", pw)
	}
	a := Account{Name: "pam_0123456789abcdef", Host: "172.18.0.1", Template: "app_reader"}
	if got := CreateSQL(a, "Pm-x-Zq9", false); got != "CREATE USER 'pam_0123456789abcdef'@'172.18.0.1' IDENTIFIED WITH caching_sha2_password BY 'Pm-x-Zq9' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1 PASSWORD REQUIRE CURRENT" {
		t.Fatalf("MySQL's CREATE USER: %s", got)
	}
	if got := CreateSQL(a, "Pm-x-Zq9", true); got != "CREATE USER 'pam_0123456789abcdef'@'172.18.0.1' IDENTIFIED BY 'Pm-x-Zq9' REQUIRE SSL WITH MAX_USER_CONNECTIONS 1" {
		t.Fatalf("MariaDB's CREATE USER: %s", got)
	}
	if GrantSQL(a) != "GRANT `app_reader` TO 'pam_0123456789abcdef'@'172.18.0.1'" || DropSQL(a) != "DROP USER IF EXISTS 'pam_0123456789abcdef'@'172.18.0.1'" ||
		SetRoleSQL("app_reader") != "SET ROLE `app_reader`" || ShowGrantsSQL("app_reader", false) != "SHOW GRANTS FOR CURRENT_USER() USING `app_reader`" ||
		ShowGrantsSQL("app_reader", true) != "SHOW GRANTS FOR `app_reader`" {
		t.Fatal("the statements")
	}
}

// TestChangesAccount (the review of Phase 34): what would let a session give
// its account a password it knows, written anywhere in the statement.
func TestChangesAccount(t *testing.T) {
	for _, sql := range []string{"SET PASSWORD = 'x'", "set password for current_user() = 'x'", "ALTER USER USER() IDENTIFIED BY 'x'",
		"/* hi */ alter\nuser 'pam_x'@'h' identified by 'x'", `PREPARE s FROM "SET PASSWORD = 'x'"`, "RENAME USER a TO b",
		"GRANT SELECT ON shop.* TO x IDENTIFIED BY 'y'"} {
		if !ChangesAccount(sql) {
			t.Fatalf("%q passed", sql)
		}
	}
	for _, sql := range []string{"SELECT password FROM users", "UPDATE users SET pass = 'x'", "SELECT * FROM user_alter"} {
		if ChangesAccount(sql) {
			t.Fatalf("%q refused", sql)
		}
	}
}
